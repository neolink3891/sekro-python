"""Template messages at the byte level (``docs/MESSAGE_FORMAT.md`` §11–§14): body version 2 (kind 2 template, kind 3
button reply), the canonical value forms, the URL-button rule, link detection in values and the language fallback.

Body v2 (big-endian): ``0x02 ‖ direction ‖ u8 len ‖ business_id ‖ u8 len ‖ customer_ref ‖ in_reply_to (16) ‖ kind ‖
<kind-specific> ‖ zero padding to the next multiple of 256``.

- kind 2 (template, direction 1 only): ``u8 len ‖ template_id ‖ u16 version ‖ template_digest (32) ‖ u8 value_count
  (0…11) ‖ per value, sorted by name: u8 len ‖ name ‖ u8 type ‖ u16 len ‖ value (UTF-8)``.
- kind 3 (button reply, direction 2 only): ``u8 len ‖ template_id ‖ u16 version ‖ u8 len ‖ button_id``;
  ``in_reply_to`` (the template message's envelope id) is required.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from ..errors import MessageDecryptionError
from .body import (
    DIRECTION_TO_BUSINESS,
    DIRECTION_TO_USER,
    PAD,
    Body,
    _malformed,
    decode_body,
)

BODY_VERSION_2 = 0x02
KIND_TEXT = 1  # not a v2 kind: what body version 1 carries
KIND_TEMPLATE = 2
KIND_BUTTON = 3
MAX_VALUES = 11

VALUE_TYPES: dict[str, int] = {
    "text": 1,
    "name": 2,
    "reference": 3,
    "number": 4,
    "amount": 5,
    "date": 6,
    "datetime": 7,
    "url_suffix": 8,
}
TYPE_NAMES: dict[int, str] = {code: name for name, code in VALUE_TYPES.items()}

TEMPLATE_ID = re.compile(r"tpl_[A-Za-z0-9_-]{1,60}")
PLACEHOLDER_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
BUTTON_ID = re.compile(r"[a-z0-9_]{1,32}")

LANGUAGES: tuple[str, ...] = ("en-US", "en-GB", "es-ES", "es-419")
SIBLING_LANGUAGE: dict[str, str] = {"en-US": "en-GB", "en-GB": "en-US", "es-ES": "es-419", "es-419": "es-ES"}

# ISO 4217 minor units where they aren't 2. Any other code of three capital letters has 2 decimals.
CURRENCY_DECIMALS: dict[str, int] = {
    **dict.fromkeys("BHD IQD JOD KWD LYD OMR TND".split(), 3),
    **dict.fromkeys("BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX VND VUV XAF XOF XPF".split(), 0),
    **dict.fromkeys("CLF UYW".split(), 4),
}

_NUMBER = r"-?[0-9]{1,15}(?:\.([0-9]{1,6}))?"
NUMBER_FORM = re.compile(_NUMBER)
AMOUNT_FORM = re.compile(_NUMBER + r" ([A-Z]{3})")
REFERENCE_FORM = re.compile(r"[A-Za-z0-9#/._-]{1,32}")
URL_SUFFIX_FORM = re.compile(r"[A-Za-z0-9\-._~/?=&%+]{1,200}")
DATE_FORM = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
DATETIME_FORM = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(Z|[+-]([0-9]{2}):([0-9]{2}))"
)
TEXT_MAX = {"text": 100, "name": 60}


def currency_decimals(code: str) -> int:
    return CURRENCY_DECIMALS.get(code, 2)


# --------------------------------------------------------------------------------------------- value forms (§13)


def _text_value_violation(value: str) -> str | None:
    """The text rule (§8) without newlines: no control characters at all, no bidi overrides or isolates."""
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            return "invalid_value"
        if cp <= 0x1F or 0x7F <= cp <= 0x9F:
            return "newline" if cp in (0x0A, 0x0D) else "control_character"
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return "bidi_control"
    return None


def _valid_date(y: str, m: str, d: str) -> bool:
    try:
        date(int(y), int(m), int(d))
    except ValueError:
        return False
    return True


def value_violation(type_name: str, value: str) -> str | None:
    """``None`` when ``value`` is the canonical form of §13 for ``type_name``, else a reason: ``missing`` (empty),
    ``too_long``, ``newline``, ``control_character``, ``bidi_control``, ``invalid_value``, ``too_many_decimals`` or
    ``unknown_type``."""
    if not isinstance(value, str) or not value:
        return "missing"
    if type_name in TEXT_MAX:
        if len(value) > TEXT_MAX[type_name]:
            return "too_long"
        return _text_value_violation(value)
    if type_name == "reference":
        return None if REFERENCE_FORM.fullmatch(value) else "invalid_value"
    if type_name == "number":
        return None if NUMBER_FORM.fullmatch(value) else "invalid_value"
    if type_name == "amount":
        m = AMOUNT_FORM.fullmatch(value)
        if m is None:
            return "invalid_value"
        return "too_many_decimals" if len(m.group(1) or "") > currency_decimals(m.group(2)) else None
    if type_name == "date":
        m = DATE_FORM.fullmatch(value)
        return None if m and _valid_date(*m.groups()) else "invalid_value"
    if type_name == "datetime":
        m = DATETIME_FORM.fullmatch(value)
        if m is None or not _valid_date(m.group(1), m.group(2), m.group(3)):
            return "invalid_value"
        hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
        if hour > 23 or minute > 59 or second > 59:
            return "invalid_value"
        if m.group(7) != "Z" and (int(m.group(8)) > 23 or int(m.group(9)) > 59):
            return "invalid_value"
        return None
    if type_name == "url_suffix":
        return None if URL_SUFFIX_FORM.fullmatch(value) else "invalid_value"
    return "unknown_type"


# --------------------------------------------------------------------------------------------- body v2 (§12)


@dataclass(frozen=True)
class TemplateValue:
    name: str
    type: str  # one of VALUE_TYPES
    value: str  # the canonical form


@dataclass(frozen=True)
class TemplateBody:
    """Body v2, kind 2: a template message (business → user)."""

    direction: int
    business_id: str
    customer_ref: str
    in_reply_to: bytes  # 16 bytes; zeros = none
    template_id: str
    version: int
    template_digest: bytes  # 32 bytes
    values: tuple[TemplateValue, ...]
    kind: int = KIND_TEMPLATE

    def section(self) -> bytes:
        """The kind-2 section (template_id … the last value): what the template send digest covers."""
        return encode_template_section(self.template_id, self.version, self.template_digest, self.values)


@dataclass(frozen=True)
class ButtonBody:
    """Body v2, kind 3: a quick-reply button tap (user → business)."""

    direction: int
    business_id: str
    customer_ref: str
    in_reply_to: bytes  # the template message's envelope id (never zeros)
    template_id: str
    version: int
    button_id: str
    kind: int = KIND_BUTTON


def _short_ascii(value: str, pattern: re.Pattern[str], what: str) -> bytes:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{what} isn't valid")
    return bytes([len(value)]) + value.encode("ascii")


def _ids(direction: int, business_id: str, customer_ref: str, in_reply_to: bytes | None) -> bytes:
    out = bytearray([BODY_VERSION_2, direction])
    for value, what in ((business_id, "business_id"), (customer_ref, "customer_ref")):
        try:
            raw = value.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError(f"{what} must be ASCII") from None
        if not 1 <= len(raw) <= 64:
            raise ValueError(f"{what} is 1…64 characters")
        out += bytes([len(raw)]) + raw
    reply = bytes(16) if in_reply_to is None else in_reply_to
    if len(reply) != 16:
        raise ValueError("in_reply_to is 16 bytes")
    out += reply
    return bytes(out)


def _version(version: int) -> bytes:
    if not isinstance(version, int) or not 1 <= version <= 0xFFFF:
        raise ValueError("version is 1…65535")
    return struct.pack(">H", version)


def encode_template_section(
    template_id: str, version: int, template_digest: bytes, values: Iterable[TemplateValue]
) -> bytes:
    """``template_id ‖ version ‖ template_digest ‖ value_count ‖ values`` (sorted by name here). Each value must be in
    its canonical form; raises ``ValueError`` otherwise."""
    if len(template_digest) != 32:
        raise ValueError("template_digest is 32 bytes")
    ordered = sorted(values, key=lambda v: v.name.encode("ascii"))
    if len(ordered) > MAX_VALUES:
        raise ValueError(f"at most {MAX_VALUES} values")
    out = bytearray(_short_ascii(template_id, TEMPLATE_ID, "template_id") + _version(version) + template_digest)
    out.append(len(ordered))
    previous: str | None = None
    for item in ordered:
        if previous is not None and item.name == previous:
            raise ValueError("duplicate value name")
        previous = item.name
        if item.type not in VALUE_TYPES:
            raise ValueError("unknown value type")
        if value_violation(item.type, item.value) is not None:
            raise ValueError("a value isn't in its canonical form")
        raw = item.value.encode("utf-8")
        out += _short_ascii(item.name, PLACEHOLDER_NAME, "value name")
        out.append(VALUE_TYPES[item.type])
        out += struct.pack(">H", len(raw)) + raw
    return bytes(out)


def _pad(body: bytes) -> bytes:
    return body + bytes(-len(body) % PAD)


def encode_template_body(business_id: str, customer_ref: str, in_reply_to: bytes | None, section: bytes) -> bytes:
    """Body v2 kind 2 (direction 1) around a section from :func:`encode_template_section`."""
    return _pad(_ids(DIRECTION_TO_USER, business_id, customer_ref, in_reply_to) + bytes([KIND_TEMPLATE]) + section)


def encode_button_body(
    business_id: str, customer_ref: str, in_reply_to: bytes, template_id: str, version: int, button_id: str
) -> bytes:
    """Body v2 kind 3 (direction 2): what an app sends when a quick reply is tapped."""
    if len(in_reply_to) != 16 or in_reply_to == bytes(16):
        raise ValueError("a button reply names the template message (in_reply_to)")
    return _pad(
        _ids(DIRECTION_TO_BUSINESS, business_id, customer_ref, in_reply_to)
        + bytes([KIND_BUTTON])
        + _short_ascii(template_id, TEMPLATE_ID, "template_id")
        + _version(version)
        + _short_ascii(button_id, BUTTON_ID, "button_id")
    )


def decode_business_body(data: bytes) -> Body | TemplateBody | ButtonBody:
    """Reads body v1 (:func:`~sekro.crypto.body.decode_body`) or v2 with the rules of §12. Raises
    :class:`~sekro.errors.MessageDecryptionError`: ``unsupported`` for a body version ≥ 3, an unknown kind or an
    unknown value type; ``malformed`` for anything else that's wrong."""
    if not data:
        raise _malformed("empty")
    if data[0] != BODY_VERSION_2:
        if data[0] >= 3:
            raise MessageDecryptionError("unsupported", "a newer body layout")
        return decode_body(data)
    pos = 1

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise _malformed("truncated")
        out = data[pos : pos + n]
        pos += n
        return out

    def short(pattern: re.Pattern[str] | None, what: str) -> str:
        n = take(1)[0]
        raw = take(n)
        if n == 0 or any(b > 0x7F for b in raw):
            raise _malformed(f"{what} isn't ASCII")
        text = raw.decode("ascii")
        if pattern is not None and not pattern.fullmatch(text):
            raise _malformed(f"{what} isn't valid")
        return text

    direction = take(1)[0]
    if direction not in (DIRECTION_TO_USER, DIRECTION_TO_BUSINESS):
        raise _malformed("direction")
    ids: list[str] = []
    for _ in range(2):
        n = take(1)[0]
        if not 1 <= n <= 64:
            raise _malformed("id length")
        raw = take(n)
        if any(b > 0x7F for b in raw):
            raise _malformed("id isn't ASCII")
        ids.append(raw.decode("ascii"))
    in_reply_to = take(16)
    kind = take(1)[0]
    if kind not in (KIND_TEMPLATE, KIND_BUTTON):
        raise MessageDecryptionError("unsupported", "a newer message kind")
    expected_direction = DIRECTION_TO_USER if kind == KIND_TEMPLATE else DIRECTION_TO_BUSINESS
    if direction != expected_direction:
        raise _malformed("kind not allowed in this direction")
    template_id = short(TEMPLATE_ID, "template_id")
    version = struct.unpack(">H", take(2))[0]
    if version == 0:
        raise _malformed("version 0")
    result: TemplateBody | ButtonBody
    unknown_type = False
    if kind == KIND_TEMPLATE:
        digest = take(32)
        count = take(1)[0]
        if count > MAX_VALUES:
            raise _malformed("value_count")
        raw_values: list[tuple[str, int, bytes]] = []
        for _ in range(count):
            name = short(PLACEHOLDER_NAME, "value name")
            if raw_values and name.encode("ascii") <= raw_values[-1][0].encode("ascii"):
                raise _malformed("values not sorted by name (or a duplicate)")
            type_code = take(1)[0]
            length = struct.unpack(">H", take(2))[0]
            if length == 0:
                raise _malformed("empty value")
            raw_values.append((name, type_code, take(length)))
            if type_code not in TYPE_NAMES:
                unknown_type = True
        result = TemplateBody(direction, ids[0], ids[1], in_reply_to, template_id, version, digest, ())
    else:
        button_id = short(BUTTON_ID, "button_id")
        if in_reply_to == bytes(16):
            raise _malformed("a button reply without in_reply_to")
        result = ButtonBody(direction, ids[0], ids[1], in_reply_to, template_id, version, button_id)
    padding = data[pos:]
    if len(data) % PAD != 0 or len(padding) >= PAD:
        raise _malformed("padding length")
    if any(padding):
        raise _malformed("non-zero padding")
    if unknown_type:
        raise MessageDecryptionError("unsupported", "a newer value type")
    if isinstance(result, TemplateBody):
        values: list[TemplateValue] = []
        for name, type_code, raw in raw_values:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise _malformed("a value isn't UTF-8") from None
            type_name = TYPE_NAMES[type_code]
            if value_violation(type_name, text) is not None:
                raise _malformed(f"a {type_name} value isn't in its canonical form")
            values.append(TemplateValue(name, type_name, text))
        result = TemplateBody(
            direction, ids[0], ids[1], in_reply_to, template_id, version, result.template_digest, tuple(values)
        )
    return result


# --------------------------------------------------------------------------------------------- definitions (rule 5)


def placeholder_types(definition: Mapping[str, Any]) -> dict[str, str]:
    """``{name: type}`` of a definition's placeholders."""
    out: dict[str, str] = {}
    for item in definition.get("placeholders") or ():
        if isinstance(item, Mapping) and isinstance(item.get("name"), str) and isinstance(item.get("type"), str):
            out[item["name"]] = item["type"]
    return out


def template_message_violation(
    body: TemplateBody, template_id: str, version: int, definition: Mapping[str, Any], definition_digest: bytes
) -> str | None:
    """Rule 5 of §12 (without the rendered size, which depends on each platform's formatting): ``None`` when the
    body matches the message's plain metadata and the definition, else ``metadata``, ``digest``,
    ``missing_value``, ``unexpected_value``, ``wrong_type`` or ``invalid_value``."""
    if body.template_id != template_id or body.version != version:
        return "metadata"
    if definition.get("template_id") != template_id or definition.get("version") != version:
        return "metadata"
    if body.template_digest != definition_digest:
        return "digest"
    declared = placeholder_types(definition)
    given = {v.name: v for v in body.values}
    if any(name not in given for name in declared):
        return "missing_value"
    if any(name not in declared for name in given):
        return "unexpected_value"
    for name, item in given.items():
        if item.type != declared[name]:
            return "wrong_type"
        if value_violation(item.type, item.value) is not None:
            return "invalid_value"
    return None


# --------------------------------------------------------------------------------------------- links (§14)


def normalized_host(host: str) -> str | None:
    """The lower-cased host when it's ASCII labels of letters, digits and ``-`` (at least two labels, none empty,
    none starting or ending with ``-``, each ≤ 63, the whole ≤ 253), else ``None``."""
    lower = host.lower()
    if not lower or len(lower) > 253 or not re.fullmatch(r"[a-z0-9.-]+", lower):
        return None
    labels = lower.split(".")
    if len(labels) < 2 or any(not lab or len(lab) > 63 or lab[0] == "-" or lab[-1] == "-" for lab in labels):
        return None
    return lower


def host_allowed(host: str, domains: Sequence[str]) -> bool:
    for raw in domains:
        domain = normalized_host(raw)
        if domain is not None and (host == domain or host.endswith("." + domain)):
            return True
    return False


def link_allowed(url: str, domains: Sequence[str]) -> bool:
    """The apps' business link rule: written as ``https://`` (any case), no userinfo, no port but 443, a host of
    ASCII letters, digits, ``-`` and ``.`` equal to an approved domain or a subdomain of one."""
    scheme = "https://"
    if len(url) <= len(scheme) or url[: len(scheme)].lower() != scheme:
        return False
    rest = url[len(scheme) :]
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if not authority or "@" in authority:
        return False
    host_part = authority
    if ":" in authority:
        host_part, _, port = authority.partition(":")
        if port != "443":
            return False
    host = normalized_host(host_part)
    return host is not None and host_allowed(host, domains)


PLACEHOLDER_IN_TEXT = re.compile(r"\{\{([a-z][a-z0-9_]{0,31})\}\}")


def button_final_url(url_template: str, suffix: str | None) -> str:
    """A URL button's final URL: the template URL, its single trailing ``{{placeholder}}`` (if any) replaced by the
    ``url_suffix`` value. Raises ``ValueError`` when the template has a placeholder anywhere but at its end, or when
    a suffix is missing / given for a URL without a placeholder / not in its canonical form."""
    matches = list(PLACEHOLDER_IN_TEXT.finditer(url_template))
    if not matches:
        if suffix is not None:
            raise ValueError("this URL has no placeholder")
        return url_template
    if len(matches) > 1 or matches[0].end() != len(url_template):
        raise ValueError("a URL button's placeholder is only at its end")
    if suffix is None or value_violation("url_suffix", suffix) is not None:
        raise ValueError("the url_suffix value isn't valid")
    return url_template[: matches[0].start()] + suffix


# Endings a bare domain may have to count as a link (the apps' list); a value is also checked for any
# "scheme://" and "www.".
BARE_DOMAIN_ENDINGS = frozenset(
    "com net org info biz io ai co app dev me xyz tech online site store shop blog news tv cloud page live pro edu "
    "gov eu uk us ca au nz ie de fr es it pt nl be ch at se no dk fi cz gr ro jp kr in br mx ar cl pe uy bo ec ve cr "
    "pa gt hn sv ni do cu pr".split()
)
_URL_CHARS = r"[^\s<>\"]"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_LINK = re.compile(
    rf"(?i)(?:[a-z][a-z0-9+.-]*://|www\.){_URL_CHARS}+"
    rf"|{_LABEL}(?:\.{_LABEL})*\.([a-z]{{2,24}})(?::[0-9]{{1,5}})?(?:[/?#]{_URL_CHARS}*)?"
)
_TRAILING = ".,;:!?'\"’”»…)]}"


def find_links(text: str) -> list[str]:
    """What the apps would turn into a link (or more: the SDK errs on the side of finding one): any ``scheme://…``,
    ``www.…``, and bare domains whose last label is in :data:`BARE_DOMAIN_ENDINGS`. Trailing punctuation dropped."""
    out: list[str] = []
    for m in _LINK.finditer(text):
        ending = m.group(1)
        if ending is not None and ending.lower() not in BARE_DOMAIN_ENDINGS:
            continue
        link = m.group(0).rstrip(_TRAILING)
        if link:
            out.append(link)
    return out


def links_allowed(text: str, domains: Sequence[str]) -> bool:
    """T14: every link in a value must be ``https`` on an approved domain (bare domains and ``www.`` aren't https)."""
    return all(link_allowed(link, domains) for link in find_links(text))


# --------------------------------------------------------------------------------------------- language (T6)


def pick_language(available: Iterable[str], app_language: str | None, default_language: str | None) -> str | None:
    """The language to show: the app's → its sibling (en-US ↔ en-GB, es-ES ↔ es-419) → the template's default →
    the first of en-US, en-GB, es-ES, es-419 the template has. ``None`` when it has none of them."""
    have = set(available)
    if app_language in have:
        return app_language
    sibling = SIBLING_LANGUAGE.get(app_language or "")
    if sibling in have:
        return sibling
    if default_language in have:
        return default_language
    for language in LANGUAGES:
        if language in have:
            return language
    return None
