"""Message templates (``client.templates``): approved wording, typed placeholders and buttons, reviewed by Sekro and
signed by their digest. Sekro sees which approved template was used, never the details inside it.

``client.templates.get("order_ready")`` fetches a definition and checks that SHA-256 of its canonical JSON equals the
``template_digest`` the API names; :meth:`Template.render` shows what a user would read.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, tzinfo
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any, Literal, Protocol

from ._http import Retry, path_segment
from .crypto.jcs import template_digest
from .crypto.template import (
    AMOUNT_FORM,
    DATETIME_FORM,
    LANGUAGES,
    MAX_VALUES,
    PLACEHOLDER_IN_TEXT,
    TemplateValue,
    button_final_url,
    currency_decimals,
    link_allowed,
    links_allowed,
    pick_language,
    value_violation,
)
from .errors import APIError, TemplateIntegrityError, TemplateValueError
from .types import parse_optional_datetime

if TYPE_CHECKING:
    from .client import Client

MAX_RENDERED_BYTES = 4000
CURRENT_TTL_SECONDS = 60.0
VERSION_TTL_SECONDS = 600.0
CACHE_MAX = 512


@dataclass(frozen=True)
class Amount:
    """A money amount for an ``amount`` placeholder: ``Amount("24.50", "EUR")``. ``value`` is a ``str``, ``int`` or
    ``Decimal`` (never a float); at most as many decimals as the currency has (ISO 4217), padded to them when sent."""

    value: str | int | Decimal
    currency: str


@dataclass(frozen=True)
class Placeholder:
    name: str
    type: str  # text | name | reference | number | amount | date | datetime | url_suffix


@dataclass(frozen=True)
class TemplateButton:
    id: str
    type: str  # quick_reply | url
    url: str | None = None  # url buttons: https on an approved domain, optionally ending with {{placeholder}}


@dataclass(frozen=True)
class TemplateSummary:
    """An entry of ``GET /v1/templates``."""

    template_id: str
    name: str
    category: str
    current_version: int | None
    languages: tuple[str, ...]
    retired_at: datetime | None

    @classmethod
    def from_api(cls, data: Any) -> TemplateSummary:
        if not isinstance(data, Mapping):
            raise ValueError("expected an object")
        current = data.get("current_version")
        return cls(
            str(data["template_id"]),
            str(data["name"]),
            str(data.get("category", "")),
            int(current) if current is not None else None,
            tuple(str(x) for x in data.get("languages") or ()),
            parse_optional_datetime(data.get("retired_at")),
        )


# --------------------------------------------------------------------------------------------- values → canonical


def _number_text(value: Decimal) -> str:
    if not value.is_finite():
        raise ValueError
    text = format(value, "f")
    return "0" if text in ("-0", "0") else text


def _decimals(text: str) -> int:
    return len(text.partition(".")[2])


def canonical_value(name: str, type_name: str, value: Any) -> str:
    """The canonical string (§2.2) for a Python value; raises :class:`TemplateValueError`."""
    if type_name in ("text", "name", "reference", "url_suffix"):
        if not isinstance(value, str):
            raise TemplateValueError(name, "wrong_type")
        text = value
    elif type_name == "number":
        if isinstance(value, bool) or not isinstance(value, (int, Decimal, str)):
            raise TemplateValueError(name, "wrong_type")
        if isinstance(value, str):
            text = value
        else:
            try:
                text = _number_text(Decimal(value))
            except (ValueError, InvalidOperation):
                raise TemplateValueError(name, "invalid_value") from None
            if _decimals(text) > 6:
                raise TemplateValueError(name, "too_many_decimals")
    elif type_name == "amount":
        if isinstance(value, str):
            text = value
        elif isinstance(value, Amount):
            currency = value.currency.upper() if isinstance(value.currency, str) else ""
            if not re.fullmatch(r"[A-Z]{3}", currency):
                raise TemplateValueError(name, "invalid_value")
            if isinstance(value.value, (bool, float)) or not isinstance(value.value, (int, Decimal, str)):
                raise TemplateValueError(name, "wrong_type")
            try:
                number = Decimal(value.value)
                digits = _number_text(number)
            except (ValueError, InvalidOperation):
                raise TemplateValueError(name, "invalid_value") from None
            places = currency_decimals(currency)
            if _decimals(digits) > places:
                raise TemplateValueError(name, "too_many_decimals")
            text = _number_text(number.quantize(Decimal(1).scaleb(-places))) + " " + currency
        else:
            raise TemplateValueError(name, "wrong_type")
    elif type_name == "date":
        if isinstance(value, datetime) or not isinstance(value, (date, str)):
            raise TemplateValueError(name, "wrong_type")
        text = value if isinstance(value, str) else value.isoformat()
    elif type_name == "datetime":
        if isinstance(value, str):
            text = value
        elif isinstance(value, datetime):
            offset = value.utcoffset()
            if offset is None:
                raise TemplateValueError(name, "naive_datetime")
            if offset % timedelta(minutes=1):
                raise TemplateValueError(name, "invalid_value")
            whole = value.replace(microsecond=0)
            text = whole.strftime("%Y-%m-%dT%H:%M:%S")
            if not offset:
                text += "Z"
            else:
                minutes = int(offset.total_seconds() // 60)
                sign = "+" if minutes >= 0 else "-"
                text += f"{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"
            if whole.year < 1000:
                raise TemplateValueError(name, "invalid_value")
        else:
            raise TemplateValueError(name, "wrong_type")
    else:
        raise TemplateValueError(name, "unknown_type")
    reason = value_violation(type_name, text)
    if reason is not None:
        raise TemplateValueError(name, reason)
    return text


# --------------------------------------------------------------------------------------------- rendering

_MONTHS = {
    "en": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
    "es": ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sept", "oct", "nov", "dic"),
}
_REPLY_WITH = {"en": "Reply with:", "es": "Responde con:"}


def _format_number(text: str, language: str) -> str:
    negative = text.startswith("-")
    whole, _, fraction = text.lstrip("-").partition(".")
    group, decimal = (".", ",") if language == "es-ES" else (",", ".")
    min_digits = 5 if language == "es-ES" else 4
    if len(whole) >= min_digits:
        chunks = []
        while whole:
            chunks.append(whole[-3:])
            whole = whole[:-3]
        whole = group.join(reversed(chunks))
    out = whole + (decimal + fraction if fraction else "")
    return "-" + out if negative else out


def _format_date(day: date, language: str) -> str:
    month = _MONTHS[language[:2]][day.month - 1]
    if language == "en-US":
        return f"{month} {day.day}, {day.year}"
    return f"{day.day} {month} {day.year}"


def _format_value(item: TemplateValue, language: str, tz: tzinfo | None) -> str:
    if item.type == "number":
        return _format_number(item.value, language)
    if item.type == "amount":
        m = AMOUNT_FORM.fullmatch(item.value)
        assert m is not None
        number, currency = item.value.rsplit(" ", 1)
        places = currency_decimals(currency)
        padded = _number_text(Decimal(number).quantize(Decimal(1).scaleb(-places))) if places else number
        return f"{_format_number(padded, language)} {currency}"
    if item.type == "date":
        return _format_date(date.fromisoformat(item.value), language)
    if item.type == "datetime":
        m = DATETIME_FORM.fullmatch(item.value)
        assert m is not None
        moment = datetime.fromisoformat(item.value.replace("Z", "+00:00"))
        if tz is not None:
            moment = moment.astimezone(tz)
            label = moment.tzname() or "UTC"
        else:
            offset = moment.utcoffset() or timedelta(0)
            label = "UTC" if not offset else "UTC" + item.value[19:]
        if language == "en-US":
            hour = moment.hour % 12 or 12
            clock = f"{hour}:{moment.minute:02d} {'AM' if moment.hour < 12 else 'PM'}"
        else:
            clock = f"{moment.hour:02d}:{moment.minute:02d}"
        return f"{_format_date(moment.date(), language)}, {clock} {label}"
    return item.value


# --------------------------------------------------------------------------------------------- the template


@dataclass(frozen=True)
class Template:
    """An approved template version (``GET /v1/templates/{id or name}``), its digest checked."""

    definition: Mapping[str, Any] = field(repr=False)
    template_digest: str  # 64 lower-case hex characters
    status: str
    sendable_until: datetime | None
    link_domains: tuple[str, ...] = ()

    @classmethod
    def from_api(cls, data: Any) -> Template:
        """Builds a template from the API's answer, checking ``SHA-256(JCS(definition)) == template_digest``."""
        if not isinstance(data, Mapping) or not isinstance(data.get("definition"), Mapping):
            raise TemplateIntegrityError("the template answer has no definition")
        definition = data["definition"]
        claimed = data.get("template_digest")
        try:
            actual = template_digest(definition).hex()
        except ValueError:
            raise TemplateIntegrityError("the template definition isn't canonicalizable JSON") from None
        if not isinstance(claimed, str) or claimed.lower() != actual:
            raise TemplateIntegrityError("the template definition doesn't match its template_digest")
        template = cls(
            definition,
            actual,
            str(data.get("status", "")),
            parse_optional_datetime(data.get("sendable_until")),
            tuple(str(d) for d in data.get("link_domains") or ()),
        )
        try:
            template._check_shape()
        except (KeyError, TypeError, ValueError):
            raise TemplateIntegrityError("the template definition isn't usable") from None
        return template

    def _check_shape(self) -> None:
        d = self.definition
        if not isinstance(d["template_id"], str) or not isinstance(d["name"], str):
            raise ValueError
        if isinstance(d["version"], bool) or not isinstance(d["version"], int):
            raise ValueError
        self.placeholders  # noqa: B018 - parses them
        self.buttons  # noqa: B018
        if not self.languages:
            raise ValueError

    # ------------------------------------------------------------------ fields

    @property
    def template_id(self) -> str:
        return str(self.definition["template_id"])

    @property
    def version(self) -> int:
        return int(self.definition["version"])

    @property
    def name(self) -> str:
        return str(self.definition["name"])

    @property
    def business_id(self) -> str:
        return str(self.definition.get("business_id", ""))

    @property
    def category(self) -> str:
        return str(self.definition.get("category", ""))

    @property
    def default_language(self) -> str | None:
        value = self.definition.get("default_language")
        return value if isinstance(value, str) else None

    @property
    def digest_bytes(self) -> bytes:
        return bytes.fromhex(self.template_digest)

    @property
    def placeholders(self) -> tuple[Placeholder, ...]:
        return tuple(Placeholder(str(p["name"]), str(p["type"])) for p in self.definition.get("placeholders") or ())

    @property
    def buttons(self) -> tuple[TemplateButton, ...]:
        return tuple(
            TemplateButton(str(b["id"]), str(b["type"]), str(b["url"]) if b.get("url") is not None else None)
            for b in self.definition.get("buttons") or ()
        )

    @property
    def languages(self) -> tuple[str, ...]:
        locs = self.definition.get("localizations") or {}
        return tuple(lang for lang in LANGUAGES if lang in locs) + tuple(
            sorted(lang for lang in locs if lang not in LANGUAGES)
        )

    def quick_reply_ids(self) -> frozenset[str]:
        return frozenset(b.id for b in self.buttons if b.type == "quick_reply")

    def same_placeholders(self, other: Template) -> bool:
        return sorted((p.name, p.type) for p in self.placeholders) == sorted(
            (p.name, p.type) for p in other.placeholders
        )

    # ------------------------------------------------------------------ values

    def canonical_values(self, values: Mapping[str, Any]) -> tuple[TemplateValue, ...]:
        """Converts and checks ``values`` (§7.1): exactly the declared placeholders, each in its canonical form,
        links only ``https`` on the business's approved link domains, URL buttons that stay on them, and a rendering
        of at most 4,000 bytes in every language. Sorted by name. Raises :class:`TemplateValueError`."""
        if not isinstance(values, Mapping):
            raise TypeError("values must be a mapping of placeholder name to value")
        declared = {p.name: p.type for p in self.placeholders}
        for name in values:
            if name not in declared:
                raise TemplateValueError(str(name), "unexpected")
        for name in declared:
            if name not in values:
                raise TemplateValueError(name, "missing")
        if len(declared) > MAX_VALUES:
            raise TemplateValueError(None, "too_many_values")
        out: list[TemplateValue] = []
        for name in sorted(declared):
            type_name = declared[name]
            text = canonical_value(name, type_name, values[name])
            if type_name in ("text", "name", "reference") and not links_allowed(text, self.link_domains):
                raise TemplateValueError(name, "link_not_allowed")
            out.append(TemplateValue(name, type_name, text))
        by_name = {v.name: v.value for v in out}
        for button in self.buttons:
            if button.type != "url" or button.url is None:
                continue
            m = PLACEHOLDER_IN_TEXT.search(button.url)
            suffix_name = m.group(1) if m else None
            try:
                final = button_final_url(button.url, by_name.get(suffix_name) if suffix_name else None)
            except ValueError:
                raise TemplateValueError(suffix_name, "url_not_allowed") from None
            if not link_allowed(final, self.link_domains):
                raise TemplateValueError(suffix_name, "url_not_allowed")
        for language in self.languages:
            if len(self._render(tuple(out), language, None, False).encode("utf-8")) > MAX_RENDERED_BYTES:
                raise TemplateValueError(None, "rendered_too_long")
        return tuple(out)

    # ------------------------------------------------------------------ rendering

    def pick_language(self, app_language: str | None = None) -> str:
        """The language a user with ``app_language`` sees (T6): theirs → its sibling (en-US ↔ en-GB,
        es-ES ↔ es-419) → the template's default → the first of en-US, en-GB, es-ES, es-419 it has."""
        chosen = pick_language(self.languages, app_language, self.default_language)
        return chosen if chosen is not None else self.languages[0]

    def render(
        self,
        values: Mapping[str, Any],
        language: str | None = None,
        *,
        tz: tzinfo | None = None,
        include_buttons: bool = True,
    ) -> str:
        """The plain text a user would see, for previews, your own logs and the plain-text fallback: header, body and
        footer separated by blank lines, then (``include_buttons``) the quick replies as "Reply with: A / B" and each
        URL button as "Label: https://…". ``language`` picks the wording with the T6 fallback (default: the
        template's default language). Numbers and dates are formatted simply for that language (the apps use the
        device's locale data and time zone); a date-time is shown in ``tz`` when given, else in its own offset."""
        return self._render(self.canonical_values(values), self.pick_language(language), tz, include_buttons)

    def _render(
        self, values: tuple[TemplateValue, ...], language: str, tz: tzinfo | None, include_buttons: bool
    ) -> str:
        loc = (self.definition.get("localizations") or {}).get(language) or {}
        by_name = {v.name: v for v in values}

        def fill(text: str) -> str:
            def one(m: re.Match[str]) -> str:
                item = by_name.get(m.group(1))
                return m.group(0) if item is None else _format_value(item, language, tz)

            return PLACEHOLDER_IN_TEXT.sub(one, text)

        parts = [fill(str(loc[key])) for key in ("header", "body") if isinstance(loc.get(key), str) and loc[key]]
        if isinstance(loc.get("footer"), str) and loc["footer"]:
            parts.append(str(loc["footer"]))
        if include_buttons and self.buttons:
            labels = [str(x) for x in loc.get("buttons") or ()]
            replies: list[str] = []
            links: list[str] = []
            for i, button in enumerate(self.buttons):
                label = labels[i] if i < len(labels) else button.id
                if button.type == "quick_reply":
                    replies.append(label)
                elif button.type == "url" and button.url is not None:
                    m = PLACEHOLDER_IN_TEXT.search(button.url)
                    item = by_name.get(m.group(1)) if m else None
                    try:
                        links.append(f"{label}: {button_final_url(button.url, item.value if item else None)}")
                    except ValueError:
                        continue
            lines = []
            if replies:
                lines.append(f"{_REPLY_WITH.get(language[:2], _REPLY_WITH['en'])} {' / '.join(replies)}")
            lines += links
            if lines:
                parts.append("\n".join(lines))
        return "\n\n".join(parts)


# --------------------------------------------------------------------------------------------- client.templates


class TemplateSource(Protocol):
    """What reading ``message.button`` needs: ``client.templates`` or anything with the same ``get``."""

    def get(self, name_or_id: str, version: int | None = None) -> Template: ...


class Templates:
    """``client.templates``: list and read this business's templates (the Business Suite authors them)."""

    def __init__(self, client: Client) -> None:
        self._client = client
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[str, int | None], tuple[float, Template]] = OrderedDict()

    def list(self, status: Literal["approved", "all"] = "approved") -> tuple[TemplateSummary, ...]:
        """``GET /v1/templates``: the approved templates (``status="all"``: every one, retired included)."""
        if status not in ("approved", "all"):
            raise ValueError('status is "approved" or "all"')
        _, data = self._client._http.request(
            "GET", "/v1/templates", route="/v1/templates", retry=Retry.SAFE, params={"status": status}
        )
        items = data.get("templates") if isinstance(data, Mapping) else data
        try:
            if not isinstance(items, list):
                raise ValueError("expected a list")
            return tuple(TemplateSummary.from_api(item) for item in items)
        except (ValueError, KeyError, TypeError):
            raise APIError(200, "invalid_response", "unexpected templates response") from None

    def _cached(self, key: tuple[str, int | None]) -> Template | None:
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            if time.monotonic() >= entry[0]:
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return entry[1]

    def _store(self, key: tuple[str, int | None], template: Template) -> None:
        now = time.monotonic()
        with self._lock:
            entries = [(key, CURRENT_TTL_SECONDS if key[1] is None else VERSION_TTL_SECONDS)]
            entries += [
                ((ident, template.version), VERSION_TTL_SECONDS) for ident in (template.template_id, template.name)
            ]
            for k, ttl in entries:
                self._cache[k] = (now + ttl, template)
                self._cache.move_to_end(k)
            while len(self._cache) > CACHE_MAX:
                self._cache.popitem(last=False)

    def forget(self, name_or_id: str | None = None) -> None:
        """Drops cached templates (one id or name, or all)."""
        with self._lock:
            if name_or_id is None:
                self._cache.clear()
            else:
                for k in [k for k, (_, t) in self._cache.items() if name_or_id in (k[0], t.template_id, t.name)]:
                    del self._cache[k]

    def get(self, name_or_id: str, version: int | None = None, *, refresh: bool = False) -> Template:
        """``GET /v1/templates/{id or name}?version=``: the current approved version by default. The definition is
        checked against its digest (else :class:`~sekro.errors.TemplateIntegrityError`) and cached (a version for 10
        minutes, "the current one" for 60 seconds). Unknown → :class:`~sekro.errors.TemplateNotFound`."""
        if not isinstance(name_or_id, str) or not name_or_id:
            raise ValueError("name_or_id is a template name or a tpl_ id")
        if version is not None and (isinstance(version, bool) or not isinstance(version, int) or version < 1):
            raise ValueError("version is a positive integer")
        key = (name_or_id, version)
        if not refresh:
            cached = self._cached(key)
            if cached is not None:
                return cached
        _, data = self._client._http.request(
            "GET",
            f"/v1/templates/{path_segment(name_or_id)}",
            route="/v1/templates/{template}",
            retry=Retry.SAFE,
            params={"version": version} if version is not None else None,
        )
        template = Template.from_api(data)
        asked = template.template_id if name_or_id.startswith("tpl_") else template.name
        if asked != name_or_id or (version is not None and template.version != version):
            raise TemplateIntegrityError("the API returned another template than the one asked for")
        business_id = self._client.business_id
        if business_id and template.business_id != business_id:
            raise TemplateIntegrityError("the template belongs to another business")
        self._store(key, template)
        return template


__all__ = [
    "Amount",
    "Placeholder",
    "Template",
    "TemplateButton",
    "TemplateSource",
    "TemplateSummary",
    "Templates",
    "canonical_value",
]
