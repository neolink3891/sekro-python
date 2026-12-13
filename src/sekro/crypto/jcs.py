"""RFC 8785 JSON Canonicalization Scheme (JCS) for the values a template definition holds, and the template digest
(``docs/MESSAGE_FORMAT.md`` §11).

Supported: objects (string keys), arrays, strings, integers of at most 2⁵³ − 1 in magnitude, ``true`` / ``false`` /
``null``. Anything else (floats, larger integers, non-string keys, lone surrogates) raises ``ValueError``: a template
definition never holds them, and refusing is safer than guessing ECMAScript's number formatting.

- Object members are sorted by their keys' UTF-16 code units (RFC 8785 §3.2.3), compared as unsigned integers.
- Strings are serialised as ECMAScript's ``JSON.stringify`` does: ``"`` and ``\\`` escaped, U+0008 / 0009 / 000A /
  000C / 000D as ``\\b \\t \\n \\f \\r``, every other code point below U+0020 as ``\\u00xx`` (lower-case hex), and
  everything else (non-ASCII included) as is, in UTF-8.
- No whitespace anywhere.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1
_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _string(value: str, out: list[str]) -> None:
    out.append('"')
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("JCS: a string holds a lone surrogate")
        short = _SHORT_ESCAPES.get(cp)
        if short is not None:
            out.append(short)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')


def _utf16_key(key: str) -> bytes:
    return key.encode("utf-16-be", errors="surrogatepass")


def _value(value: Any, out: list[str], depth: int) -> None:
    if depth > 32:
        raise ValueError("JCS: nested too deeply")
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("JCS: integer out of range")
        out.append(str(int(value)))
    elif isinstance(value, str):
        _string(value, out)
    elif isinstance(value, Mapping):
        if any(not isinstance(k, str) for k in value):
            raise ValueError("JCS: object keys must be strings")
        out.append("{")
        for i, key in enumerate(sorted(value, key=_utf16_key)):
            if i:
                out.append(",")
            _string(key, out)
            out.append(":")
            _value(value[key], out, depth + 1)
        out.append("}")
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _value(item, out, depth + 1)
        out.append("]")
    else:
        raise ValueError(f"JCS: unsupported value of type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """The RFC 8785 canonical UTF-8 bytes of ``value`` (the restricted shape above)."""
    out: list[str] = []
    _value(value, out, 0)
    return "".join(out).encode("utf-8")


def template_digest(definition: Mapping[str, Any]) -> bytes:
    """``SHA-256(JCS(definition))``: 32 bytes (the body carries them raw; JSON carries them as 64 lower-case hex)."""
    return hashlib.sha256(canonicalize(definition)).digest()
