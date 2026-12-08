"""The business message body (``payload_type = 14``, §3) and the text rule.

Body (big-endian): ``body_version 0x01 ‖ direction (1 business → user, 2 user → business) ‖ u8 len ‖ business_id
(ASCII 1…64) ‖ u8 len ‖ customer_ref (ASCII 1…64) ‖ in_reply_to (16, zeros = none) ‖ u16 len ‖ text (UTF-8 1…4,000)
‖ zero padding to the next multiple of 256``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..errors import InvalidText, MessageDecryptionError, TextTooLong

PAYLOAD_TYPE = 14
BODY_VERSION = 0x01
DIRECTION_TO_USER = 1
DIRECTION_TO_BUSINESS = 2
MAX_TEXT_BYTES = 4000
MAX_TEXT_CODE_POINTS = 1000
NO_REPLY = bytes(16)
PAD = 256


def _refused_code_point(cp: int) -> bool:
    return cp <= 0x09 or 0x0B <= cp <= 0x1F or 0x7F <= cp <= 0x9F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069


def text_rule_violation(data: bytes) -> str | None:
    """The byte-level text rule (§3 step 5). ``None`` when ``data`` is acceptable, else a short reason."""
    if not data:
        return "empty"
    if len(data) > MAX_TEXT_BYTES:
        return "too_long"
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "not_utf8"
    for ch in text:
        cp = ord(ch)
        if _refused_code_point(cp):
            return "bidi_override" if cp >= 0x202A else "control_character"
    return None


def check_text(text: str) -> bytes:
    """The SDK's check before sealing: at most 1,000 code points, then the §3 text rule. Returns the UTF-8 bytes.

    Raises :class:`~sekro.errors.TextTooLong` or :class:`~sekro.errors.InvalidText` (both ``ValueError``s)."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if len(text) > MAX_TEXT_CODE_POINTS:
        raise TextTooLong(f"text is over {MAX_TEXT_CODE_POINTS} characters")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidText("text isn't valid Unicode (lone surrogate)") from None
    reason = text_rule_violation(data)
    if reason == "too_long":
        raise TextTooLong(f"text is over {MAX_TEXT_BYTES} bytes of UTF-8")
    if reason is not None:
        raise InvalidText(f"text refused: {reason.replace('_', ' ')}")
    return data


def _id_bytes(value: str, what: str) -> bytes:
    try:
        data = value.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(f"{what} must be ASCII") from None
    if not 1 <= len(data) <= 64:
        raise ValueError(f"{what} is 1…64 characters")
    return data


@dataclass(frozen=True)
class Body:
    direction: int
    business_id: str
    customer_ref: str
    in_reply_to: bytes  # 16 bytes; zeros = none
    text: str


def encode_body(
    direction: int, business_id: str, customer_ref: str, text: str, in_reply_to: bytes | None = None
) -> bytes:
    if direction not in (DIRECTION_TO_USER, DIRECTION_TO_BUSINESS):
        raise ValueError("direction is 1 or 2")
    bid, ref = _id_bytes(business_id, "business_id"), _id_bytes(customer_ref, "customer_ref")
    reply = NO_REPLY if in_reply_to is None else in_reply_to
    if len(reply) != 16:
        raise ValueError("in_reply_to is 16 bytes")
    data = text.encode("utf-8")
    reason = text_rule_violation(data)
    if reason is not None:
        raise (TextTooLong if reason == "too_long" else InvalidText)(f"text refused: {reason.replace('_', ' ')}")
    body = (
        bytes([BODY_VERSION, direction, len(bid)])
        + bid
        + bytes([len(ref)])
        + ref
        + reply
        + struct.pack(">H", len(data))
        + data
    )
    return body + bytes(-len(body) % PAD)


def _malformed(why: str) -> MessageDecryptionError:
    return MessageDecryptionError("malformed", f"malformed body: {why}")


def decode_body(data: bytes) -> Body:
    """Reads a body with every rule of §3 step 4–5. ``body_version`` ≥ 2 → ``unsupported``; anything wrong →
    ``malformed``."""
    if not data:
        raise _malformed("empty")
    version = data[0]
    if version == 0:
        raise _malformed("body_version 0")
    if version >= 2:
        raise MessageDecryptionError("unsupported", "a newer body layout")
    pos = 1

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(data):
            raise _malformed("truncated")
        out = data[pos : pos + n]
        pos += n
        return out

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
    text_len = struct.unpack(">H", take(2))[0]
    if not 1 <= text_len <= MAX_TEXT_BYTES:
        raise _malformed("text length")
    raw_text = take(text_len)
    reason = text_rule_violation(raw_text)
    if reason is not None:
        raise _malformed(f"text ({reason})")
    padding = data[pos:]
    if len(data) % PAD != 0 or len(padding) >= PAD:
        raise _malformed("padding length")
    if any(padding):
        raise _malformed("non-zero padding")
    return Body(direction, ids[0], ids[1], in_reply_to, raw_text.decode("utf-8"))
