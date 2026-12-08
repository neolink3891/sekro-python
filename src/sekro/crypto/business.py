"""Sealing and opening business messages (§3): the SKRE v2 envelope with ``payload_type = 14``, exactly two
recipients, a signature by the sender's SIG key and a body bound to the business and the customer."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from ..errors import MessageDecryptionError
from . import envelope as env
from ._ec import public_from_x963, verify_raw, x963
from .body import DIRECTION_TO_BUSINESS, DIRECTION_TO_USER, PAYLOAD_TYPE, Body, decode_body, encode_body

ENVELOPE_MAX_BYTES = 8192
RECIPIENT_COUNT = 2


@dataclass(frozen=True)
class OpenedMessage:
    """A business message that passed every reading rule of §3."""

    message_id: bytes  # the envelope's message_id (bytes 7…22)
    direction: int
    business_id: str
    customer_ref: str
    in_reply_to: bytes | None  # None when the body's in_reply_to is all zeros
    text: str
    created_at_ms: int  # the sender's clock
    sender_sig_key_id: bytes
    key_version: int  # key_version of the recipient entry that opened it


def seal_business_message(
    *,
    direction: int,
    business_id: str,
    customer_ref: str,
    text: str,
    in_reply_to: bytes | None,
    sender_sig_private: ec.EllipticCurvePrivateKey,
    recipients: Sequence[env.Recipient],
    created_at_ms: int | None = None,
    randomness: env.SealRandomness | None = None,
) -> env.SealedParts:
    """Seals a business message. ``recipients`` = [the other party's KA key, the sender's own KA key] (§3 table); the
    signer id is the business id (direction 1) or the customer_ref (direction 2)."""
    if len(recipients) != RECIPIENT_COUNT:
        raise ValueError("a business message has exactly 2 recipients")
    body = encode_body(direction, business_id, customer_ref, text, in_reply_to)
    signer = business_id if direction == DIRECTION_TO_USER else customer_ref
    parts = env.seal(
        PAYLOAD_TYPE,
        body,
        sender_user_id=signer,
        sender_sig_private=sender_sig_private,
        recipients=recipients,
        created_at_ms=int(time.time() * 1000) if created_at_ms is None else created_at_ms,
        randomness=randomness,
    )
    if len(parts.envelope) > ENVELOPE_MAX_BYTES:  # pragma: no cover - 4,000 bytes of text always fit
        raise ValueError("envelope over 8 KiB")
    return parts


def open_business_message(
    data: bytes,
    *,
    ka_privates: Sequence[ec.EllipticCurvePrivateKey],
    signer_keys: Mapping[bytes, bytes],
    direction: int,
    business_id: str,
    customer_ref: str,
) -> OpenedMessage:
    """Opens and checks a business message (§3 reading rules, in order).

    ``signer_keys``: the signer's SIG public keys (X9.63) by their 16-byte key id: the business's key history for
    direction 1, the user's pairwise SIG key from the event for direction 2. ``business_id`` / ``customer_ref``: the
    thread's (what the server says this message belongs to). Raises :class:`MessageDecryptionError`."""
    if direction not in (DIRECTION_TO_USER, DIRECTION_TO_BUSINESS):
        raise ValueError("direction is 1 or 2")
    if len(data) > ENVELOPE_MAX_BYTES:
        raise MessageDecryptionError("malformed", "envelope over 8 KiB")
    parsed = env.parse(data)
    if len(parsed.entries) != RECIPIENT_COUNT:
        raise MessageDecryptionError("malformed", "a business message has exactly 2 recipients")
    # 1. Opens, and is a business message.
    inner = env.open_inner(data, ka_privates)
    if inner.payload_type != PAYLOAD_TYPE:
        raise MessageDecryptionError("unsupported", "not a business message")
    # 2. Signature by the signer's key at sender_sig_key_id.
    signer_x963 = signer_keys.get(inner.sender_sig_key_id)
    if signer_x963 is None:
        raise MessageDecryptionError("unverified_sender", "unknown signing key")
    try:
        signer = public_from_x963(signer_x963)
    except ValueError:
        raise MessageDecryptionError("unverified_sender", "invalid signing key") from None
    if not verify_raw(signer, inner.signature, inner.signed_message):
        raise MessageDecryptionError("unverified_sender", "bad signature")
    # 3. The signer is the thread's business (direction 1) or customer (direction 2).
    expected_signer = business_id if direction == DIRECTION_TO_USER else customer_ref
    if inner.sender_user_id != expected_signer:
        raise MessageDecryptionError("tampered", "signed by another party")
    # 4–5. Body and text rules, then the body's bindings.
    body: Body = decode_body(inner.body)
    if body.direction != direction or body.business_id != business_id or body.customer_ref != customer_ref:
        raise MessageDecryptionError("tampered", "bound to another thread")
    return OpenedMessage(
        message_id=inner.message_id,
        direction=body.direction,
        business_id=body.business_id,
        customer_ref=body.customer_ref,
        in_reply_to=None if body.in_reply_to == bytes(16) else body.in_reply_to,
        text=body.text,
        created_at_ms=inner.created_at_ms,
        sender_sig_key_id=inner.sender_sig_key_id,
        key_version=inner.key_version,
    )


def public_x963(key: ec.EllipticCurvePrivateKey) -> bytes:
    return x963(key.public_key())
