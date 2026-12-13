"""The send digest (ENVELOPE.md § Send digest): a keyed digest of a business message's plaintext, sent with it so the
API can recognise a retry that was encrypted again (new ciphertext, same message) without learning anything about the
content: Sekro never has the key, and only compares two digests of the same ``client_message_id`` for equality.

``K = HKDF-SHA256(ikm = SIG private scalar (32 bytes), salt = "sekro/v2/send-digest-key",
info = u8(len(business_id)) ‖ business_id, L = 32)``

``digest = base64url_nopad(HMAC-SHA256(K, "sekro/v2/send-digest" ‖ u8(len(client_message_id)) ‖ client_message_id ‖
u8(len(customer_ref)) ‖ customer_ref ‖ in_reply_to (16 bytes; zeros when none) ‖ UTF-8(text)))``: 43 characters.

Template messages (§9.1) use the label ``"sekro/v2/send-digest-template"`` and, in place of the text, the kind-2 section
of the body (template_id … the last value), so a text and a template can never share a digest.
"""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import ec

from ._ec import hkdf_sha256

KEY_SALT = b"sekro/v2/send-digest-key"
LABEL = b"sekro/v2/send-digest"
TEMPLATE_LABEL = b"sekro/v2/send-digest-template"


def _short(value: str, what: str) -> bytes:
    raw = value.encode("utf-8")
    if not 1 <= len(raw) <= 255:
        raise ValueError(f"{what} is 1…255 bytes")
    return bytes([len(raw)]) + raw


def send_digest_key(sig_private: ec.EllipticCurvePrivateKey, business_id: str) -> bytes:
    scalar = sig_private.private_numbers().private_value.to_bytes(32, "big")
    return hkdf_sha256(scalar, KEY_SALT, _short(business_id, "business_id"), 32)


def _digest(
    key: bytes, label: bytes, client_message_id: str, customer_ref: str, in_reply_to: bytes | None, content: bytes
) -> str:
    reply = in_reply_to if in_reply_to is not None else bytes(16)
    if len(reply) != 16:
        raise ValueError("in_reply_to is 16 bytes")
    message = (
        label + _short(client_message_id, "client_message_id") + _short(customer_ref, "customer_ref") + reply + content
    )
    mac = hmac.new(key, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def send_digest(key: bytes, client_message_id: str, customer_ref: str, in_reply_to: bytes | None, text: str) -> str:
    return _digest(key, LABEL, client_message_id, customer_ref, in_reply_to, text.encode("utf-8"))


def send_digest_template(
    key: bytes, client_message_id: str, customer_ref: str, in_reply_to: bytes | None, section: bytes
) -> str:
    """The template variant: ``section`` = the body's kind-2 section, from ``template_id`` to the last value
    (:func:`sekro.crypto.template.encode_template_section`)."""
    if not section:
        raise ValueError("the template section is empty")
    return _digest(key, TEMPLATE_LABEL, client_message_id, customer_ref, in_reply_to, section)
