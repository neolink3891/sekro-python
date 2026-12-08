"""P-256 helpers shared by the formats (STEGO_FORMAT §2, CRYPTO_FORMATS §1–§2)."""

from __future__ import annotations

import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()
#: The order n of P-256.
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def x963(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """X9.63 uncompressed point: 65 bytes, ``04 ‖ X ‖ Y``."""
    return public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_id(public_x963: bytes) -> str:
    """``hex(SHA-256(x963)[0..16))``, lowercase."""
    return hashlib.sha256(public_x963).digest()[:16].hex()


def key_id_bytes(public_x963: bytes) -> bytes:
    return hashlib.sha256(public_x963).digest()[:16]


def public_from_x963(data: bytes) -> ec.EllipticCurvePublicKey:
    """Parses a 65-byte uncompressed P-256 point (raises ``ValueError`` for anything else)."""
    if len(data) != 65 or data[0] != 0x04:
        raise ValueError("not an uncompressed P-256 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)


def private_from_scalar(scalar: int) -> ec.EllipticCurvePrivateKey:
    if not 1 <= scalar < P256_ORDER:
        raise ValueError("scalar out of range")
    return ec.derive_private_key(scalar, CURVE)


def private_from_raw(raw: bytes) -> ec.EllipticCurvePrivateKey:
    if len(raw) != 32:
        raise ValueError("a P-256 private key is 32 bytes")
    return private_from_scalar(int.from_bytes(raw, "big"))


def private_raw(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_numbers().private_value.to_bytes(32, "big")


def is_p256(key: object) -> bool:
    return isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and isinstance(
        key.curve, ec.SECP256R1
    )


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(hashes.SHA256(), length, salt, info).derive(ikm)


def sign_raw(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """ECDSA-P256-SHA256, raw 64-byte ``r ‖ s``."""
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_raw(key: ec.EllipticCurvePublicKey, signature: bytes, message: bytes) -> bool:
    if len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        return False
    try:
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def b64encode(data: bytes) -> str:
    """Standard alphabet with padding, no line breaks (CRYPTO_FORMATS §1)."""
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    """Strict standard base64 (raises ``ValueError``)."""
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64") from exc
