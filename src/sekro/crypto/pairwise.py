"""Business key formats: the user's pairwise key per business (§2.2) and the proofs of possession (§2.1, §2.2).

The SDK never holds a user's account key: :func:`derive_pairwise` is here so the format is complete and checked
against the shared vectors (the apps derive the same keys on the device).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from ._ec import P256_ORDER, hkdf_sha256, key_id, private_from_scalar, x963

PAIRWISE_SALT = b"sekro/v2/bizkey"
PAIRWISE_INFO_KA = b"sekro/v2/bizkey/ka"
PAIRWISE_INFO_SIG = b"sekro/v2/bizkey/sig"
PAIRWISE_OKM_LEN = 48
REGISTER_LABEL = b"sekro/v2/bizkey-register"
USER_KEY_LABEL = b"sekro/v2/bizkey-user"


def _ascii_id(value: str, what: str) -> bytes:
    try:
        data = value.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(f"{what} must be ASCII") from None
    if not 1 <= len(data) <= 64:
        raise ValueError(f"{what} is 1…64 characters")
    return data


def pairwise_context(business_id: str, key_version: int) -> bytes:
    """``u8(len(business_id)) ‖ business_id ‖ u16(key_version)``."""
    bid = _ascii_id(business_id, "business_id")
    if not 0 <= key_version <= 0xFFFF:
        raise ValueError("key_version is a u16")
    return bytes([len(bid)]) + bid + struct.pack(">H", key_version)


def reduce_scalar(okm: bytes) -> int:
    """``d = (OS2IP(okm) mod (n − 1)) + 1``: always a valid P-256 private scalar (1 … n − 1)."""
    if len(okm) != PAIRWISE_OKM_LEN:
        raise ValueError("okm is 48 bytes")
    return int.from_bytes(okm, "big") % (P256_ORDER - 1) + 1


@dataclass(frozen=True)
class PairwiseKeys:
    """A user's pairwise key pair set for one business (both private keys: test and vector use only)."""

    business_id: str
    key_version: int
    okm_ka: bytes
    okm_sig: bytes
    ka_private: ec.EllipticCurvePrivateKey
    sig_private: ec.EllipticCurvePrivateKey

    @property
    def ka_public_x963(self) -> bytes:
        return x963(self.ka_private.public_key())

    @property
    def sig_public_x963(self) -> bytes:
        return x963(self.sig_private.public_key())

    @property
    def ka_key_id(self) -> str:
        return key_id(self.ka_public_x963)

    @property
    def sig_key_id(self) -> str:
        return key_id(self.sig_public_x963)

    def __repr__(self) -> str:
        return f"PairwiseKeys(key_version={self.key_version}, ka_key_id={self.ka_key_id!r})"


def derive_pairwise(account_ka_private: bytes, business_id: str, key_version: int) -> PairwiseKeys:
    """§2.2: HKDF-SHA256(IKM = the account's 32-byte KA private scalar, salt "sekro/v2/bizkey",
    info = "sekro/v2/bizkey/ka" | "sekro/v2/bizkey/sig" ‖ ctx, L = 48), then :func:`reduce_scalar`."""
    if len(account_ka_private) != 32:
        raise ValueError("the account KA private key is a 32-byte scalar")
    ctx = pairwise_context(business_id, key_version)
    okm_ka = hkdf_sha256(account_ka_private, PAIRWISE_SALT, PAIRWISE_INFO_KA + ctx, PAIRWISE_OKM_LEN)
    okm_sig = hkdf_sha256(account_ka_private, PAIRWISE_SALT, PAIRWISE_INFO_SIG + ctx, PAIRWISE_OKM_LEN)
    return PairwiseKeys(
        business_id,
        key_version,
        okm_ka,
        okm_sig,
        private_from_scalar(reduce_scalar(okm_ka)),
        private_from_scalar(reduce_scalar(okm_sig)),
    )


def user_key_proof_message(business_id: str, key_version: int, ka_x963: bytes, sig_x963: bytes) -> bytes:
    """What the app signs (pairwise SIG key and account SIG key) when it publishes its pairwise keys:
    ``"sekro/v2/bizkey-user" ‖ ctx ‖ ka_x963 ‖ sig_x963``."""
    return USER_KEY_LABEL + pairwise_context(business_id, key_version) + ka_x963 + sig_x963


def registration_proof_message(business_id: str, ka_x963: bytes, sig_x963: bytes) -> bytes:
    """§2.1: ``"sekro/v2/bizkey-register" ‖ u8(len(business_id)) ‖ business_id ‖ ka_x963 ‖ sig_x963``."""
    bid = _ascii_id(business_id, "business_id")
    if len(ka_x963) != 65 or len(sig_x963) != 65:
        raise ValueError("public keys are 65-byte X9.63 points")
    return REGISTER_LABEL + bytes([len(bid)]) + bid + ka_x963 + sig_x963
