"""The SKRE v2 envelope (STEGO_FORMAT §4.1–§4.5), byte-for-byte the apps' format.

Layout: ``"SKRE" ‖ 0x02 ‖ suite 0x01 ‖ flags 0x00 ‖ message_id (16) ‖ ephemeral_public_key (65) ‖ recipient_count ‖
recipients (70 each) ‖ content_nonce (12) ‖ ciphertext_length (4) ‖ ciphertext``. Each recipient entry is
``key_version (2) ‖ hint (8) ‖ wrap_nonce (12) ‖ wrapped_cek (48)``.
"""

from __future__ import annotations

import os
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..errors import MessageDecryptionError
from ._ec import CURVE, hkdf_sha256, key_id_bytes, public_from_x963, sign_raw, x963

MAGIC = b"SKRE"
VERSION = 0x02
SUITE = 0x01
PREFIX_LEN = 88
ENTRY_LEN = 70
MAX_RECIPIENTS = 32
SIGNATURE_LABEL = b"sekro/v2/sig"
INNER_VERSION = 0x02


@dataclass(frozen=True)
class Recipient:
    """A recipient entry to seal for: a KA public key (X9.63) and its ``key_version``."""

    ka_public_x963: bytes
    key_version: int


@dataclass(frozen=True)
class SealRandomness:
    """Every random input of a seal. Only for test vectors: never reuse these values."""

    ephemeral_private: ec.EllipticCurvePrivateKey
    message_id: bytes
    cek: bytes
    content_nonce: bytes
    wrap_nonces: tuple[bytes, ...]

    @classmethod
    def fresh(cls, recipients: int) -> SealRandomness:
        return cls(
            ec.generate_private_key(CURVE),
            os.urandom(16),
            os.urandom(32),
            os.urandom(12),
            tuple(os.urandom(12) for _ in range(recipients)),
        )


@dataclass(frozen=True)
class SealedParts:
    envelope: bytes
    header_full: bytes
    inner_without_signature: bytes
    signature: bytes


def _ctx(eph_pub: bytes, recipient_pub: bytes, key_version: int) -> bytes:
    return eph_pub + recipient_pub + struct.pack(">H", key_version)


def inner_without_signature(
    payload_type: int, created_at_ms: int, sender_sig_key_id: bytes, sender_user_id: str, body: bytes
) -> bytes:
    uid = sender_user_id.encode("utf-8")
    if not 1 <= len(uid) <= 255:
        raise ValueError("sender_user_id is 1…255 bytes")
    if len(sender_sig_key_id) != 16:
        raise ValueError("sender_sig_key_id is 16 bytes")
    return (
        bytes([INNER_VERSION, payload_type])
        + struct.pack(">Q", created_at_ms)
        + sender_sig_key_id
        + bytes([len(uid)])
        + uid
        + struct.pack(">I", len(body))
        + body
    )


def seal(
    payload_type: int,
    body: bytes,
    *,
    sender_user_id: str,
    sender_sig_private: ec.EllipticCurvePrivateKey,
    recipients: Sequence[Recipient],
    created_at_ms: int,
    randomness: SealRandomness | None = None,
) -> SealedParts:
    """Seals ``body`` for ``recipients`` and signs it (STEGO_FORMAT §4.2, §4.3, §4.5), ``inner_version`` 0x02."""
    if not 1 <= len(recipients) <= MAX_RECIPIENTS:
        raise ValueError("1…32 recipients")
    rnd = randomness or SealRandomness.fresh(len(recipients))
    if len(rnd.message_id) != 16 or len(rnd.cek) != 32 or len(rnd.content_nonce) != 12:
        raise ValueError("bad randomness")
    if len(rnd.wrap_nonces) != len(recipients) or any(len(n) != 12 for n in rnd.wrap_nonces):
        raise ValueError("one 12-byte wrap nonce per recipient")
    eph_pub = x963(rnd.ephemeral_private.public_key())
    prefix = MAGIC + bytes([VERSION, SUITE, 0]) + rnd.message_id + eph_pub
    table = b""
    for recipient, nonce in zip(recipients, rnd.wrap_nonces, strict=True):
        if not 0 <= recipient.key_version <= 0xFFFF:
            raise ValueError("key_version is a u16")
        z = rnd.ephemeral_private.exchange(ec.ECDH(), public_from_x963(recipient.ka_public_x963))
        ctx = _ctx(eph_pub, recipient.ka_public_x963, recipient.key_version)
        kek = hkdf_sha256(z, rnd.message_id, b"sekro/v2/kek" + ctx, 32)
        hint = hkdf_sha256(z, rnd.message_id, b"sekro/v2/hint" + ctx, 8)
        table += struct.pack(">H", recipient.key_version) + hint + nonce + AESGCM(kek).encrypt(nonce, rnd.cek, prefix)
    sig_key_id = key_id_bytes(x963(sender_sig_private.public_key()))
    inner = inner_without_signature(payload_type, created_at_ms, sig_key_id, sender_user_id, body)
    header_full = (
        prefix + bytes([len(recipients)]) + table + rnd.content_nonce + struct.pack(">I", len(inner) + 64 + 16)
    )
    signature = sign_raw(sender_sig_private, SIGNATURE_LABEL + header_full + inner)
    ciphertext = AESGCM(rnd.cek).encrypt(rnd.content_nonce, inner + signature, header_full)
    return SealedParts(header_full + ciphertext, header_full, inner, signature)


@dataclass(frozen=True)
class Entry:
    key_version: int
    hint: bytes
    wrap_nonce: bytes
    wrapped_cek: bytes


@dataclass(frozen=True)
class ParsedEnvelope:
    message_id: bytes
    ephemeral_public_x963: bytes
    prefix: bytes
    entries: tuple[Entry, ...]
    content_nonce: bytes
    header_full: bytes
    ciphertext: bytes


def parse(data: bytes) -> ParsedEnvelope:
    """Structural parse. Unknown magic / version / suite / flags → ``unsupported``; a bad layout → ``malformed``."""
    if len(data) < 7 or data[:4] != MAGIC:
        raise MessageDecryptionError("malformed", "not an SKRE envelope")
    if data[4] != VERSION or data[5] != SUITE or data[6] != 0:
        raise MessageDecryptionError("unsupported", "unsupported envelope version, suite or flags")
    if len(data) < PREFIX_LEN + 1:
        raise MessageDecryptionError("malformed", "truncated envelope")
    count = data[PREFIX_LEN]
    if not 1 <= count <= MAX_RECIPIENTS:
        raise MessageDecryptionError("malformed", "bad recipient count")
    table_end = PREFIX_LEN + 1 + ENTRY_LEN * count
    if len(data) < table_end + 16:
        raise MessageDecryptionError("malformed", "truncated envelope")
    length = struct.unpack(">I", data[table_end + 12 : table_end + 16])[0]
    ciphertext = data[table_end + 16 :]
    if length != len(ciphertext) or length < 16:
        raise MessageDecryptionError("malformed", "bad ciphertext length")
    entries = tuple(
        Entry(
            struct.unpack(">H", data[o : o + 2])[0],
            data[o + 2 : o + 10],
            data[o + 10 : o + 22],
            data[o + 22 : o + 70],
        )
        for o in range(PREFIX_LEN + 1, table_end, ENTRY_LEN)
    )
    eph = data[23:PREFIX_LEN]
    return ParsedEnvelope(
        message_id=data[7:23],
        ephemeral_public_x963=eph,
        prefix=data[:PREFIX_LEN],
        entries=entries,
        content_nonce=data[table_end : table_end + 12],
        header_full=data[: table_end + 16],
        ciphertext=ciphertext,
    )


@dataclass(frozen=True)
class Inner:
    """The decrypted inner plaintext, not yet verified."""

    message_id: bytes
    key_version: int  # the key_version of the entry that opened
    payload_type: int
    created_at_ms: int
    sender_sig_key_id: bytes
    sender_user_id: str
    body: bytes
    signature: bytes
    signed_message: bytes  # "sekro/v2/sig" ‖ header_full ‖ inner_without_signature


def _find_cek(env: ParsedEnvelope, ka_privates: Sequence[ec.EllipticCurvePrivateKey]) -> tuple[bytes, int] | None:
    try:
        eph = public_from_x963(env.ephemeral_public_x963)
    except ValueError:
        raise MessageDecryptionError("malformed", "bad ephemeral key") from None
    for private in ka_privates:
        mine = x963(private.public_key())
        z = private.exchange(ec.ECDH(), eph)
        for entry in env.entries:
            # The hint binds the entry's key_version: try each entry's version, so a key needn't know its own.
            ctx = _ctx(env.ephemeral_public_x963, mine, entry.key_version)
            if hkdf_sha256(z, env.message_id, b"sekro/v2/hint" + ctx, 8) != entry.hint:
                continue
            kek = hkdf_sha256(z, env.message_id, b"sekro/v2/kek" + ctx, 32)
            try:
                return AESGCM(kek).decrypt(entry.wrap_nonce, entry.wrapped_cek, env.prefix), entry.key_version
            except InvalidTag:
                raise MessageDecryptionError("tampered", "the content key didn't unwrap") from None
    return None


def open_inner(data: bytes, ka_privates: Sequence[ec.EllipticCurvePrivateKey]) -> Inner:
    """Finds my entry, unwraps the content key and decrypts the inner plaintext (the signature is NOT checked here).

    Raises :class:`MessageDecryptionError`: ``not_for_you`` (no entry for any of my keys), ``tampered`` (a GCM tag
    failed), ``malformed`` / ``unsupported`` (layout)."""
    env = parse(data)
    found = _find_cek(env, ka_privates)
    if found is None:
        raise MessageDecryptionError("not_for_you", "no recipient entry for this key")
    cek, key_version = found
    if len(cek) != 32:
        raise MessageDecryptionError("malformed", "bad content key")
    try:
        inner = AESGCM(cek).decrypt(env.content_nonce, env.ciphertext, env.header_full)
    except InvalidTag:
        raise MessageDecryptionError("tampered", "the content didn't decrypt") from None
    if len(inner) < 2:
        raise MessageDecryptionError("malformed", "truncated inner plaintext")
    version = inner[0]
    if version == 0x03:
        # A flags byte follows (STEGO_FORMAT §4.3): flags 0 isn't canonical; no flag is defined for this payload.
        if len(inner) < 3 or inner[2] == 0:
            raise MessageDecryptionError("malformed", "inner_version 3 without a flag")
        raise MessageDecryptionError("unsupported", "inner flags aren't supported here")
    if version != INNER_VERSION:
        raise MessageDecryptionError("unsupported", "unsupported inner_version")
    if len(inner) < 2 + 8 + 16 + 1:
        raise MessageDecryptionError("malformed", "truncated inner plaintext")
    uid_len = inner[26]
    at = 27 + uid_len
    if uid_len == 0 or len(inner) < at + 4:
        raise MessageDecryptionError("malformed", "truncated inner plaintext")
    body_len = struct.unpack(">I", inner[at : at + 4])[0]
    if len(inner) != at + 4 + body_len + 64:
        raise MessageDecryptionError("malformed", "inner plaintext length mismatch")
    try:
        sender_user_id = inner[27:at].decode("utf-8")
    except UnicodeDecodeError:
        raise MessageDecryptionError("malformed", "sender_user_id isn't UTF-8") from None
    unsigned = inner[:-64]
    return Inner(
        message_id=env.message_id,
        key_version=key_version,
        payload_type=inner[1],
        created_at_ms=struct.unpack(">Q", inner[2:10])[0],
        sender_sig_key_id=inner[10:26],
        sender_user_id=sender_user_id,
        body=inner[at + 4 : at + 4 + body_len],
        signature=inner[-64:],
        signed_message=SIGNATURE_LABEL + env.header_full + unsigned,
    )


def message_id_of(envelope: bytes) -> bytes:
    """An envelope's ``message_id`` (bytes 7…22)."""
    if len(envelope) < 23:
        raise ValueError("not an envelope")
    return envelope[7:23]
