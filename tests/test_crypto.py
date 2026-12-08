"""Envelope and body edge cases beyond the shared vectors."""

from __future__ import annotations

import struct

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sekro import MessagingKey
from sekro.crypto import OpenedMessage, encode_body, open_business_message, seal_business_message
from sekro.crypto import envelope as env
from sekro.crypto._ec import CURVE, key_id_bytes, sign_raw, x963
from sekro.crypto.business import ENVELOPE_MAX_BYTES
from sekro.errors import InvalidText, MessageDecryptionError, TextTooLong

from .conftest import BUSINESS_ID, User


def _sealed(text: str = "Hello", **kw: object) -> tuple[bytes, MessagingKey, User]:
    biz, bob = MessagingKey.generate(), User("bob")
    parts = seal_business_message(
        direction=1,
        business_id=BUSINESS_ID,
        customer_ref=bob.ref,
        text=text,
        in_reply_to=None,
        sender_sig_private=biz._sig_private,
        recipients=[env.Recipient(bob.keys.ka_public_x963, bob.key_version), env.Recipient(biz.ka_public_x963, 3)],
    )
    return parts.envelope, biz, bob


def _open_as_bob(data: bytes, biz: MessagingKey, bob: User) -> OpenedMessage:
    return open_business_message(
        data,
        ka_privates=[bob.keys.ka_private],
        signer_keys={key_id_bytes(biz.sig_public_x963): biz.sig_public_x963},
        direction=1,
        business_id=BUSINESS_ID,
        customer_ref=bob.ref,
    )


@pytest.mark.parametrize("n", [1, 100, 206, 207, 208, 4000])
def test_body_padding(n: int) -> None:
    body = encode_body(1, BUSINESS_ID, "cr_x", "a" * n)
    content = 3 + len(BUSINESS_ID) + 1 + 4 + 16 + 2 + n
    assert len(body) % 256 == 0 and len(body) - content < 256 and not any(body[content:])


def test_encode_body_refuses() -> None:
    with pytest.raises(TextTooLong):
        encode_body(1, BUSINESS_ID, "cr_x", "a" * 4001)
    with pytest.raises(InvalidText):
        encode_body(1, BUSINESS_ID, "cr_x", "a\x00")
    with pytest.raises(ValueError):
        encode_body(3, BUSINESS_ID, "cr_x", "a")
    with pytest.raises(ValueError):
        encode_body(1, "", "cr_x", "a")
    with pytest.raises(ValueError):
        encode_body(1, BUSINESS_ID, "x" * 65, "a")
    with pytest.raises(ValueError):
        encode_body(1, BUSINESS_ID, "cr_ñ", "a")
    with pytest.raises(ValueError):
        encode_body(1, BUSINESS_ID, "cr_x", "a", in_reply_to=b"short")


def test_round_trip_and_both_entries() -> None:
    data, biz, bob = _sealed("Round trip ✓")
    opened = _open_as_bob(data, biz, bob)
    assert opened.text == "Round trip ✓" and opened.key_version == bob.key_version
    # The business reopens its own message with its key (entry 2, key_version 3).
    mine = open_business_message(
        data,
        ka_privates=[biz._ka_private],
        signer_keys={key_id_bytes(biz.sig_public_x963): biz.sig_public_x963},
        direction=1,
        business_id=BUSINESS_ID,
        customer_ref=bob.ref,
    )
    assert mine.key_version == 3 and len(data) <= ENVELOPE_MAX_BYTES


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda d: b"XKRE" + d[4:], "malformed"),
        (lambda d: d[:4] + b"\x03" + d[5:], "unsupported"),
        (lambda d: d[:5] + b"\x02" + d[6:], "unsupported"),
        (lambda d: d[:6] + b"\x01" + d[7:], "unsupported"),
        (lambda d: d[:50], "malformed"),
        (lambda d: d + b"\x00", "malformed"),
        (lambda d: d[:88] + b"\x00" + d[89:], "malformed"),
        (lambda d: d[:93] + bytes([d[93] ^ 1]) + d[94:], "not_for_you"),  # bob's hint
        (lambda d: d[:100] + bytes([d[100] ^ 1]) + d[101:], "tampered"),  # bob's wrap nonce
        (lambda d: d[:7] + bytes([d[7] ^ 1]) + d[8:], "not_for_you"),  # message_id is the HKDF salt
        (lambda d: d[:130] + bytes([d[130] ^ 1]) + d[131:], "tampered"),  # bob's wrapped CEK
    ],
)
def test_envelope_damage(mutate: object, reason: str) -> None:
    data, biz, bob = _sealed()
    with pytest.raises(MessageDecryptionError) as err:
        _open_as_bob(mutate(data), biz, bob)  # type: ignore[operator]
    assert err.value.reason == reason


def _seal_raw(inner_override: bytes, biz: MessagingKey, bob: User) -> bytes:
    """An envelope whose inner plaintext is ``inner_override`` (signed properly)."""
    rnd = env.SealRandomness.fresh(2)
    eph = x963(rnd.ephemeral_private.public_key())
    prefix = b"SKRE\x02\x01\x00" + rnd.message_id + eph
    table = b""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from sekro.crypto._ec import hkdf_sha256, public_from_x963

    for (pub, version), nonce in zip(
        [(bob.keys.ka_public_x963, bob.key_version), (biz.ka_public_x963, 1)], rnd.wrap_nonces, strict=True
    ):
        z = rnd.ephemeral_private.exchange(ec.ECDH(), public_from_x963(pub))
        ctx = eph + pub + struct.pack(">H", version)
        kek = hkdf_sha256(z, rnd.message_id, b"sekro/v2/kek" + ctx, 32)
        hint = hkdf_sha256(z, rnd.message_id, b"sekro/v2/hint" + ctx, 8)
        table += struct.pack(">H", version) + hint + nonce + AESGCM(kek).encrypt(nonce, rnd.cek, prefix)
    header = prefix + b"\x02" + table + rnd.content_nonce + struct.pack(">I", len(inner_override) + 64 + 16)
    sig = sign_raw(biz._sig_private, b"sekro/v2/sig" + header + inner_override)
    return header + AESGCM(rnd.cek).encrypt(rnd.content_nonce, inner_override + sig, header)


def test_inner_version_3_and_lengths() -> None:
    biz, bob = MessagingKey.generate(), User("bob")
    body = encode_body(1, BUSINESS_ID, bob.ref, "x")
    sid = key_id_bytes(biz.sig_public_x963)
    uid = BUSINESS_ID.encode()
    good = bytes([2, 14]) + struct.pack(">Q", 1) + sid + bytes([len(uid)]) + uid + struct.pack(">I", len(body)) + body
    assert _open_as_bob(_seal_raw(good, biz, bob), biz, bob).text == "x"
    flags0 = bytes([3, 14, 0]) + good[2:]
    flags1 = bytes([3, 14, 1]) + good[2:]
    bad_len = good[:-1]
    for inner, reason in [(flags0, "malformed"), (flags1, "unsupported"), (bad_len, "malformed")]:
        with pytest.raises(MessageDecryptionError) as err:
            _open_as_bob(_seal_raw(inner, biz, bob), biz, bob)
        assert err.value.reason == reason


def test_seal_argument_checks() -> None:
    key = ec.generate_private_key(CURVE)
    with pytest.raises(ValueError):
        env.seal(14, b"", sender_user_id="x", sender_sig_private=key, recipients=[], created_at_ms=0)
    with pytest.raises(ValueError):
        seal_business_message(
            direction=1,
            business_id=BUSINESS_ID,
            customer_ref="cr_x",
            text="x",
            in_reply_to=None,
            sender_sig_private=key,
            recipients=[env.Recipient(x963(key.public_key()), 1)],
        )


def test_message_decryption_error_reasons() -> None:
    with pytest.raises(ValueError):
        MessageDecryptionError("nope")  # type: ignore[arg-type]
