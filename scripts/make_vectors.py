#!/usr/bin/env python3
"""Generates the shared business-messaging vectors (docs/MESSAGE_FORMAT.md §10):

- ``tests/vectors/business_messages.json``: pairwise keys, registration proofs, a fixed seal, business → user and
  user → business envelopes, refused envelopes, bodies and text-rule cases;
- ``tests/vectors/webhook_signature.json``: webhook signatures (the Business API checks its signer against it).

The users are the apps' test accounts (``tests/vectors/apps_records_v2.json`` › ``accounts``: alice, bob, carol).
Deterministic parts (keys, the fixed seal, bodies, text rule, signatures) come out identical on every run; envelopes
with random ephemeral keys and every ECDSA signature differ, so ``tests/test_vectors.py`` verifies them rather than
comparing bytes. Re-run only when adding cases: ``./venv/bin/python scripts/make_vectors.py``.

Integrator-agnostic: the businesses and customers below are fictional.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from sekro.crypto import envelope as env  # noqa: E402
from sekro.crypto._ec import (  # noqa: E402
    P256_ORDER,
    b64encode,
    key_id,
    private_from_raw,
    private_from_scalar,
    private_raw,
    sign_raw,
    x963,
)
from sekro.crypto.body import (  # noqa: E402
    DIRECTION_TO_BUSINESS,
    DIRECTION_TO_USER,
    MAX_TEXT_CODE_POINTS,
    encode_body,
    text_rule_violation,
)
from sekro.crypto.business import seal_business_message  # noqa: E402
from sekro.crypto.pairwise import (  # noqa: E402
    derive_pairwise,
    reduce_scalar,
    registration_proof_message,
    user_key_proof_message,
)
from sekro.webhooks import compute_signature, signature_header  # noqa: E402

VECTORS = ROOT / "tests" / "vectors"
APPS = json.loads((VECTORS / "apps_records_v2.json").read_text(encoding="utf-8"))
ACCOUNTS: dict[str, dict[str, Any]] = APPS["accounts"]

BIZ_A = "biz_7Qm2xVd9KpL3wRt8"  # the shop that messages its sellers
BIZ_B = "biz_Zr4nY6bHc1JsTq0e"  # another business (for "moved" cases)
CREATED_AT_MS = 1796000000000
ORDER_TEXT = "New order #A1042 confirmed: 2 items, collect by 5 pm. Reply OK to accept."


def scalar(label: str) -> ec.EllipticCurvePrivateKey:
    """A fixed test key: SHA-512(label) reduced like a pairwise scalar."""
    return private_from_scalar(reduce_scalar(hashlib.sha512(label.encode()).digest()[:48]))


def fixed(label: str, n: int) -> bytes:
    return hashlib.sha256(label.encode()).digest()[:n]


def ref(user: str, business_id: str) -> str:
    """A fictional customer_ref: ``cr_`` + 43 base64url characters."""
    import base64

    raw = hashlib.sha256(f"customer_ref/{user}/{business_id}".encode()).digest()
    return "cr_" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


BUSINESS_KEYS: dict[str, list[dict[str, Any]]] = {
    BIZ_A: [
        {"key_version": 1, "ka": scalar("biz A ka v1"), "sig": scalar("biz A sig v1"), "retired": True},
        {"key_version": 2, "ka": scalar("biz A ka v2"), "sig": scalar("biz A sig v2"), "retired": False},
    ],
    BIZ_B: [{"key_version": 1, "ka": scalar("biz B ka v1"), "sig": scalar("biz B sig v1"), "retired": False}],
}


def current(business_id: str) -> dict[str, Any]:
    return next(k for k in BUSINESS_KEYS[business_id] if not k["retired"])


def key_json(k: dict[str, Any]) -> dict[str, Any]:
    ka, sig = x963(k["ka"].public_key()), x963(k["sig"].public_key())
    return {
        "key_version": k["key_version"],
        "retired": k["retired"],
        "ka_private": private_raw(k["ka"]).hex(),
        "sig_private": private_raw(k["sig"]).hex(),
        "ka_public_key": b64encode(ka),
        "sig_public_key": b64encode(sig),
        "ka_key_id": key_id(ka),
        "sig_key_id": key_id(sig),
    }


def account_ka(user: str) -> bytes:
    return bytes.fromhex(ACCOUNTS[user]["ka_private"])


def pairwise(user: str, business_id: str) -> Any:
    return derive_pairwise(account_ka(user), business_id, ACCOUNTS[user]["key_version"])


# ------------------------------------------------------------------------------------------------ sections


def section_pairwise() -> dict[str, Any]:
    cases = []
    for user, business_id, version, note in [
        ("alice", BIZ_A, None, "alice (account key_version 2)"),
        ("bob", BIZ_A, None, "bob"),
        ("carol", BIZ_A, None, "carol"),
        ("bob", BIZ_B, None, "bob at another business: unrelated keys"),
        ("bob", BIZ_A, 2, "same account scalar, key_version 2: new keys"),
        ("alice", "b", None, "1-character business id"),
        ("alice", "biz_" + "x" * 60, None, "64-character business id"),
    ]:
        kv = ACCOUNTS[user]["key_version"] if version is None else version
        p = derive_pairwise(account_ka(user), business_id, kv)
        cases.append(
            {
                "name": note,
                "account": user,
                "ka_private": ACCOUNTS[user]["ka_private"],
                "business_id": business_id,
                "key_version": kv,
                "okm_ka": p.okm_ka.hex(),
                "okm_sig": p.okm_sig.hex(),
                "d_ka": private_raw(p.ka_private).hex(),
                "d_sig": private_raw(p.sig_private).hex(),
                "ka_public_key": b64encode(p.ka_public_x963),
                "sig_public_key": b64encode(p.sig_public_x963),
                "ka_key_id": p.ka_key_id,
                "sig_key_id": p.sig_key_id,
                "user_proof_message": user_key_proof_message(
                    business_id, kv, p.ka_public_x963, p.sig_public_x963
                ).hex(),
            }
        )
    n = P256_ORDER
    reduction = []
    for name, value in [
        ("okm = 0 → d = 1", 0),
        ("OS2IP(okm) mod (n − 1) = 0 (okm = n − 1) → d = 1", n - 1),
        ("OS2IP(okm) mod (n − 1) = 0 (okm = (n − 1) · (2¹²⁸ − 1)) → d = 1", (n - 1) * (2**128 - 1)),
        ("OS2IP(okm) mod (n − 1) = n − 2 (okm = n − 2) → d = n − 1", n - 2),
        ("OS2IP(okm) mod (n − 1) = n − 2 (okm = 2n − 3) → d = n − 1", 2 * n - 3),
        ("okm = n → d = 2", n),
        ("okm = 2³⁸⁴ − 1", 2**384 - 1),
    ]:
        okm = value.to_bytes(48, "big")
        d = reduce_scalar(okm)
        assert 1 <= d <= n - 1
        reduction.append({"name": name, "okm": okm.hex(), "d": d.to_bytes(32, "big").hex()})
    return {"cases": cases, "reduction": reduction}


def section_registration_proof() -> list[dict[str, Any]]:
    k = current(BIZ_A)
    ka, sig = x963(k["ka"].public_key()), x963(k["sig"].public_key())
    good = sign_raw(k["sig"], registration_proof_message(BIZ_A, ka, sig))
    swapped = sign_raw(k["sig"], registration_proof_message(BIZ_A, sig, ka))
    by_ka = sign_raw(k["ka"], registration_proof_message(BIZ_A, ka, sig))
    out = []
    for name, business_id, proof, valid in [
        ("valid", BIZ_A, good, True),
        ("checked against another business id", BIZ_B, good, False),
        ("signed over the keys swapped", BIZ_A, swapped, False),
        ("signed by the KA key", BIZ_A, by_ka, False),
        ("one bit flipped", BIZ_A, good[:-1] + bytes([good[-1] ^ 1]), False),
    ]:
        out.append(
            {
                "name": name,
                "business_id": business_id,
                "ka_public_key": b64encode(ka),
                "sig_public_key": b64encode(sig),
                "message": registration_proof_message(business_id, ka, sig).hex(),
                "proof": b64encode(proof),
                "valid": valid,
            }
        )
    return out


def _randomness(label: str) -> env.SealRandomness:
    return env.SealRandomness(
        ephemeral_private=scalar(label + " ephemeral"),
        message_id=fixed(label + " message_id", 16),
        cek=fixed(label + " cek", 32),
        content_nonce=fixed(label + " content_nonce", 12),
        wrap_nonces=(fixed(label + " wrap 1", 12), fixed(label + " wrap 2", 12)),
    )


def seal_fixed_inputs() -> list[dict[str, Any]]:
    """The inputs of the fixed seals (shared by the generator and the test)."""
    bob = pairwise("bob", BIZ_A)
    a = current(BIZ_A)
    first = _randomness("seal_fixed business_to_user")
    return [
        {
            "name": "business_to_user",
            "direction": DIRECTION_TO_USER,
            "text": ORDER_TEXT,
            "in_reply_to": None,
            "customer_ref": ref("bob", BIZ_A),
            "signer": "business",
            "randomness": first,
            "recipients": [
                env.Recipient(bob.ka_public_x963, ACCOUNTS["bob"]["key_version"]),
                env.Recipient(x963(a["ka"].public_key()), a["key_version"]),
            ],
            "sig_private": a["sig"],
        },
        {
            "name": "user_to_business",
            "direction": DIRECTION_TO_BUSINESS,
            "text": "OK 👍",
            "in_reply_to": first.message_id,
            "customer_ref": ref("bob", BIZ_A),
            "signer": "bob",
            "randomness": _randomness("seal_fixed user_to_business"),
            "recipients": [
                env.Recipient(x963(a["ka"].public_key()), a["key_version"]),
                env.Recipient(bob.ka_public_x963, ACCOUNTS["bob"]["key_version"]),
            ],
            "sig_private": bob.sig_private,
        },
    ]


def section_seal_fixed() -> list[dict[str, Any]]:
    out = []
    for case in seal_fixed_inputs():
        rnd: env.SealRandomness = case["randomness"]
        parts = seal_business_message(
            direction=case["direction"],
            business_id=BIZ_A,
            customer_ref=case["customer_ref"],
            text=case["text"],
            in_reply_to=case["in_reply_to"],
            sender_sig_private=case["sig_private"],
            recipients=case["recipients"],
            created_at_ms=CREATED_AT_MS,
            randomness=rnd,
        )
        out.append(
            {
                "name": case["name"],
                "direction": case["direction"],
                "business_id": BIZ_A,
                "customer_ref": case["customer_ref"],
                "signer": case["signer"],
                "sender_user_id": BIZ_A if case["direction"] == DIRECTION_TO_USER else case["customer_ref"],
                "sender_sig_key_id": key_id(x963(case["sig_private"].public_key())),
                "text": case["text"],
                "in_reply_to": case["in_reply_to"].hex() if case["in_reply_to"] else None,
                "created_at_ms": CREATED_AT_MS,
                "recipients": [
                    {"ka_public_key": b64encode(r.ka_public_x963), "key_version": r.key_version}
                    for r in case["recipients"]
                ],
                "ephemeral_private": private_raw(rnd.ephemeral_private).hex(),
                "message_id": rnd.message_id.hex(),
                "cek": rnd.cek.hex(),
                "content_nonce": rnd.content_nonce.hex(),
                "wrap_nonces": [n.hex() for n in rnd.wrap_nonces],
                "body": encode_body(
                    case["direction"], BIZ_A, case["customer_ref"], case["text"], case["in_reply_to"]
                ).hex(),
                "header_full": parts.header_full.hex(),
                "inner_without_signature": parts.inner_without_signature.hex(),
                "signed_part": (parts.header_full + parts.inner_without_signature).hex(),
                "envelope": b64encode(parts.envelope),
            }
        )
    return out


def business_history(business_id: str, *, retired: bool = True) -> list[str]:
    return [b64encode(x963(k["sig"].public_key())) for k in BUSINESS_KEYS[business_id] if retired or not k["retired"]]


def seal_to_user(
    user: str,
    text: str,
    *,
    business_id: str = BIZ_A,
    body_business_id: str | None = None,
    body_ref: str | None = None,
    signer_key: ec.EllipticCurvePrivateKey | None = None,
    in_reply_to: bytes | None = None,
) -> bytes:
    k = current(business_id)
    p = pairwise(user, business_id)
    return seal_business_message(
        direction=DIRECTION_TO_USER,
        business_id=body_business_id or business_id,
        customer_ref=body_ref or ref(user, business_id),
        text=text,
        in_reply_to=in_reply_to,
        sender_sig_private=signer_key or k["sig"],
        recipients=[
            env.Recipient(p.ka_public_x963, ACCOUNTS[user]["key_version"]),
            env.Recipient(x963(k["ka"].public_key()), k["key_version"]),
        ],
        created_at_ms=CREATED_AT_MS,
    ).envelope


def seal_to_business(
    user: str,
    text: str,
    *,
    business_id: str = BIZ_A,
    body_business_id: str | None = None,
    signer: str | None = None,
    in_reply_to: bytes | None = None,
) -> bytes:
    """A reply by ``user`` (signed by ``signer``'s pairwise key at this business when given)."""
    k = current(business_id)
    p = pairwise(user, business_id)
    s = pairwise(signer, business_id) if signer else p
    return seal_business_message(
        direction=DIRECTION_TO_BUSINESS,
        business_id=body_business_id or business_id,
        customer_ref=ref(user, business_id),
        text=text,
        in_reply_to=in_reply_to,
        sender_sig_private=s.sig_private,
        recipients=[
            env.Recipient(x963(k["ka"].public_key()), k["key_version"]),
            env.Recipient(p.ka_public_x963, ACCOUNTS[user]["key_version"]),
        ],
        created_at_ms=CREATED_AT_MS,
    ).envelope


def sender_key(user: str, business_id: str = BIZ_A) -> dict[str, Any]:
    p = pairwise(user, business_id)
    return {
        "key_version": ACCOUNTS[user]["key_version"],
        "sig_public_key": b64encode(p.sig_public_x963),
        "sig_key_id": p.sig_key_id,
    }


def section_business_to_user() -> list[dict[str, Any]]:
    reply_to = fixed("an earlier reply", 16)
    long_text = "é" * MAX_TEXT_CODE_POINTS  # 1,000 code points, 2,000 bytes
    max_text = "🌊" * MAX_TEXT_CODE_POINTS  # 1,000 code points, 4,000 bytes
    out = []
    for name, user, text, kwargs, history_note in [
        ("order notification to bob", "bob", ORDER_TEXT, {}, None),
        ("to alice (account key_version 2), two lines", "alice", "¿Recoges a las 5?\nGracias 🙂", {}, None),
        ("answering a reply (in_reply_to)", "bob", "Thanks, see you at 5.", {"in_reply_to": reply_to}, None),
        ("1,000 characters, 2,000 bytes", "bob", long_text, {}, None),
        ("1,000 characters, 4,000 bytes (the maximum)", "bob", max_text, {}, None),
        (
            "signed with the retired key (key_version 1), full history",
            "bob",
            "Sent before our key rotation.",
            {"signer_key": BUSINESS_KEYS[BIZ_A][0]["sig"]},
            "the reader knows every key in signer_keys (current and retired)",
        ),
    ]:
        envelope = seal_to_user(user, text, **kwargs)
        reply = kwargs.get("in_reply_to")
        case: dict[str, Any] = {
            "name": name,
            "envelope": b64encode(envelope),
            "business_id": BIZ_A,
            "customer_ref": ref(user, BIZ_A),
            "recipient": user,
            "recipient_key_version": ACCOUNTS[user]["key_version"],
            "business_key_version": current(BIZ_A)["key_version"],
            "signer_keys": business_history(BIZ_A),
            "opens_as": [user, "business"],
            "not_for": ["carol"],
            "expected": {
                "direction": DIRECTION_TO_USER,
                "text": text,
                "in_reply_to": reply.hex() if isinstance(reply, bytes) else None,
                "created_at_ms": CREATED_AT_MS,
            },
        }
        if history_note:
            case["note"] = history_note
        out.append(case)
    return out


def section_user_to_business() -> list[dict[str, Any]]:
    answered = fixed("seal_fixed business_to_user message_id", 16)
    out = []
    for name, user, text, reply in [
        ("bob replies OK", "bob", "OK", answered),
        ("alice replies (account key_version 2)", "alice", "Can I collect at 6 instead? 🙏", None),
        ("multi-line reply", "bob", "OK\nI'll be there at 5.", None),
    ]:
        envelope = seal_to_business(user, text, in_reply_to=reply)
        out.append(
            {
                "name": name,
                "envelope": b64encode(envelope),
                "business_id": BIZ_A,
                "customer_ref": ref(user, BIZ_A),
                "sender": user,
                "sender_key": sender_key(user),
                "business_key_version": current(BIZ_A)["key_version"],
                "opens_as": ["business", user],
                "not_for": ["carol"],
                "expected": {
                    "direction": DIRECTION_TO_BUSINESS,
                    "text": text,
                    "in_reply_to": reply.hex() if reply else None,
                    "created_at_ms": CREATED_AT_MS,
                },
            }
        )
    return out


def _flip_last(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


def section_refused() -> list[dict[str, Any]]:
    bob_ref, alice_ref = ref("bob", BIZ_A), ref("alice", BIZ_A)
    a = current(BIZ_A)
    b = current(BIZ_B)

    def to_user(name: str, envelope: bytes, error: str, *, signer_keys: list[str] | None = None) -> dict[str, Any]:
        return {
            "name": name,
            "direction": DIRECTION_TO_USER,
            "envelope": b64encode(envelope),
            "business_id": BIZ_A,
            "customer_ref": bob_ref,
            "open_as": "bob",
            "signer_keys": business_history(BIZ_A) if signer_keys is None else signer_keys,
            "error": error,
        }

    def to_business(
        name: str, envelope: bytes, error: str, *, customer_ref: str = bob_ref, key_of: str = "bob"
    ) -> dict[str, Any]:
        return {
            "name": name,
            "direction": DIRECTION_TO_BUSINESS,
            "envelope": b64encode(envelope),
            "business_id": BIZ_A,
            "customer_ref": customer_ref,
            "open_as": "business",
            "signer_keys": [sender_key(key_of)["sig_public_key"]],
            "error": error,
        }

    # A business message sealed for bob but not a business message (payload_type 2).
    bob_p = pairwise("bob", BIZ_A)
    recipients_to_bob = [
        env.Recipient(bob_p.ka_public_x963, ACCOUNTS["bob"]["key_version"]),
        env.Recipient(x963(a["ka"].public_key()), a["key_version"]),
    ]
    not_business = env.seal(
        2,
        b"plain chat text",
        sender_user_id=BIZ_A,
        sender_sig_private=a["sig"],
        recipients=recipients_to_bob,
        created_at_ms=CREATED_AT_MS,
    ).envelope
    three = env.seal(
        14,
        encode_body(DIRECTION_TO_USER, BIZ_A, bob_ref, "three recipients"),
        sender_user_id=BIZ_A,
        sender_sig_private=a["sig"],
        recipients=[*recipients_to_bob, env.Recipient(x963(b["ka"].public_key()), 1)],
        created_at_ms=CREATED_AT_MS,
    ).envelope
    oversized = env.seal(
        14,
        encode_body(DIRECTION_TO_USER, BIZ_A, bob_ref, "x") + bytes(8192),
        sender_user_id=BIZ_A,
        sender_sig_private=a["sig"],
        recipients=recipients_to_bob,
        created_at_ms=CREATED_AT_MS,
    ).envelope
    bad_body = env.seal(
        14,
        encode_body(DIRECTION_TO_USER, BIZ_A, bob_ref, "padding")[:-1] + b"\x01",
        sender_user_id=BIZ_A,
        sender_sig_private=a["sig"],
        recipients=recipients_to_bob,
        created_at_ms=CREATED_AT_MS,
    ).envelope
    newer_body = env.seal(
        14,
        bytes([2]) + encode_body(DIRECTION_TO_USER, BIZ_A, bob_ref, "a newer layout")[1:],
        sender_user_id=BIZ_A,
        sender_sig_private=a["sig"],
        recipients=recipients_to_bob,
        created_at_ms=CREATED_AT_MS,
    ).envelope
    return [
        to_user(
            "wrong signer: another business's key", seal_to_user("bob", "Hi", signer_key=b["sig"]), "unverified_sender"
        ),
        to_user(
            "retired-key signature with no history (the reader knows only the current key)",
            seal_to_user("bob", "Hi", signer_key=BUSINESS_KEYS[BIZ_A][0]["sig"]),
            "unverified_sender",
            signer_keys=business_history(BIZ_A, retired=False),
        ),
        to_user(
            "moved to another ref: the body names alice's ref",
            seal_to_user("bob", "Hi", body_ref=alice_ref),
            "tampered",
        ),
        to_user(
            "moved to another business: the body names another business",
            seal_to_user("bob", "Hi", body_business_id=BIZ_B),
            "tampered",
        ),
        to_user("flipped tag", _flip_last(seal_to_user("bob", "Hi")), "tampered"),
        to_user("not a business message (payload_type 2)", not_business, "unsupported"),
        to_user("three recipients", three, "malformed"),
        to_user("envelope over 8 KiB", oversized, "malformed"),
        to_user("non-zero padding", bad_body, "malformed"),
        to_user("body_version 2 (a newer layout)", newer_body, "unsupported"),
        to_business(
            "wrong signer: carol's pairwise key signs as bob",
            seal_to_business("bob", "OK", signer="carol"),
            "unverified_sender",
        ),
        to_business(
            "moved to another ref: bob's reply delivered as alice's",
            seal_to_business("bob", "OK"),
            "tampered",
            customer_ref=alice_ref,
        ),
        to_business(
            "moved to another business: the body names another business",
            seal_to_business("bob", "OK", body_business_id=BIZ_B),
            "tampered",
        ),
        to_business("flipped tag", _flip_last(seal_to_business("bob", "OK")), "tampered"),
    ]


def _body(
    direction: int = 1,
    business_id: bytes = BIZ_A.encode(),
    customer_ref: bytes = b"cr_test",
    in_reply_to: bytes = bytes(16),
    text: bytes = b"Hello",
    version: int = 1,
    pad: bool = True,
) -> bytes:
    raw = (
        bytes([version, direction, len(business_id)])
        + business_id
        + bytes([len(customer_ref)])
        + customer_ref
        + in_reply_to
        + struct.pack(">H", len(text))
        + text
    )
    return raw + bytes(-len(raw) % 256) if pad else raw


def section_bodies() -> list[dict[str, Any]]:
    reply = fixed("body reply", 16)
    # Content of exactly 256 bytes (no padding): 1 + 1 + 1 + 20 + 1 + 7 + 16 + 2 = 49 fixed bytes + 207 of text.
    exact = "a" * 207
    valid = [
        ("minimal, business → user", _body(), 1, "cr_test", None, "Hello"),
        ("user → business, with in_reply_to", _body(direction=2, in_reply_to=reply), 2, "cr_test", reply, "Hello"),
        ("content exactly 256 bytes: no padding", _body(text=exact.encode()), 1, "cr_test", None, exact),
        ("newline and emoji", _body(text="OK\n👍".encode()), 1, "cr_test", None, "OK\n👍"),
        ("4,000 bytes of text", _body(text=("🌊" * 1000).encode()), 1, "cr_test", None, "🌊" * 1000),
        ("64-character ids", _body(business_id=b"b" * 64, customer_ref=b"c" * 64), 1, "c" * 64, None, "Hello"),
    ]
    out: list[dict[str, Any]] = []
    for name, data, direction, cref, in_reply, text in valid:
        bid = "b" * 64 if name == "64-character ids" else BIZ_A
        out.append(
            {
                "name": name,
                "body": data.hex(),
                "expected": {
                    "direction": direction,
                    "business_id": bid,
                    "customer_ref": cref,
                    "in_reply_to": in_reply.hex() if in_reply else None,
                    "text": text,
                },
            }
        )
    unknown = [
        ("body_version 2", _body(version=2)),
        ("body_version 255, any layout", bytes([255]) + bytes(255)),
    ]
    out += [{"name": n, "body": d.hex(), "expected": "unknown"} for n, d in unknown]
    good = _body()
    malformed = [
        ("empty", b""),
        ("body_version 0", _body(version=0)),
        ("direction 0", _body(direction=0)),
        ("direction 3", _body(direction=3)),
        ("business_id empty", _body(business_id=b"")),
        ("business_id 65 bytes", _body(business_id=b"b" * 65)),
        ("business_id not ASCII", _body(business_id="bíz_1".encode())),
        ("customer_ref empty", _body(customer_ref=b"")),
        ("customer_ref not ASCII", _body(customer_ref="cr_ñ".encode())),
        ("text empty", _body(text=b"")),
        ("text 4,001 bytes", _body(text=b"a" * 4001)),
        ("text not UTF-8", _body(text=b"\xc3\x28")),
        ("text with a tab", _body(text=b"a\tb")),
        ("text with a carriage return", _body(text=b"a\rb")),
        ("text with U+202E (bidi override)", _body(text="a‮b".encode())),
        ("text with U+0085", _body(text="a\u0085b".encode())),
        ("non-zero padding", good[:-1] + b"\x01"),
        ("padding of 256 bytes or more", good + bytes(256)),
        ("length not a multiple of 256", good[:-1]),
        ("no padding at all", _body(pad=False)),
        ("truncated inside the text", _body(pad=False)[:-2]),
    ]
    out += [{"name": n, "body": d.hex(), "expected": "malformed"} for n, d in malformed]
    return out


def section_text_rule() -> list[dict[str, Any]]:
    cases: list[tuple[str, bytes]] = [
        ("plain", b"Hello"),
        ("newline allowed", b"line 1\nline 2"),
        ("emoji and accents", "¿Qué tal? 🌊".encode()),
        ("U+00A0 no-break space allowed", "a b".encode()),
        ("U+200F right-to-left mark allowed", "a‏b".encode()),
        ("U+2067 RIGHT-TO-LEFT ISOLATE refused", "a⁧b".encode()),
        ("empty", b""),
        ("U+0000", b"a\x00b"),
        ("U+0009 tab", b"a\tb"),
        ("U+000B", b"a\x0bb"),
        ("U+000D carriage return", b"a\rb"),
        ("U+001F", b"a\x1fb"),
        ("U+007F", b"a\x7fb"),
        ("U+0080", "a\u0080b".encode()),
        ("U+009F", "a\u009fb".encode()),
        ("U+202A", "a‪b".encode()),
        ("U+202E", "a‮b".encode()),
        ("U+2066", "a⁦b".encode()),
        ("U+2069", "a⁩b".encode()),
        ("4,000 bytes", b"a" * 4000),
        ("4,001 bytes", b"a" * 4001),
        ("invalid UTF-8 (truncated sequence)", b"a\xe2\x82"),
        ("invalid UTF-8 (overlong)", b"\xc0\xaf"),
        ("invalid UTF-8 (encoded surrogate)", b"\xed\xa0\x80"),
        ("1,000 characters", ("é" * 1000).encode()),
        ("1,001 characters (byte rule ok, the SDK refuses)", b"a" * 1001),
    ]
    out = []
    for name, data in cases:
        valid = text_rule_violation(data) is None
        sdk_ok = valid and len(data.decode("utf-8")) <= MAX_TEXT_CODE_POINTS
        out.append({"name": name, "text": data.hex(), "valid": valid, "sdk_accepts": sdk_ok})
    return out


def build_business_messages() -> dict[str, Any]:
    return {
        "format": "sekro-business-messages-v1",
        "notes": (
            "docs/MESSAGE_FORMAT.md. Hex unless the field says base64 (standard alphabet, padded). Users: the apps' "
            "records.json accounts (alice key_version 2, bob, carol), repeated in `accounts`. Businesses and "
            "customer_refs are fictional. ECDSA signatures are randomised: verify, don't reproduce (seal_fixed "
            "fixes everything else: compare `signed_part` = header_full ‖ inner_without_signature byte for byte). "
            "opens_as / not_for: `business` = the business's current KA key; a user = their pairwise key for "
            "business_id derived from the account (pairwise). signer_keys: the SIG public keys the reader trusts "
            "(the business's key history, or the event's sender_key)."
        ),
        "accounts": ACCOUNTS,
        "businesses": {bid: {"keys": [key_json(k) for k in keys]} for bid, keys in BUSINESS_KEYS.items()},
        "customer_refs": {bid: {user: ref(user, bid) for user in ("alice", "bob", "carol")} for bid in BUSINESS_KEYS},
        "pairwise": section_pairwise(),
        "registration_proof": section_registration_proof(),
        "seal_fixed": section_seal_fixed(),
        "business_to_user": section_business_to_user(),
        "user_to_business": section_user_to_business(),
        "refused": section_refused(),
        "bodies": section_bodies(),
        "text_rule": section_text_rule(),
    }


def build_webhook_signature() -> dict[str, Any]:
    # Obviously fake: 32 readable bytes, base64url (43 characters) after the `skwh_` prefix.
    secret = "skwh_" + base64.urlsafe_b64encode(b"FAKE-sekro-webhook-test-secret!!").rstrip(b"=").decode()
    previous = "skwh_" + base64.urlsafe_b64encode(b"FAKE-previous-webhook-secret-002").rstrip(b"=").decode()
    body = json.dumps(
        {
            "id": "evt_01JEXAMPLE0000000000000001",
            "type": "webhook.test",
            "created_at": "2026-12-08T09:20:00Z",
            "api_version": 1,
            "data": {"message": "This is a test event from Sekro."},
        },
        separators=(",", ":"),
    )
    t = 1765185600
    raw = body.encode("utf-8")
    return {
        "format": "sekro-webhook-signature-v1",
        "notes": (
            "Sekro-Signature = t=<t>,v1=<hex HMAC-SHA256(key = UTF-8(secret), msg = ASCII(t) ‖ '.' ‖ raw body)>"
            "[,v1=<the same with the previous secret>]. Receivers accept |now − t| ≤ 300 s, either v1."
        ),
        "secret": secret,
        "previous_secret": previous,
        "t": t,
        "body": body,
        "signed_payload_hex": (str(t).encode() + b"." + raw).hex(),
        "v1": compute_signature(secret, t, raw),
        "v1_previous": compute_signature(previous, t, raw),
        "header": signature_header(secret, t, raw),
        "header_during_rotation": signature_header(secret, t, raw, previous),
        "verify": [
            {"name": "valid", "header": signature_header(secret, t, raw), "now": t, "result": "ok"},
            {"name": "valid, 300 s later", "header": signature_header(secret, t, raw), "now": t + 300, "result": "ok"},
            {
                "name": "valid, 300 s early (clock skew)",
                "header": signature_header(secret, t, raw),
                "now": t - 300,
                "result": "ok",
            },
            {"name": "301 s old", "header": signature_header(secret, t, raw), "now": t + 301, "result": "timestamp"},
            {
                "name": "301 s in the future",
                "header": signature_header(secret, t, raw),
                "now": t - 301,
                "result": "timestamp",
            },
            {
                "name": "rotation: both signatures",
                "header": signature_header(secret, t, raw, previous),
                "now": t,
                "result": "ok",
            },
            {
                "name": "signed only with the previous secret (receiver knows only the new one)",
                "header": f"t={t},v1={compute_signature(previous, t, raw)}",
                "now": t,
                "result": "signature",
            },
            {
                "name": "body changed",
                "header": f"t={t},v1={compute_signature(secret, t, raw + b' ')}",
                "now": t,
                "result": "signature",
            },
            {
                "name": "timestamp changed",
                "header": f"t={t + 1},v1={compute_signature(secret, t, raw)}",
                "now": t,
                "result": "signature",
            },
            {"name": "no v1", "header": f"t={t}", "now": t, "result": "signature"},
            {"name": "no t", "header": f"v1={compute_signature(secret, t, raw)}", "now": t, "result": "signature"},
            {
                "name": "unknown scheme ignored",
                "header": f"t={t},v0=abc,v1={compute_signature(secret, t, raw)}",
                "now": t,
                "result": "ok",
            },
        ],
    }


def build_send_digest() -> dict[str, Any]:
    """ENVELOPE.md § Send digest: deterministic (HKDF + HMAC), so every value is reproduced exactly."""
    from sekro.crypto.digest import send_digest, send_digest_key

    shop = scalar("send digest: the shop's SIG key")
    other = scalar("send digest: another business's SIG key")
    cases = [
        ("plain", shop, BIZ_A, "order-A1042", ref("bob", BIZ_A), None, ORDER_TEXT),
        ("in_reply_to", shop, BIZ_A, "order-A1042-reply", ref("bob", BIZ_A), fixed("reply", 16), "OK, thanks."),
        ("unicode and newline", shop, BIZ_A, "promo_7", ref("alice", BIZ_A), None, "Ciao Zoë 👋\nSee you at 5."),
        ("64-character id", shop, BIZ_A, "x" * 64, ref("bob", BIZ_A), None, ORDER_TEXT),
        ("another business, same message", other, BIZ_B, "order-A1042", ref("bob", BIZ_B), None, ORDER_TEXT),
    ]
    out = []
    for name, key, business_id, cmid, customer_ref, reply, text in cases:
        digest_key = send_digest_key(key, business_id)
        out.append(
            {
                "name": name,
                "sig_private": key.private_numbers().private_value.to_bytes(32, "big").hex(),
                "business_id": business_id,
                "client_message_id": cmid,
                "customer_ref": customer_ref,
                "in_reply_to": reply.hex() if reply else None,
                "text": text,
                "digest_key": digest_key.hex(),
                "digest": send_digest(digest_key, cmid, customer_ref, reply, text),
            }
        )
    return {
        "description": "Send digest (docs/ENVELOPE.md § Send digest): K = HKDF-SHA256(SIG private scalar, "
        "salt 'sekro/v2/send-digest-key', info u8(len) || business_id, 32); digest = base64url without padding of "
        "HMAC-SHA256(K, 'sekro/v2/send-digest' || u8(len) || client_message_id || u8(len) || customer_ref || "
        "in_reply_to (16 bytes, zeros when null) || UTF-8 text).",
        "cases": out,
    }


def write(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    """``make_vectors.py`` writes every file; ``make_vectors.py webhook`` only webhook_signature.json,
    ``make_vectors.py send-digest`` only send_digest.json. Never regenerate
    business_messages.json casually: its ECDSA signatures are randomised and the apps copy it byte for byte."""
    if sys.argv[1:] == ["send-digest"]:
        write(VECTORS / "send_digest.json", build_send_digest())
        print("wrote", VECTORS / "send_digest.json")
        return
    if sys.argv[1:] == ["webhook"]:
        write(VECTORS / "webhook_signature.json", build_webhook_signature())
        print("wrote", VECTORS / "webhook_signature.json")
        return
    # Self-checks before writing: the deterministic keys are valid, the accounts are the apps'.
    for user in ("alice", "bob", "carol"):
        a = ACCOUNTS[user]
        assert key_id(x963(private_from_raw(bytes.fromhex(a["ka_private"])).public_key())) == a["ka_key_id"]
    write(VECTORS / "business_messages.json", build_business_messages())
    write(VECTORS / "webhook_signature.json", build_webhook_signature())
    write(VECTORS / "send_digest.json", build_send_digest())
    print("wrote", VECTORS / "business_messages.json", VECTORS / "webhook_signature.json", VECTORS / "send_digest.json")


if __name__ == "__main__":
    main()
