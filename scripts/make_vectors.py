#!/usr/bin/env python3
"""Generates the shared business-messaging vectors (docs/MESSAGE_FORMAT.md §10):

- ``tests/vectors/business_messages.json``: pairwise keys, registration proofs, a fixed seal, business → user and
  user → business envelopes, refused envelopes, bodies and text-rule cases;
- ``tests/vectors/webhook_signature.json``: webhook signatures (the Business API checks its signer against it);
- ``tests/vectors/send_digest.json`` and ``tests/vectors/business_templates.json`` (templates: JCS digests, body v2,
  value forms, rule 5, template send digests, language fallback, URL buttons), both deterministic.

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


# ------------------------------------------------------------------------------------------------ templates (0.3.0)

TPL_ID = "tpl_Or4dR3adyXq1"
TPL_OTHER = "tpl_B00kingRemnd"


def tpl_order_ready(version: int = 3) -> dict[str, Any]:
    """BUSINESS_TEMPLATES.md §2.1, for the fictional shop (BIZ_A)."""
    return {
        "business_id": BIZ_A,
        "template_id": TPL_ID,
        "version": version,
        "name": "order_ready",
        "category": "utility",
        "default_language": "en-US",
        "placeholders": [
            {"name": "customer", "type": "name"},
            {"name": "order", "type": "reference"},
            {"name": "total", "type": "amount"},
            {"name": "ready_at", "type": "datetime"},
            {"name": "track", "type": "url_suffix"},
        ],
        "buttons": [
            {"id": "confirm", "type": "quick_reply"},
            {"id": "change_time", "type": "quick_reply"},
            {"id": "track", "type": "url", "url": "https://shop.example.com/orders/{{track}}"},
        ],
        "localizations": {
            "en-US": {
                "header": "Order {{order}} is ready",
                "body": "Hi {{customer}}, your order ({{total}}) is ready for collection from {{ready_at}}.",
                "footer": "Example Shop",
                "buttons": ["I'll collect it", "Change time", "Track order"],
            },
            "es-ES": {
                "header": "Tu pedido {{order}} está listo",
                "body": "Hola, {{customer}}: tu pedido ({{total}}) se puede recoger desde el {{ready_at}}.",
                "footer": "Example Shop",
                "buttons": ["Lo recogeré", "Cambiar hora", "Ver pedido"],
            },
        },
    }


def tpl_every_type() -> dict[str, Any]:
    """One placeholder of each of the 8 types (7 in the text, url_suffix in a URL button)."""
    return {
        "business_id": BIZ_A,
        "template_id": TPL_OTHER,
        "version": 1,
        "name": "booking_reminder",
        "category": "utility",
        "default_language": "en-GB",
        "placeholders": [
            {"name": "note", "type": "text"},
            {"name": "guest", "type": "name"},
            {"name": "booking", "type": "reference"},
            {"name": "people", "type": "number"},
            {"name": "deposit", "type": "amount"},
            {"name": "day", "type": "date"},
            {"name": "starts_at", "type": "datetime"},
            {"name": "path", "type": "url_suffix"},
        ],
        "buttons": [
            {"id": "keep", "type": "quick_reply"},
            {"id": "manage", "type": "url", "url": "https://bookings.shop.example.com/b/{{path}}"},
        ],
        "localizations": {
            "en-GB": {
                "body": "Hello {{guest}}, booking {{booking}} for {{people}} on {{day}} ({{starts_at}}). "
                "Deposit paid: {{deposit}}. {{note}}",
                "buttons": ["Keep it", "Manage booking"],
            },
            "es-419": {
                "header": "Recordatorio · reserva {{booking}}",
                "body": "Hola, {{guest}}: tu reserva para {{people}} el {{day}} ({{starts_at}}). "
                "Depósito: {{deposit}}. {{note}} ¡Te esperamos! 🎉",
                "footer": "Ñandú Café — «Centro»",
                "buttons": ["Mantenerla", "Gestionar reserva"],
            },
        },
    }


def section_jcs() -> list[dict[str, Any]]:
    from sekro.crypto.jcs import canonicalize

    cases: list[tuple[str, Any]] = [
        ("order_ready, the spec's example (en-US and es-ES: non-ASCII as raw UTF-8)", tpl_order_ready()),
        ("booking_reminder: every placeholder type, en-GB and es-419, emoji, «», —, ·", tpl_every_type()),
        (
            "JCS: object keys sorted by UTF-16 code units, RFC 8785 §3.2.3's example: \\r (0x000d) < 1 < U+0080 < ö "
            "< € (0x20ac) < 😀 (surrogates 0xd83d 0xde00) < U+FB33 (0xfb33): not by code point, 😀 sorts before U+FB33",
            {
                "€": "Euro Sign",
                "\r": "Carriage Return",
                "דּ": "Hebrew Letter Dalet With Dagesh",
                "1": "One",
                "\U0001f600": "Emoji: Grinning Face",
                "\u0080": "Control",
                "ö": "Latin Small Letter O With Diaeresis",
            },
        ),
        (
            'JCS: string escapes (" \\ \\b \\t \\n \\f \\r, other C0 as \\u00xx lower-case, DEL and U+2028 as is)',
            {"s": 'q" b\\ \b\t\n\f\r \u0001\u001f \u007f   é'},
        ),
        (
            "JCS: integers, literals, nesting, empty containers",
            {"z": [0, -1, 9007199254740991, -9007199254740991], "a": [True, False, None], "m": {"": [], "x": {}}},
        ),
    ]
    out = []
    for name, value in cases:
        raw = canonicalize(value)
        out.append(
            {
                "name": name,
                "value": value,
                "jcs": raw.decode("utf-8"),
                "jcs_hex": raw.hex(),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    return out


VALUE_CASES: list[tuple[str, str, str]] = [
    # (type, value, note)
    ("text", "Leave it with the concierge", "plain"),
    ("text", "Café «Ñandú» — 2º piso 🎉", "non-ASCII and emoji"),
    ("text", "x" * 100, "100 characters"),
    ("text", "x" * 101, "101 characters"),
    ("text", "é" * 100, "100 characters, 200 bytes"),
    ("text", "", "empty"),
    ("text", "line 1\nline 2", "a newline (text values have none)"),
    ("text", "a\rb", "a carriage return"),
    ("text", "a\tb", "a tab"),
    ("text", "a\u0085b", "U+0085"),
    ("text", "a‮b", "U+202E bidi override"),
    ("text", "a⁧b", "U+2067 bidi isolate"),
    ("text", "a‏b", "U+200F right-to-left mark (allowed, as in the text rule)"),
    ("text", "{{customer}}", "braces are just text in a value"),
    ("name", "Ana", "plain"),
    ("name", "Zoë O'Brien-Núñez", "non-ASCII, apostrophe, hyphen"),
    ("name", "N" * 60, "60 characters"),
    ("name", "N" * 61, "61 characters"),
    ("name", "Ana\nSmith", "a newline"),
    ("reference", "A1042", "plain"),
    ("reference", "INV/2026-12/#42_b.v2", "every allowed punctuation: # / . _ -"),
    ("reference", "R" * 32, "32 characters"),
    ("reference", "R" * 33, "33 characters"),
    ("reference", "A 1042", "a space"),
    ("reference", "A1042é", "non-ASCII"),
    ("reference", "A:1042", "a colon"),
    ("number", "0", "zero"),
    ("number", "-12.5", "negative, one decimal"),
    ("number", "123456789012345.123456", "15 integer digits, 6 decimals"),
    ("number", "1234567890123456", "16 integer digits"),
    ("number", "1.1234567", "7 decimals"),
    ("number", "007", "leading zeros (allowed by the pattern)"),
    ("number", "+1", "a plus sign"),
    ("number", "1.", "a dot without decimals"),
    ("number", ".5", "no integer digit"),
    ("number", "1,5", "a decimal comma"),
    ("number", "1e3", "an exponent"),
    ("number", "1 000", "a group separator"),
    ("amount", "24.50 EUR", "EUR: 2 decimals"),
    ("amount", "24.5 EUR", "fewer decimals than the currency has: allowed"),
    ("amount", "24 EUR", "no decimals"),
    ("amount", "24.505 EUR", "EUR: 3 decimals"),
    ("amount", "-5.00 USD", "negative"),
    ("amount", "1500 JPY", "JPY: 0 decimals"),
    ("amount", "1500.0 JPY", "JPY: 1 decimal"),
    ("amount", "1000 CLP", "CLP: 0 decimals"),
    ("amount", "7.125 KWD", "KWD: 3 decimals"),
    ("amount", "7.1250 KWD", "KWD: 4 decimals"),
    ("amount", "1.2345 CLF", "CLF: 4 decimals"),
    ("amount", "1.23 XYZ", "an unlisted code of three capitals: 2 decimals"),
    ("amount", "1.234 XYZ", "an unlisted code: 3 decimals"),
    ("amount", "24.50 eur", "lower-case code"),
    ("amount", "24.50EUR", "no space"),
    ("amount", "24.50  EUR", "two spaces"),
    ("amount", "EUR 24.50", "code first"),
    ("amount", "€24.50", "a symbol"),
    ("amount", "24.50 EURO", "four letters"),
    ("date", "2026-12-20", "plain"),
    ("date", "2028-02-29", "leap day"),
    ("date", "2026-02-29", "not a leap year"),
    ("date", "2026-13-01", "month 13"),
    ("date", "2026-12-20T17:00:00Z", "a date-time"),
    ("date", "20/12/2026", "another layout"),
    ("date", "2026-1-5", "missing zeros"),
    ("datetime", "2026-12-20T17:00:00Z", "UTC"),
    ("datetime", "2026-12-20T18:00:00+01:00", "an offset"),
    ("datetime", "2026-12-20T12:00:00-05:00", "a negative offset"),
    ("datetime", "2026-12-20T17:00:00+00:00", "+00:00"),
    ("datetime", "2026-12-20T17:00:00.000Z", "fractional seconds"),
    ("datetime", "2026-12-20T17:00Z", "no seconds"),
    ("datetime", "2026-12-20T17:00:00", "no offset"),
    ("datetime", "2026-12-20t17:00:00z", "lower-case t and z"),
    ("datetime", "2026-12-20 17:00:00Z", "a space for T"),
    ("datetime", "2026-12-20T24:00:00Z", "hour 24"),
    ("datetime", "2026-12-31T23:59:60Z", "a leap second"),
    ("datetime", "2026-12-20T17:00:00+24:00", "offset hour 24"),
    ("datetime", "2026-12-20T17:00:00+0100", "offset without a colon"),
    ("datetime", "2026-02-30T17:00:00Z", "no such day"),
    ("url_suffix", "A1042", "plain"),
    ("url_suffix", "orders/A1042?ref=sms&lang=es%2DES+x~y_z.", "every allowed punctuation"),
    ("url_suffix", "u" * 200, "200 characters"),
    ("url_suffix", "u" * 201, "201 characters"),
    ("url_suffix", "a@evil.example", "@"),
    ("url_suffix", "https://evil.example", "a colon"),
    ("url_suffix", "a#b", "#"),
    ("url_suffix", "a b", "a space"),
    ("url_suffix", "a\\b", "a backslash"),
]


def section_values() -> list[dict[str, Any]]:
    from sekro.crypto.template import value_violation

    out = []
    for type_name, value, note in VALUE_CASES:
        reason = value_violation(type_name, value)
        out.append({"name": f"{type_name}: {note}", "type": type_name, "value": value, "valid": reason is None})
    return out


def _tv(name: str, type_name: str, value: str) -> Any:
    from sekro.crypto.template import TemplateValue

    return TemplateValue(name, type_name, value)


ORDER_VALUES = [
    ("customer", "name", "Ana"),
    ("order", "reference", "A1042"),
    ("ready_at", "datetime", "2026-12-20T17:00:00Z"),
    ("total", "amount", "24.50 EUR"),
    ("track", "url_suffix", "A1042"),
]
EVERY_VALUES = [
    ("booking", "reference", "BK-2026/77"),
    ("day", "date", "2026-12-24"),
    ("deposit", "amount", "1500 JPY"),
    ("guest", "name", "Zoë Núñez"),
    ("note", "text", "Mesa junto a la ventana 🎄"),
    ("path", "url_suffix", "77?lang=es"),
    ("people", "number", "4"),
    ("starts_at", "datetime", "2026-12-24T20:30:00-03:00"),
]


def _raw_v2(
    *,
    direction: int = 1,
    kind: int = 2,
    business_id: str = BIZ_A,
    customer_ref: str = "",
    in_reply_to: bytes = bytes(16),
    rest: bytes = b"",
    version: int = 2,
    pad: bool = True,
) -> bytes:
    cref = (customer_ref or ref("bob", BIZ_A)).encode()
    bid = business_id.encode()
    raw = bytes([version, direction, len(bid)]) + bid + bytes([len(cref)]) + cref + in_reply_to + bytes([kind]) + rest
    return raw + bytes(-len(raw) % 256) if pad else raw


def _section(
    template_id: str = TPL_ID,
    version: int = 3,
    digest: bytes | None = None,
    values: list[tuple[str, int | str, bytes | str]] | None = None,
    count: int | None = None,
) -> bytes:
    """A kind-2 section written by hand (no checks), so refused cases can break any rule."""
    from sekro.crypto.jcs import template_digest
    from sekro.crypto.template import VALUE_TYPES

    items: list[tuple[str, int | str, bytes | str]] = (
        values if values is not None else [(n, t, v) for n, t, v in ORDER_VALUES]
    )
    out = bytes([len(template_id)]) + template_id.encode() + struct.pack(">H", version)
    out += digest if digest is not None else template_digest(tpl_order_ready(version))
    out += bytes([len(items) if count is None else count])
    for name, type_, value in items:
        code = VALUE_TYPES[type_] if isinstance(type_, str) else type_
        raw = value.encode() if isinstance(value, str) else value
        out += bytes([len(name)]) + name.encode() + bytes([code]) + struct.pack(">H", len(raw)) + raw
    return out


def _button(template_id: str = TPL_ID, version: int = 3, button_id: str = "confirm") -> bytes:
    return (
        bytes([len(template_id)])
        + template_id.encode()
        + struct.pack(">H", version)
        + bytes([len(button_id)])
        + button_id.encode()
    )


TEMPLATE_MESSAGE_ID = fixed("template message id", 16)


def section_template_bodies() -> list[dict[str, Any]]:
    from sekro.crypto.jcs import template_digest
    from sekro.crypto.template import (
        TemplateValue,
        encode_button_body,
        encode_template_body,
        encode_template_section,
    )

    bob = ref("bob", BIZ_A)
    out: list[dict[str, Any]] = []

    def tpl_case(
        name: str, definition: dict[str, Any], values: list[tuple[str, str, str]], reply: bytes | None
    ) -> None:
        items = [TemplateValue(*v) for v in values]
        digest = template_digest(definition)
        section = encode_template_section(definition["template_id"], definition["version"], digest, items)
        body = encode_template_body(BIZ_A, bob, reply, section)
        out.append(
            {
                "name": name,
                "body": body.hex(),
                "expected": {
                    "direction": 1,
                    "kind": 2,
                    "business_id": BIZ_A,
                    "customer_ref": bob,
                    "in_reply_to": reply.hex() if reply else None,
                    "template_id": definition["template_id"],
                    "version": definition["version"],
                    "template_digest": digest.hex(),
                    "values": [{"name": n, "type": t, "value": v} for n, t, v in sorted(values)],
                },
                "section": section.hex(),
            }
        )

    tpl_case("kind 2: order_ready v3, five values sorted by name", tpl_order_ready(), ORDER_VALUES, None)
    tpl_case(
        "kind 2: every value type, non-ASCII values, in_reply_to set",
        tpl_every_type(),
        EVERY_VALUES,
        fixed("bodies v2: a reply", 16),
    )
    no_values = {**tpl_order_ready(1), "placeholders": [], "buttons": []}
    tpl_case("kind 2: no values (value_count 0)", no_values, [], None)
    eleven = [(f"p{i:02d}", "reference", f"R{i}") for i in range(11)]
    tpl_case("kind 2: 11 values (the most)", {**tpl_order_ready(1), "placeholders": []}, eleven, None)
    long_text = [("note", "text", "é" * 100)]
    tpl_case(
        "kind 2: a 100-character, 200-byte text value", {**tpl_order_ready(1), "placeholders": []}, long_text, None
    )
    for name, button_id, version in (
        ("kind 3: button reply 'confirm' to order_ready v3", "confirm", 3),
        ("kind 3: button id with digits and _", "change_time_2", 65535),
    ):
        body = encode_button_body(BIZ_A, bob, TEMPLATE_MESSAGE_ID, TPL_ID, version, button_id)
        out.append(
            {
                "name": name,
                "body": body.hex(),
                "expected": {
                    "direction": 2,
                    "kind": 3,
                    "business_id": BIZ_A,
                    "customer_ref": bob,
                    "in_reply_to": TEMPLATE_MESSAGE_ID.hex(),
                    "template_id": TPL_ID,
                    "version": version,
                    "button_id": button_id,
                },
            }
        )

    reply = TEMPLATE_MESSAGE_ID
    unknown = [
        ("kind 0", _raw_v2(kind=0, rest=_section())),
        ("kind 4", _raw_v2(kind=4, rest=_section())),
        ("kind 255 (the rest isn't read)", _raw_v2(kind=255, rest=b"\xff" * 40)),
        ("value type 9 (otherwise well formed)", _raw_v2(rest=_section(values=[("x", 9, "anything")]))),
        ("value type 0", _raw_v2(rest=_section(values=[("x", 0, "anything")]))),
        ("body_version 3", _raw_v2(version=3, rest=_section())),
    ]
    out += [{"name": n, "body": d.hex(), "expected": "unknown"} for n, d in unknown]
    good = _raw_v2(rest=_section())
    sorted_values: list[tuple[str, int | str, bytes | str]] = [(n, t, v) for n, t, v in ORDER_VALUES]
    malformed = [
        ("kind 2 sent by the user (direction 2)", _raw_v2(direction=2, rest=_section())),
        ("kind 3 sent by the business (direction 1)", _raw_v2(direction=1, kind=3, in_reply_to=reply, rest=_button())),
        ("direction 3", _raw_v2(direction=3, rest=_section())),
        ("values out of order", _raw_v2(rest=_section(values=[sorted_values[1], sorted_values[0]]))),
        ("a duplicate value name", _raw_v2(rest=_section(values=[sorted_values[0], sorted_values[0]]))),
        ("value_count 12", _raw_v2(rest=_section(values=[(f"p{i:02d}", "reference", "R") for i in range(12)]))),
        ("value_count larger than the values present", _raw_v2(rest=_section(count=6))),
        ("value name with a capital", _raw_v2(rest=_section(values=[("Customer", "name", "Ana")]))),
        ("value name empty", _raw_v2(rest=_section(values=[("", "name", "Ana")]))),
        ("value empty", _raw_v2(rest=_section(values=[("customer", "name", "")]))),
        ("value not UTF-8", _raw_v2(rest=_section(values=[("customer", "name", b"\xc3\x28")]))),
        ("text value with a newline", _raw_v2(rest=_section(values=[("note", "text", "a\nb")]))),
        ("name value of 61 characters", _raw_v2(rest=_section(values=[("customer", "name", "N" * 61)]))),
        ("reference with a space", _raw_v2(rest=_section(values=[("order", "reference", "A 1042")]))),
        ("number 1e3", _raw_v2(rest=_section(values=[("n", "number", "1e3")]))),
        ("amount with too many decimals for JPY", _raw_v2(rest=_section(values=[("total", "amount", "1.5 JPY")]))),
        ("amount with a lower-case code", _raw_v2(rest=_section(values=[("total", "amount", "1.50 eur")]))),
        ("date 2026-02-30", _raw_v2(rest=_section(values=[("day", "date", "2026-02-30")]))),
        (
            "datetime with fractional seconds",
            _raw_v2(rest=_section(values=[("t", "datetime", "2026-12-20T17:00:00.5Z")])),
        ),
        ("datetime without an offset", _raw_v2(rest=_section(values=[("t", "datetime", "2026-12-20T17:00:00")]))),
        ("url_suffix with @", _raw_v2(rest=_section(values=[("track", "url_suffix", "a@evil.example")]))),
        ("template_id without the tpl_ prefix", _raw_v2(rest=_section(template_id="Or4dR3adyXq1abc"))),
        ("template_id with a space", _raw_v2(rest=_section(template_id="tpl_Or4d R3ady"))),
        ("version 0", _raw_v2(rest=_section(version=0, digest=bytes(32)))),
        ("button reply without in_reply_to", _raw_v2(direction=2, kind=3, rest=_button())),
        (
            "button_id with a capital",
            _raw_v2(direction=2, kind=3, in_reply_to=reply, rest=_button(button_id="Confirm")),
        ),
        ("button_id empty", _raw_v2(direction=2, kind=3, in_reply_to=reply, rest=_button(button_id=""))),
        ("trailing non-zero byte after the last value", good[:-1] + b"\x01"),
        ("padding of 256 bytes or more", good + bytes(256)),
        ("length not a multiple of 256", good[:-1]),
        ("no padding at all", _raw_v2(rest=_section(), pad=False)),
        ("truncated inside the digest", _raw_v2(rest=_section()[:30], pad=False)),
        ("an unknown value type and bad padding: malformed wins", good[:-1] + b"\x01"),
    ]
    # The last case really carries an unknown type: rebuild it.
    unknown_bad = _raw_v2(rest=_section(values=[("x", 9, "anything")]))
    malformed[-1] = (malformed[-1][0], unknown_bad[:-1] + b"\x01")
    out += [{"name": n, "body": d.hex(), "expected": "malformed"} for n, d in malformed]
    return out


def section_template_checks() -> list[dict[str, Any]]:
    """Rule 5: a decoded kind-2 body against the message's plain metadata and the definition fetched for it."""
    from sekro.crypto.jcs import template_digest
    from sekro.crypto.template import TemplateValue, encode_template_body, encode_template_section

    bob = ref("bob", BIZ_A)
    definition = tpl_order_ready()
    digest = template_digest(definition)

    def body(values: list[tuple[str, str, str]], *, version: int = 3, dig: bytes = digest) -> str:
        section = encode_template_section(TPL_ID, version, dig, [TemplateValue(*v) for v in values])
        return encode_template_body(BIZ_A, bob, None, section).hex()

    edited = tpl_order_ready()
    edited["localizations"]["en-US"]["body"] = edited["localizations"]["en-US"]["body"].replace("Hi", "Hey")
    cases = [
        ("matches", body(ORDER_VALUES), 3, "ok"),
        (
            "signed over another wording (the server changed one word)",
            body(ORDER_VALUES, dig=template_digest(edited)),
            3,
            "digest",
        ),
        ("plain metadata names version 4, the body version 3", body(ORDER_VALUES), 4, "metadata"),
        ("a value missing", body(ORDER_VALUES[:-1]), 3, "missing_value"),
        ("an undeclared value", body([*ORDER_VALUES, ("tip", "number", "2")]), 3, "unexpected_value"),
        ("a declared value with another type", body([("customer", "text", "Ana"), *ORDER_VALUES[1:]]), 3, "wrong_type"),
    ]
    return [
        {
            "name": name,
            "definition": "order_ready_v3",
            "metadata": {"template_id": TPL_ID, "version": version},
            "body": hexbody,
            "result": result,
        }
        for name, hexbody, version, result in cases
    ]


def section_send_digest_template() -> list[dict[str, Any]]:
    from sekro.crypto.digest import send_digest, send_digest_key, send_digest_template
    from sekro.crypto.jcs import template_digest
    from sekro.crypto.template import TemplateValue, encode_template_section

    shop = scalar("send digest: the shop's SIG key")
    other = scalar("send digest: another business's SIG key")
    order = encode_template_section(
        TPL_ID, 3, template_digest(tpl_order_ready()), [TemplateValue(*v) for v in ORDER_VALUES]
    )
    every = encode_template_section(
        TPL_OTHER, 1, template_digest(tpl_every_type()), [TemplateValue(*v) for v in EVERY_VALUES]
    )
    later = encode_template_section(
        TPL_ID,
        4,
        template_digest(tpl_order_ready(4)),
        [TemplateValue(*v) for v in ORDER_VALUES],
    )
    cases = [
        ("order_ready v3", shop, BIZ_A, "ready-A1042", ref("bob", BIZ_A), None, order),
        (
            "every value type, with in_reply_to",
            shop,
            BIZ_A,
            "booking-77",
            ref("alice", BIZ_A),
            fixed("reply", 16),
            every,
        ),
        ("the same values under v4: another digest", shop, BIZ_A, "ready-A1042", ref("bob", BIZ_A), None, later),
        ("another business, same section", other, BIZ_B, "ready-A1042", ref("bob", BIZ_B), None, order),
    ]
    out = []
    for name, key, business_id, cmid, customer_ref, reply, section in cases:
        digest_key = send_digest_key(key, business_id)
        out.append(
            {
                "name": name,
                "sig_private": key.private_numbers().private_value.to_bytes(32, "big").hex(),
                "business_id": business_id,
                "client_message_id": cmid,
                "customer_ref": customer_ref,
                "in_reply_to": reply.hex() if reply else None,
                "section": section.hex(),
                "digest_key": digest_key.hex(),
                "digest": send_digest_template(digest_key, cmid, customer_ref, reply, section),
            }
        )
    # Label separation: a text whose UTF-8 bytes equal a section gets another digest.
    text = "a template section, as text"
    digest_key = send_digest_key(shop, BIZ_A)
    out.append(
        {
            "name": "label separation: these section bytes as a text message's text give send_digest_of_text instead",
            "sig_private": shop.private_numbers().private_value.to_bytes(32, "big").hex(),
            "business_id": BIZ_A,
            "client_message_id": "same-bytes",
            "customer_ref": ref("bob", BIZ_A),
            "in_reply_to": None,
            "section": text.encode().hex(),
            "digest_key": digest_key.hex(),
            "digest": send_digest_template(digest_key, "same-bytes", ref("bob", BIZ_A), None, text.encode()),
            "send_digest_of_text": send_digest(digest_key, "same-bytes", ref("bob", BIZ_A), None, text),
        }
    )
    return out


def section_language_fallback() -> list[dict[str, Any]]:
    from sekro.crypto.template import pick_language

    cases: list[tuple[str, list[str], str, str | None]] = [
        ("the app's language", ["en-US", "es-ES"], "en-US", "es-ES"),
        ("the app's language, also the default", ["en-US", "es-ES"], "en-US", "en-US"),
        ("sibling en-GB → en-US", ["en-US", "es-ES"], "es-ES", "en-GB"),
        ("sibling en-US → en-GB", ["en-GB", "es-ES"], "es-ES", "en-US"),
        ("sibling es-419 → es-ES", ["en-US", "es-ES"], "en-US", "es-419"),
        ("sibling es-ES → es-419", ["en-GB", "es-419"], "en-GB", "es-ES"),
        ("no sibling available: the default", ["en-US", "en-GB"], "en-GB", "es-ES"),
        ("en-US app, only Spanish: the default es-419", ["es-ES", "es-419"], "es-419", "en-US"),
        ("an app language outside the four: the default", ["en-US", "en-GB", "es-ES"], "en-GB", "fr-FR"),
        ("no app language: the default", ["en-US", "es-ES"], "es-ES", None),
        (
            "default missing from the definition: first of en-US, en-GB, es-ES, es-419",
            ["es-419", "en-GB"],
            "en-US",
            "fr-FR",
        ),
        ("default missing, only es-*: es-ES before es-419", ["es-419", "es-ES"], "en-US", None),
        ("default missing, one language", ["es-419"], "en-US", "en-US"),
    ]
    out = []
    for name, available, default, app in cases:
        out.append(
            {
                "name": name,
                "available": available,
                "default_language": default,
                "app_language": app,
                "expected": pick_language(available, app, default),
            }
        )
    return out


def section_url_buttons() -> list[dict[str, Any]]:
    from sekro.crypto.template import button_final_url, link_allowed

    shop = ["shop.example.com"]
    cases: list[tuple[str, str, str | None, list[str]]] = [
        ("approved domain, fixed URL", "https://shop.example.com/help", None, shop),
        ("approved domain, suffix", "https://shop.example.com/orders/{{track}}", "A1042", shop),
        ("suffix with a query", "https://shop.example.com/o?id={{track}}", "A1042&lang=es", shop),
        ("subdomain of an approved domain", "https://track.shop.example.com/{{track}}", "A1042", shop),
        ("explicit port 443", "https://shop.example.com:443/orders/{{track}}", "A1042", shop),
        ("upper-case scheme and host", "HTTPS://Shop.Example.COM/orders/{{track}}", "A1042", shop),
        ("second approved domain", "https://example.org/{{track}}", "x", ["shop.example.com", "example.org"]),
        ("look-alike: ends with the domain's letters", "https://evilshop.example.com/{{track}}", "A1042", shop),
        (
            "look-alike: the domain as a subdomain of another",
            "https://shop.example.com.evil.example/{{track}}",
            "A1042",
            shop,
        ),
        ("parent of the approved domain", "https://example.com/{{track}}", "A1042", shop),
        ("http", "http://shop.example.com/orders/{{track}}", "A1042", shop),
        ("userinfo trick", "https://shop.example.com@evil.example/{{track}}", "A1042", shop),
        ("another port", "https://shop.example.com:8443/{{track}}", "A1042", shop),
        ("IDN look-alike host", "https://shop.exаmple.com/{{track}}", "A1042", shop),
        ("suffix right after the host adds a host label", "https://shop.example.com{{track}}", ".evil.example/x", shop),
        ("suffix right after the host, path only", "https://shop.example.com{{track}}", "/orders/A1042", shop),
        ("suffix with //host stays a path", "https://shop.example.com/{{track}}", "//evil.example/x", shop),
        (
            "suffix trying userinfo: @ isn't a suffix character",
            "https://shop.example.com{{track}}",
            "@evil.example",
            shop,
        ),
        (
            "suffix trying a scheme: : isn't a suffix character",
            "https://shop.example.com/r?u={{track}}",
            "https://evil.example",
            shop,
        ),
        ("no approved domains", "https://shop.example.com/{{track}}", "A1042", []),
    ]
    out = []
    for name, url, suffix, domains in cases:
        try:
            final: str | None = button_final_url(url, suffix)
        except ValueError:
            final = None
        out.append(
            {
                "name": name,
                "url": url,
                "suffix": suffix,
                "link_domains": domains,
                "final_url": final,
                "allowed": final is not None and link_allowed(final, domains),
            }
        )
    return out


def build_business_templates() -> dict[str, Any]:
    from sekro.crypto.template import CURRENCY_DECIMALS

    return {
        "format": "sekro-business-templates-v1",
        "notes": (
            "docs/MESSAGE_FORMAT.md §11–§14 (template definition and digest, body version 2, value forms, URL "
            "buttons, language) and docs/ENVELOPE.md §9.1 (the template send digest). Everything here is "
            "deterministic. Hex unless a field says otherwise. Ids, refs and templates are fictional. "
            "jcs: `value` → `jcs` (the canonical text; `jcs_hex` its UTF-8 bytes) → `sha256` (= the template_digest "
            "when `value` is a definition). values: `value` is the canonical form of `type` iff `valid`. "
            "template_bodies: `body` → `expected` fields (values sorted by name; `section` = the bytes the template "
            "send digest covers), or `unknown` (shown as 'Update Sekro to see this message.') or `malformed`. "
            "template_checks: rule 5, body + plain metadata + `definitions[definition]` → `ok` or the failure. "
            "language_fallback: `expected` is the localization to show. url_buttons: the URL's trailing "
            "{{placeholder}} replaced by `suffix` → `final_url` (null when the suffix isn't a url_suffix value) and "
            "`allowed` (https, no userinfo, no port but 443, host = an approved domain or a subdomain of one)."
        ),
        "currency_decimals": {"default": 2, "exceptions": dict(sorted(CURRENCY_DECIMALS.items()))},
        "definitions": {"order_ready_v3": tpl_order_ready(), "booking_reminder_v1": tpl_every_type()},
        "jcs": section_jcs(),
        "values": section_values(),
        "template_bodies": section_template_bodies(),
        "template_checks": section_template_checks(),
        "send_digest_template": section_send_digest_template(),
        "language_fallback": section_language_fallback(),
        "url_buttons": section_url_buttons(),
    }


def write(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    """``make_vectors.py`` writes every file; ``make_vectors.py webhook`` only webhook_signature.json,
    ``make_vectors.py send-digest`` only send_digest.json, ``make_vectors.py templates`` only
    business_templates.json (deterministic: identical on every run). Never regenerate
    business_messages.json casually: its ECDSA signatures are randomised and the apps copy it byte for byte."""
    if sys.argv[1:] == ["send-digest"]:
        write(VECTORS / "send_digest.json", build_send_digest())
        print("wrote", VECTORS / "send_digest.json")
        return
    if sys.argv[1:] == ["templates"]:
        write(VECTORS / "business_templates.json", build_business_templates())
        print("wrote", VECTORS / "business_templates.json")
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
    write(VECTORS / "business_templates.json", build_business_templates())
    print("wrote", VECTORS / "business_messages.json", VECTORS / "webhook_signature.json", VECTORS / "send_digest.json")
    print("wrote", VECTORS / "business_templates.json")


if __name__ == "__main__":
    main()
