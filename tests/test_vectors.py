"""The shared vectors, on every run: the apps' chat_text (cross-platform proof of the SKRE v2 code) and
business_messages.json section by section (docs/MESSAGE_FORMAT.md §10)."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from sekro.crypto import (
    MAX_TEXT_CODE_POINTS,
    check_text,
    decode_body,
    derive_pairwise,
    open_business_message,
    reduce_scalar,
    registration_proof_message,
    seal_business_message,
    text_rule_violation,
    user_key_proof_message,
)
from sekro.crypto import envelope as env
from sekro.crypto._ec import (
    b64decode,
    key_id,
    key_id_bytes,
    private_from_raw,
    public_from_x963,
    verify_raw,
    x963,
)
from sekro.errors import InvalidText, MessageDecryptionError

from .conftest import APPS, load

V = load("business_messages.json")
ROOT = Path(__file__).resolve().parents[1]


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location("make_vectors", ROOT / "scripts" / "make_vectors.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------- apps (apps_records_v2.json, ENVELOPE.md §8)


def _account_ka(name: str) -> Any:
    return private_from_raw(bytes.fromhex(APPS["accounts"][name]["ka_private"]))


@pytest.mark.parametrize("who", APPS["chat_text"]["opens_as"])
def test_apps_chat_text_opens(who: str) -> None:
    """The apps' chat text (Alice → Bob) opens with the SDK's envelope code as Bob and Alice: byte-for-byte SKRE v2."""
    case = APPS["chat_text"]
    data = base64.b64decode(case["message"]["envelope"])
    inner = env.open_inner(data, [_account_ka(who)])
    assert inner.payload_type == 2
    assert inner.body.decode("utf-8") == case["expected_text"]
    assert inner.created_at_ms == case["expected_created_at_ms"]
    assert inner.sender_user_id == case["message"]["from_user_id"]
    sender = APPS["accounts"]["alice"]
    sig = public_from_x963(base64.b64decode(sender["sig_public_key"]))
    assert inner.sender_sig_key_id.hex() == sender["sig_key_id"]
    assert verify_raw(sig, inner.signature, inner.signed_message)


@pytest.mark.parametrize("who", APPS["chat_text"]["not_for"])
def test_apps_chat_text_not_for(who: str) -> None:
    data = base64.b64decode(APPS["chat_text"]["message"]["envelope"])
    with pytest.raises(MessageDecryptionError) as err:
        env.open_inner(data, [_account_ka(who)])
    assert err.value.reason == "not_for_you"


def test_apps_accounts_are_the_vector_users() -> None:
    assert V["accounts"] == APPS["accounts"]
    for name, account in APPS["accounts"].items():
        ka = x963(_account_ka(name).public_key())
        assert base64.b64encode(ka).decode() == account["ka_public_key"]
        assert key_id(ka) == account["ka_key_id"]


# ------------------------------------------------------------------------------------- pairwise


@pytest.mark.parametrize("case", V["pairwise"]["cases"], ids=lambda c: c["name"])
def test_pairwise(case: dict[str, Any]) -> None:
    p = derive_pairwise(bytes.fromhex(case["ka_private"]), case["business_id"], case["key_version"])
    assert p.okm_ka.hex() == case["okm_ka"]
    assert p.okm_sig.hex() == case["okm_sig"]
    assert p.ka_private.private_numbers().private_value == int(case["d_ka"], 16)
    assert p.sig_private.private_numbers().private_value == int(case["d_sig"], 16)
    assert reduce_scalar(p.okm_ka) == int(case["d_ka"], 16)
    assert base64.b64encode(p.ka_public_x963).decode() == case["ka_public_key"]
    assert base64.b64encode(p.sig_public_x963).decode() == case["sig_public_key"]
    assert p.ka_key_id == case["ka_key_id"] and p.sig_key_id == case["sig_key_id"]
    assert (
        user_key_proof_message(case["business_id"], case["key_version"], p.ka_public_x963, p.sig_public_x963).hex()
        == case["user_proof_message"]
    )


def test_pairwise_keys_are_unrelated() -> None:
    cases = V["pairwise"]["cases"]
    assert len({c["ka_public_key"] for c in cases}) == len(cases)
    accounts = {a["ka_public_key"] for a in APPS["accounts"].values()}
    assert not accounts & {c["ka_public_key"] for c in cases}


@pytest.mark.parametrize("case", V["pairwise"]["reduction"], ids=lambda c: c["name"])
def test_pairwise_reduction(case: dict[str, Any]) -> None:
    assert reduce_scalar(bytes.fromhex(case["okm"])).to_bytes(32, "big").hex() == case["d"]


def test_reduction_edge_cases_are_present() -> None:
    ds = {c["d"] for c in V["pairwise"]["reduction"]}
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    assert (1).to_bytes(32, "big").hex() in ds  # mod = 0
    assert (n - 1).to_bytes(32, "big").hex() in ds  # mod = n − 2


# ------------------------------------------------------------------------------------- registration proof


@pytest.mark.parametrize("case", V["registration_proof"], ids=lambda c: c["name"])
def test_registration_proof(case: dict[str, Any]) -> None:
    ka, sig = b64decode(case["ka_public_key"]), b64decode(case["sig_public_key"])
    message = registration_proof_message(case["business_id"], ka, sig)
    assert message.hex() == case["message"]
    assert verify_raw(public_from_x963(sig), b64decode(case["proof"]), message) is case["valid"]


# ------------------------------------------------------------------------------------- seal_fixed


@pytest.mark.parametrize("case", V["seal_fixed"], ids=lambda c: c["name"])
def test_seal_fixed_bytes(case: dict[str, Any]) -> None:
    """Fixed ephemeral key, nonces, message_id and created_at_ms → the exact header_full ‖ inner_without_signature."""
    generator = _generator()
    inputs = next(i for i in generator.seal_fixed_inputs() if i["name"] == case["name"])
    rnd = env.SealRandomness(
        ephemeral_private=private_from_raw(bytes.fromhex(case["ephemeral_private"])),
        message_id=bytes.fromhex(case["message_id"]),
        cek=bytes.fromhex(case["cek"]),
        content_nonce=bytes.fromhex(case["content_nonce"]),
        wrap_nonces=tuple(bytes.fromhex(n) for n in case["wrap_nonces"]),
    )
    recipients = [env.Recipient(b64decode(r["ka_public_key"]), r["key_version"]) for r in case["recipients"]]
    parts = seal_business_message(
        direction=case["direction"],
        business_id=case["business_id"],
        customer_ref=case["customer_ref"],
        text=case["text"],
        in_reply_to=bytes.fromhex(case["in_reply_to"]) if case["in_reply_to"] else None,
        sender_sig_private=inputs["sig_private"],
        recipients=recipients,
        created_at_ms=case["created_at_ms"],
        randomness=rnd,
    )
    assert parts.header_full.hex() == case["header_full"]
    assert parts.inner_without_signature.hex() == case["inner_without_signature"]
    assert (parts.header_full + parts.inner_without_signature).hex() == case["signed_part"]
    assert key_id(x963(inputs["sig_private"].public_key())) == case["sender_sig_key_id"]
    # The stored envelope (with its random signature) has the same header and verifies.
    stored = b64decode(case["envelope"])
    assert stored.startswith(parts.header_full)
    business = V["businesses"][case["business_id"]]["keys"]
    opener = (
        private_from_raw(bytes.fromhex(next(k for k in business if not k["retired"])["ka_private"]))
        if case["direction"] == 2
        else None
    )
    if opener is not None:
        inner = env.open_inner(stored, [opener])
        assert inner.signed_message == b"sekro/v2/sig" + parts.header_full + parts.inner_without_signature
        assert verify_raw(inputs["sig_private"].public_key(), inner.signature, inner.signed_message)


def test_deterministic_sections_match_the_generator() -> None:
    """The committed file is what scripts/make_vectors.py makes (every deterministic part)."""
    generator = _generator()
    assert generator.section_pairwise() == V["pairwise"]
    assert generator.section_bodies() == V["bodies"]
    assert generator.section_text_rule() == V["text_rule"]
    for fresh, stored in zip(generator.section_seal_fixed(), V["seal_fixed"], strict=True):
        assert {k: v for k, v in fresh.items() if k != "envelope"} == {
            k: v for k, v in stored.items() if k != "envelope"
        }
    for fresh, stored in zip(generator.section_registration_proof(), V["registration_proof"], strict=True):
        assert fresh["message"] == stored["message"]
    assert generator.build_webhook_signature() == load("webhook_signature.json")
    assert generator.build_send_digest() == load("send_digest.json")


# ------------------------------------------------------------------------------------- envelopes


def _ka_for(who: str, business_id: str) -> Any:
    if who == "business":
        keys = V["businesses"][business_id]["keys"]
        return private_from_raw(bytes.fromhex(next(k for k in keys if not k["retired"])["ka_private"]))
    account = V["accounts"][who]
    return derive_pairwise(bytes.fromhex(account["ka_private"]), business_id, account["key_version"]).ka_private


def _signers(keys: list[str]) -> dict[bytes, bytes]:
    return {key_id_bytes(b64decode(k)): b64decode(k) for k in keys}


def _open(case: dict[str, Any], who: str, direction: int, signer_keys: list[str], ref: str | None = None) -> Any:
    return open_business_message(
        b64decode(case["envelope"]),
        ka_privates=[_ka_for(who, case["business_id"])],
        signer_keys=_signers(signer_keys),
        direction=direction,
        business_id=case["business_id"],
        customer_ref=ref or case["customer_ref"],
    )


def _check_expected(opened: Any, expected: dict[str, Any]) -> None:
    assert opened.direction == expected["direction"]
    assert opened.text == expected["text"]
    assert opened.created_at_ms == expected["created_at_ms"]
    assert (opened.in_reply_to.hex() if opened.in_reply_to else None) == expected["in_reply_to"]


@pytest.mark.parametrize("case", V["business_to_user"], ids=lambda c: c["name"])
def test_business_to_user(case: dict[str, Any]) -> None:
    for who in case["opens_as"]:
        _check_expected(_open(case, who, 1, case["signer_keys"]), case["expected"])
    for who in case["not_for"]:
        with pytest.raises(MessageDecryptionError) as err:
            _open(case, who, 1, case["signer_keys"])
        assert err.value.reason == "not_for_you"
    data = b64decode(case["envelope"])
    assert data[88] == 2 and len(data) <= 8192
    assert [e.key_version for e in env.parse(data).entries] == [
        case["recipient_key_version"],
        case["business_key_version"],
    ]


@pytest.mark.parametrize("case", V["user_to_business"], ids=lambda c: c["name"])
def test_user_to_business(case: dict[str, Any]) -> None:
    sender = case["sender_key"]
    assert key_id(b64decode(sender["sig_public_key"])) == sender["sig_key_id"]
    for who in case["opens_as"]:
        _check_expected(_open(case, who, 2, [sender["sig_public_key"]]), case["expected"])
    for who in case["not_for"]:
        with pytest.raises(MessageDecryptionError) as err:
            _open(case, who, 2, [sender["sig_public_key"]])
        assert err.value.reason == "not_for_you"


@pytest.mark.parametrize("case", V["refused"], ids=lambda c: c["name"])
def test_refused(case: dict[str, Any]) -> None:
    with pytest.raises(MessageDecryptionError) as err:
        _open(case, case["open_as"], case["direction"], case["signer_keys"])
    assert err.value.reason == case["error"]


def test_refused_covers_the_design_cases() -> None:
    names = " | ".join(c["name"] for c in V["refused"])
    for needle in ("wrong signer", "another ref", "another business", "retired-key signature", "flipped tag"):
        assert needle in names


# ------------------------------------------------------------------------------------- bodies and text


@pytest.mark.parametrize("case", V["bodies"], ids=lambda c: c["name"])
def test_bodies(case: dict[str, Any]) -> None:
    data = bytes.fromhex(case["body"])
    expected = case["expected"]
    if expected in ("unknown", "malformed"):
        with pytest.raises(MessageDecryptionError) as err:
            decode_body(data)
        assert err.value.reason == ("unsupported" if expected == "unknown" else "malformed")
        return
    body = decode_body(data)
    assert body.direction == expected["direction"]
    assert body.business_id == expected["business_id"]
    assert body.customer_ref == expected["customer_ref"]
    assert body.text == expected["text"]
    assert (None if body.in_reply_to == bytes(16) else body.in_reply_to.hex()) == expected["in_reply_to"]
    from sekro.crypto import encode_body

    rebuilt = encode_body(
        body.direction,
        body.business_id,
        body.customer_ref,
        body.text,
        None if body.in_reply_to == bytes(16) else body.in_reply_to,
    )
    assert rebuilt == data


@pytest.mark.parametrize("case", V["text_rule"], ids=lambda c: c["name"])
def test_text_rule(case: dict[str, Any]) -> None:
    data = bytes.fromhex(case["text"])
    assert (text_rule_violation(data) is None) is case["valid"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        assert not case["sdk_accepts"]
        return
    if case["sdk_accepts"]:
        assert check_text(text) == data
    else:
        with pytest.raises(InvalidText):
            check_text(text)
    assert case["sdk_accepts"] == (case["valid"] and len(text) <= MAX_TEXT_CODE_POINTS)


def test_webhook_vector_file_shape() -> None:
    w = load("webhook_signature.json")
    assert w["header"] == f"t={w['t']},v1={w['v1']}"
    assert w["header_during_rotation"] == f"t={w['t']},v1={w['v1']},v1={w['v1_previous']}"
    assert json.loads(w["body"])["type"] == "webhook.test"
