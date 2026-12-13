"""tests/vectors/business_templates.json (docs/MESSAGE_FORMAT.md §11–§13, ENVELOPE.md §9.1), section by section, plus
independent checks written from the spec text (JCS of ASCII-keyed definitions, the template send digest)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sekro.crypto import (
    ButtonBody,
    TemplateBody,
    TemplateValue,
    canonicalize,
    decode_business_body,
    encode_button_body,
    encode_template_body,
    encode_template_section,
    send_digest_key,
    send_digest_template,
    template_digest,
)
from sekro.crypto._ec import private_from_raw
from sekro.crypto.template import (
    CURRENCY_DECIMALS,
    button_final_url,
    link_allowed,
    pick_language,
    template_message_violation,
    value_violation,
)
from sekro.errors import MessageDecryptionError

from .conftest import load

V = load("business_templates.json")
ROOT = Path(__file__).resolve().parents[1]


def test_file_shape() -> None:
    assert V["format"] == "sekro-business-templates-v1"
    assert V["currency_decimals"] == {"default": 2, "exceptions": dict(sorted(CURRENCY_DECIMALS.items()))}
    for section in ("jcs", "values", "template_bodies", "template_checks", "send_digest_template"):
        assert V[section], section
    assert V == json.loads(json.dumps(V))


# ------------------------------------------------------------------------------------------- JCS and digests


@pytest.mark.parametrize("case", V["jcs"], ids=lambda c: c["name"][:40])
def test_jcs(case: dict[str, Any]) -> None:
    raw = canonicalize(case["value"])
    assert raw.decode("utf-8") == case["jcs"] and raw.hex() == case["jcs_hex"]
    assert hashlib.sha256(raw).hexdigest() == case["sha256"]


def test_definitions_digest_and_independent_jcs() -> None:
    by_value = {json.dumps(c["value"], sort_keys=True): c["sha256"] for c in V["jcs"]}
    for definition in V["definitions"].values():
        assert template_digest(definition).hex() == by_value[json.dumps(definition, sort_keys=True)]
        # Every key of a definition is ASCII, where UTF-16 order = code point order: json.dumps agrees.
        plain = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        assert canonicalize(definition) == plain


def test_jcs_refuses_what_it_cannot_canonicalize() -> None:
    for bad in (1.5, 2**53, {1: "x"}, "\ud800", b"x", {"a": object()}):
        with pytest.raises(ValueError):
            canonicalize(bad)


# ------------------------------------------------------------------------------------------- value forms


@pytest.mark.parametrize("case", V["values"], ids=lambda c: c["name"])
def test_values(case: dict[str, Any]) -> None:
    assert (value_violation(case["type"], case["value"]) is None) == case["valid"]


def test_values_cover_every_type_both_ways() -> None:
    for type_name in ("text", "name", "reference", "number", "amount", "date", "datetime", "url_suffix"):
        seen = {c["valid"] for c in V["values"] if c["type"] == type_name}
        assert seen == {True, False}, type_name


# ------------------------------------------------------------------------------------------- bodies


def _expected_fields(body: TemplateBody | ButtonBody) -> dict[str, Any]:
    out: dict[str, Any] = {
        "direction": body.direction,
        "kind": body.kind,
        "business_id": body.business_id,
        "customer_ref": body.customer_ref,
        "in_reply_to": None if body.in_reply_to == bytes(16) else body.in_reply_to.hex(),
        "template_id": body.template_id,
        "version": body.version,
    }
    if isinstance(body, TemplateBody):
        out["template_digest"] = body.template_digest.hex()
        out["values"] = [{"name": v.name, "type": v.type, "value": v.value} for v in body.values]
    else:
        out["button_id"] = body.button_id
    return out


@pytest.mark.parametrize("case", V["template_bodies"], ids=lambda c: c["name"])
def test_template_bodies(case: dict[str, Any]) -> None:
    data = bytes.fromhex(case["body"])
    expected = case["expected"]
    if expected in ("unknown", "malformed"):
        with pytest.raises(MessageDecryptionError) as err:
            decode_business_body(data)
        assert err.value.reason == ("unsupported" if expected == "unknown" else "malformed")
        return
    body = decode_business_body(data)
    assert not isinstance(body, bytes)
    assert isinstance(body, (TemplateBody, ButtonBody))
    assert _expected_fields(body) == expected
    reply = bytes.fromhex(expected["in_reply_to"]) if expected["in_reply_to"] else None
    if isinstance(body, TemplateBody):  # encoding the fields gives the same bytes
        values = [TemplateValue(v["name"], v["type"], v["value"]) for v in expected["values"]]
        section = encode_template_section(
            expected["template_id"], expected["version"], bytes.fromhex(expected["template_digest"]), values
        )
        assert section.hex() == case["section"] == body.section().hex()
        assert encode_template_body(expected["business_id"], expected["customer_ref"], reply, section) == data
    else:
        assert reply is not None
        rebuilt = encode_button_body(
            expected["business_id"],
            expected["customer_ref"],
            reply,
            expected["template_id"],
            expected["version"],
            expected["button_id"],
        )
        assert rebuilt == data


def test_bodies_cover_the_test_plan() -> None:
    names = " | ".join(c["name"] for c in V["template_bodies"])
    for needle in ("kind 2 sent by the user", "kind 3 sent by the business", "value type 9", "out of order",
                   "trailing non-zero", "amount with too many decimals", "kind 3:", "every value type"):  # fmt: skip
        assert needle in names, needle


@pytest.mark.parametrize("case", V["template_checks"], ids=lambda c: c["name"])
def test_template_checks(case: dict[str, Any]) -> None:
    definition = V["definitions"][case["definition"]]
    body = decode_business_body(bytes.fromhex(case["body"]))
    assert isinstance(body, TemplateBody)
    meta = case["metadata"]
    result = template_message_violation(
        body, meta["template_id"], meta["version"], definition, template_digest(definition)
    )
    assert (result or "ok") == case["result"]


# ------------------------------------------------------------------------------------------- send digest (§9.1)


def _independent(case: dict[str, Any]) -> str:
    """ENVELOPE.md §9 / §9.1, from the text, with cryptography's HKDF and the stdlib HMAC."""
    scalar = bytes.fromhex(case["sig_private"])
    bid = case["business_id"].encode()
    key = HKDF(hashes.SHA256(), 32, b"sekro/v2/send-digest-key", bytes([len(bid)]) + bid).derive(scalar)
    assert key.hex() == case["digest_key"]
    cmid, ref = case["client_message_id"].encode(), case["customer_ref"].encode()
    reply = bytes.fromhex(case["in_reply_to"]) if case["in_reply_to"] else bytes(16)
    msg = b"sekro/v2/send-digest-template" + bytes([len(cmid)]) + cmid + bytes([len(ref)]) + ref + reply
    mac = hmac.new(key, msg + bytes.fromhex(case["section"]), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


@pytest.mark.parametrize("case", V["send_digest_template"], ids=lambda c: c["name"][:40])
def test_send_digest_template(case: dict[str, Any]) -> None:
    sig = private_from_raw(bytes.fromhex(case["sig_private"]))
    key = send_digest_key(sig, case["business_id"])
    reply = bytes.fromhex(case["in_reply_to"]) if case["in_reply_to"] else None
    digest = send_digest_template(
        key, case["client_message_id"], case["customer_ref"], reply, bytes.fromhex(case["section"])
    )
    assert digest == case["digest"] == _independent(case) and len(digest) == 43
    if "send_digest_of_text" in case:
        assert case["send_digest_of_text"] != digest


# ------------------------------------------------------------------------------------------- language and URLs


@pytest.mark.parametrize("case", V["language_fallback"], ids=lambda c: c["name"])
def test_language_fallback(case: dict[str, Any]) -> None:
    assert pick_language(case["available"], case["app_language"], case["default_language"]) == case["expected"]


@pytest.mark.parametrize("case", V["url_buttons"], ids=lambda c: c["name"])
def test_url_buttons(case: dict[str, Any]) -> None:
    try:
        final: str | None = button_final_url(case["url"], case["suffix"])
    except ValueError:
        final = None
    assert final == case["final_url"]
    assert (final is not None and link_allowed(final, case["link_domains"])) == case["allowed"]


def test_file_is_what_the_generator_writes() -> None:
    """Deterministic: scripts/make_vectors.py templates rewrites this file byte for byte."""
    spec = importlib.util.spec_from_file_location("make_vectors", ROOT / "scripts" / "make_vectors.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    built = json.dumps(module.build_business_templates(), indent=1, ensure_ascii=False) + "\n"
    assert built == (ROOT / "tests" / "vectors" / "business_templates.json").read_text(encoding="utf-8")
