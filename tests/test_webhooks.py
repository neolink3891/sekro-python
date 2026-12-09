"""Webhooks: signatures (good, bad, two secrets, old and future timestamps, the shared vector), typed events,
decryption of replies with current + previous keys, bindings, key pins."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest

from sekro import (
    Client,
    ConsentRevoked,
    InMemoryKeyPinStore,
    JSONFileKeyPinStore,
    KeyPinStore,
    MessageDecryptionError,
    MessageDelivered,
    MessageReceived,
    MessagingKey,
    PinnedKey,
    UnknownEvent,
    WebhookPayloadError,
    WebhookSignatureError,
    WebhookTest,
    WebhookTimestampError,
    errors,
    webhooks,
)
from sekro.crypto._ec import b64encode

from .conftest import BUSINESS_ID, User, load

SECRET = "skwh_" + "A" * 43
PREVIOUS = "skwh_" + "B" * 43
W = load("webhook_signature.json")


def deliver(
    event: dict[str, Any],
    secret: str = SECRET,
    t: int | None = None,
    previous: str | None = None,
    event_id: bool = True,
) -> tuple[dict[str, str], bytes]:
    body = json.dumps(event).encode()
    t = int(time.time()) if t is None else t
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Sekro-Webhooks/1",
        "Sekro-Signature": webhooks.signature_header(secret, t, body, previous),
    }
    if event_id:
        headers["Sekro-Event-Id"] = event["id"]
    return headers, body


def received_event(
    user: User, key: MessagingKey, text: str, version: int = 1, in_reply_to: bytes | None = None, **overrides: Any
) -> dict[str, Any]:
    envelope = user.reply(key, version, text, in_reply_to)
    data = {
        "message_id": "msg_reply1",
        "customer_ref": user.ref,
        "envelope": b64encode(envelope),
        "created_at": "2026-12-08T10:00:00Z",
        "sender_key": user.sender_key(),
    }
    data.update(overrides)
    return {
        "id": "evt_0001",
        "type": "message.received",
        "created_at": "2026-12-08T10:00:01Z",
        "api_version": 1,
        "data": data,
    }


# ------------------------------------------------------------------------------------- signatures


@pytest.mark.parametrize("case", W["verify"], ids=lambda c: c["name"])
def test_shared_signature_vector(case: dict[str, Any]) -> None:
    body = W["body"].encode()
    if case["result"] == "ok":
        assert webhooks.verify_signature(case["header"], body, W["secret"], now=case["now"]) == W["t"]
    else:
        expected = WebhookTimestampError if case["result"] == "timestamp" else WebhookSignatureError
        with pytest.raises(expected):
            webhooks.verify_signature(case["header"], body, W["secret"], now=case["now"])


def test_vector_values() -> None:
    body = W["body"].encode()
    assert webhooks.compute_signature(W["secret"], W["t"], body) == W["v1"]
    assert bytes.fromhex(W["signed_payload_hex"]) == f"{W['t']}.".encode() + body
    assert webhooks.signature_header(W["secret"], W["t"], body, W["previous_secret"]) == W["header_during_rotation"]


def test_good_signature_and_test_event() -> None:
    event = {
        "id": "evt_1",
        "type": "webhook.test",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {"message": "This is a test event from Sekro."},
    }
    headers, body = deliver(event)
    parsed = webhooks.parse(headers, body, SECRET)
    assert isinstance(parsed, WebhookTest) and parsed.message == "This is a test event from Sekro."


def test_header_lookup_is_case_insensitive() -> None:
    event = {
        "id": "evt_1",
        "type": "webhook.test",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {"message": "x"},
    }
    headers, body = deliver(event)
    lower = {k.lower(): v for k, v in headers.items()}
    assert isinstance(webhooks.parse(lower, body, SECRET), WebhookTest)


def test_bad_signatures() -> None:
    event = {"id": "evt_1", "type": "webhook.test", "created_at": "2026-12-08T10:00:00Z", "api_version": 1, "data": {}}
    headers, body = deliver(event, secret="skwh_wrong")
    with pytest.raises(WebhookSignatureError):
        webhooks.parse(headers, body, SECRET)
    headers, body = deliver(event)
    with pytest.raises(WebhookSignatureError):
        webhooks.parse(headers, body + b" ", SECRET)  # body changed (re-serialised)
    with pytest.raises(WebhookSignatureError):
        webhooks.parse({}, body, SECRET)  # no header
    for broken in ("garbage", "t=abc,v1=00", "t=1,t=2,v1=" + "0" * 64, "v1=" + "0" * 64):
        with pytest.raises(WebhookSignatureError):
            webhooks.parse({"Sekro-Signature": broken}, body, SECRET)


def test_body_must_be_bytes() -> None:
    with pytest.raises(TypeError):
        webhooks.verify_signature("t=1,v1=" + "0" * 64, "a str body", SECRET)  # type: ignore[arg-type]


def test_two_secrets_during_rotation() -> None:
    event = {"id": "evt_1", "type": "webhook.test", "created_at": "2026-12-08T10:00:00Z", "api_version": 1, "data": {}}
    # Sekro signs with the new and the previous secret; a receiver still on the old secret accepts it.
    headers, body = deliver(event, secret=SECRET, previous=PREVIOUS)
    assert isinstance(webhooks.parse(headers, body, PREVIOUS), WebhookTest)
    assert isinstance(webhooks.parse(headers, body, SECRET), WebhookTest)
    # Receiver rotated (knows new + previous), Sekro signs only with the old one.
    headers, body = deliver(event, secret=PREVIOUS)
    assert isinstance(webhooks.parse(headers, body, SECRET, previous_secret=PREVIOUS), WebhookTest)
    with pytest.raises(WebhookSignatureError):
        webhooks.parse(headers, body, SECRET)


@pytest.mark.parametrize("offset", [-301, 301, -3600, 86400])
def test_timestamps_outside_the_window(offset: int) -> None:
    event = {"id": "evt_1", "type": "webhook.test", "created_at": "2026-12-08T10:00:00Z", "api_version": 1, "data": {}}
    now = 1_800_000_000
    headers, body = deliver(event, t=now + offset)
    with pytest.raises(WebhookTimestampError):
        webhooks.parse(headers, body, SECRET, now=now)


@pytest.mark.parametrize("offset", [-300, 0, 300])
def test_timestamps_inside_the_window(offset: int) -> None:
    event = {"id": "evt_1", "type": "webhook.test", "created_at": "2026-12-08T10:00:00Z", "api_version": 1, "data": {}}
    now = 1_800_000_000
    headers, body = deliver(event, t=now + offset)
    assert isinstance(webhooks.parse(headers, body, SECRET, now=now), WebhookTest)
    with pytest.raises(WebhookTimestampError):
        webhooks.parse(headers, body, SECRET, now=now, tolerance=abs(offset) - 1 if offset else -1)


def test_payload_errors() -> None:
    body = b"not json"
    headers = {"Sekro-Signature": webhooks.signature_header(SECRET, int(time.time()), body)}
    with pytest.raises(WebhookPayloadError):
        webhooks.parse(headers, body, SECRET)
    event = {"id": "evt_1", "type": "message.delivered", "created_at": "x", "api_version": 1, "data": {}}
    headers2, body2 = deliver(event)
    with pytest.raises(WebhookPayloadError):
        webhooks.parse(headers2, body2, SECRET)
    ok = {"id": "evt_1", "type": "webhook.test", "created_at": "2026-12-08T10:00:00Z", "api_version": 1, "data": {}}
    headers3, body3 = deliver(ok)
    headers3["Sekro-Event-Id"] = "evt_other"
    with pytest.raises(WebhookPayloadError):
        webhooks.parse(headers3, body3, SECRET)


# ------------------------------------------------------------------------------------- events


def test_typed_events() -> None:
    delivered = {
        "id": "evt_2",
        "type": "message.delivered",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {
            "message_id": "msg_1",
            "client_message_id": "cm-1",
            "customer_ref": "cr_x",
            "delivered_at": "2026-12-08T10:00:00.5Z",
        },
    }
    e = webhooks.parse(*deliver(delivered), SECRET)
    assert isinstance(e, MessageDelivered) and e.client_message_id == "cm-1" and e.delivered_at.microsecond == 500000
    revoked = {
        "id": "evt_3",
        "type": "consent.revoked",
        "created_at": "2026-12-08T10:00:00+00:00",
        "api_version": 1,
        "data": {
            "customer_ref": "cr_x",
            "purpose": "business_owner_notifications",
            "revoked_at": "2026-12-08T09:59:00Z",
            "reason": "stop_messages",
        },
    }
    r = webhooks.parse(*deliver(revoked), SECRET)
    assert isinstance(r, ConsentRevoked) and r.reason == "stop_messages" and r.customer_ref == "cr_x"
    future = {
        "id": "evt_4",
        "type": "report.created",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {"anything": 1},
    }
    u = webhooks.parse(*deliver(future), SECRET)
    assert isinstance(u, UnknownEvent) and u.type == "report.created" and u.data == {"anything": 1}
    v2 = {
        "id": "evt_5",
        "type": "message.received",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 2,
        "data": {"new": "shape"},
    }
    assert isinstance(webhooks.parse(*deliver(v2), SECRET), UnknownEvent)


def test_message_received_decrypts(messaging_key: MessagingKey) -> None:
    bob = User("bob")
    reply_to = bytes(range(16))
    event = received_event(bob, messaging_key, "OK", in_reply_to=reply_to)
    parsed = webhooks.parse(*deliver(event), SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID)
    assert isinstance(parsed, MessageReceived)
    assert parsed.text == "OK" and parsed.customer_ref == bob.ref and parsed.message_id == "msg_reply1"
    assert parsed.in_reply_to == reply_to.hex() and parsed.id == "evt_0001" and len(parsed.envelope_id) == 32
    assert parsed.sender_key_version == bob.key_version and not parsed.sender_key_changed


def test_message_received_with_client(make_client: Any, messaging_key: MessagingKey) -> None:
    client: Client = make_client()
    event = received_event(User("alice"), messaging_key, "Can I collect at 6?")
    parsed = client.webhooks.parse(*deliver(event), SECRET)
    assert isinstance(parsed, MessageReceived) and parsed.text == "Can I collect at 6?"


def test_message_received_with_previous_key(make_client: Any) -> None:
    old, new = MessagingKey.generate(), MessagingKey.generate()
    event = received_event(User("bob"), old, "sent before the rotation")
    with pytest.raises(MessageDecryptionError) as err:
        webhooks.parse(*deliver(event), SECRET, messaging_key=new, business_id=BUSINESS_ID)
    assert err.value.reason == "not_for_you" and err.value.event_id == "evt_0001"
    parsed = webhooks.parse(*deliver(event), SECRET, messaging_key=new, previous_keys=[old], business_id=BUSINESS_ID)
    assert isinstance(parsed, MessageReceived)
    client: Client = make_client(messaging_private_key=new, previous_keys=[old])
    assert isinstance(client.webhooks.parse(*deliver(event), SECRET), MessageReceived)


def test_message_received_needs_key_and_business() -> None:
    event = received_event(User("bob"), MessagingKey.generate(), "x")
    with pytest.raises(errors.MessagingKeyRequired):
        webhooks.parse(*deliver(event), SECRET, business_id=BUSINESS_ID)
    with pytest.raises(errors.ConfigurationError):
        webhooks.parse(*deliver(event), SECRET, messaging_key=MessagingKey.generate())


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("wrong sender key", "unverified_sender"),
        ("sender key id mismatch", "unverified_sender"),
        ("other ref", "tampered"),
        ("other business", "tampered"),
        ("flipped", "tampered"),
        ("not base64", "malformed"),
        ("garbage envelope", "malformed"),
    ],
)
def test_message_received_refused(name: str, reason: str, messaging_key: MessagingKey) -> None:
    bob, carol = User("bob"), User("carol")
    event = received_event(bob, messaging_key, "OK")
    data = event["data"]
    if name == "wrong sender key":
        data["sender_key"] = carol.sender_key()
    elif name == "sender key id mismatch":
        data["sender_key"] = {**bob.sender_key(), "sig_key_id": carol.sender_key()["sig_key_id"]}
    elif name == "other ref":
        data["customer_ref"] = carol.ref
    elif name == "other business":
        envelope = bob.reply(messaging_key, 1, "OK", business_id="biz_another0000000")
        data["envelope"] = b64encode(envelope)
    elif name == "flipped":
        raw = bytearray(bob.reply(messaging_key, 1, "OK"))
        raw[-1] ^= 1
        data["envelope"] = b64encode(bytes(raw))
    elif name == "not base64":
        data["envelope"] = "%%%"
    else:
        data["envelope"] = b64encode(b"SKRE\x02\x01\x00" + bytes(10))
    with pytest.raises(MessageDecryptionError) as err:
        webhooks.parse(*deliver(event), SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID)
    assert err.value.reason == reason
    assert err.value.message_id == "msg_reply1"


# ------------------------------------------------------------------------------------- key pins


def test_pin_store_protocol() -> None:
    assert isinstance(InMemoryKeyPinStore(), KeyPinStore)
    assert isinstance(JSONFileKeyPinStore("x.json"), KeyPinStore)


def test_key_pins_warn_on_change(messaging_key: MessagingKey, caplog: pytest.LogCaptureFixture) -> None:
    pins = InMemoryKeyPinStore()
    bob1 = User("bob", key_version=1)
    first = webhooks.parse(
        *deliver(received_event(bob1, messaging_key, "one")),
        SECRET,
        messaging_key=messaging_key,
        business_id=BUSINESS_ID,
        key_pins=pins,
    )
    assert isinstance(first, MessageReceived) and not first.sender_key_changed
    assert pins.get(bob1.ref) == PinnedKey(1, bob1.keys.sig_key_id)
    again = webhooks.parse(
        *deliver(received_event(bob1, messaging_key, "two")),
        SECRET,
        messaging_key=messaging_key,
        business_id=BUSINESS_ID,
        key_pins=pins,
    )
    assert isinstance(again, MessageReceived) and not again.sender_key_changed
    bob2 = User("bob", key_version=2)  # a key reset
    with caplog.at_level("WARNING", logger="sekro"):
        changed = webhooks.parse(
            *deliver(received_event(bob2, messaging_key, "three")),
            SECRET,
            messaging_key=messaging_key,
            business_id=BUSINESS_ID,
            key_pins=pins,
        )
    assert isinstance(changed, MessageReceived) and changed.sender_key_changed
    assert "key changed" in caplog.text and bob2.ref not in caplog.text
    assert pins.get(bob2.ref) == PinnedKey(2, bob2.keys.sig_key_id)


def test_json_file_pin_store(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    store = JSONFileKeyPinStore(path)
    assert store.get("cr_a") is None
    store.set("cr_a", PinnedKey(1, "ab" * 16))
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    reopened = JSONFileKeyPinStore(path)
    assert reopened.get("cr_a") == PinnedKey(1, "ab" * 16)
    assert "cr_a" not in repr(reopened)


# --------------------------------------------------------------------------------------------- framework headers

TEST_EVENT = {
    "id": "evt_hdr",
    "type": "webhook.test",
    "created_at": "2026-12-09T10:00:00Z",
    "api_version": 1,
    "data": {"message": "x"},
}


def test_flask_werkzeug_headers() -> None:
    from werkzeug.datastructures import Headers as WerkzeugHeaders

    headers, body = deliver(TEST_EVENT)
    flask_headers = WerkzeugHeaders(list(headers.items()))  # what Flask's request.headers is (not a Mapping)
    assert isinstance(webhooks.parse(flask_headers, body, SECRET), WebhookTest)  # typed: no dict(...) needed
    wrong = WerkzeugHeaders([(k, v) for k, v in headers.items() if k != "Sekro-Event-Id"])
    wrong.add("SEKRO-EVENT-ID", "evt_other")  # case-insensitive lookup: still checked
    with pytest.raises(WebhookPayloadError):
        webhooks.parse(wrong, body, SECRET)


def test_stdlib_http_message_headers() -> None:
    import email.message

    headers, body = deliver(TEST_EVENT)
    message = email.message.Message()  # http.client.HTTPMessage's base: case-insensitive, not a Mapping
    for name, value in headers.items():
        message[name.lower()] = value
    assert isinstance(webhooks.parse(message, body, SECRET), WebhookTest)


class GetOnly:
    """The smallest thing parse accepts: a case-insensitive get()."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = {k.lower(): v for k, v in values.items()}

    def get(self, name: str, /) -> str | None:
        return self._values.get(name.lower())


def test_get_only_and_odd_shapes() -> None:
    headers, body = deliver(TEST_EVENT)
    assert isinstance(webhooks.parse(GetOnly(headers), body, SECRET), WebhookTest)
    upper = {k.upper(): v for k, v in headers.items()}  # a plain dict, other casing: scanned
    assert isinstance(webhooks.parse(upper, body, SECRET), WebhookTest)
    raw: dict[bytes, bytes] = {k.lower().encode(): v.encode() for k, v in headers.items()}  # ASGI-style bytes
    assert isinstance(webhooks.parse(raw, body, SECRET), WebhookTest)  # type: ignore[arg-type]
    multi = {k: [v] for k, v in headers.items()}  # {name: [values]}
    assert isinstance(webhooks.parse(multi, body, SECRET), WebhookTest)
    with pytest.raises(WebhookSignatureError):
        webhooks.parse(GetOnly({}), body, SECRET)
