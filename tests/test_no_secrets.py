"""No API key, private key, webhook secret, message text or customer_ref in logs, reprs or exception strings."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable

import httpx
import pytest

from sekro import Client, MessagingKey, errors, webhooks
from sekro.crypto._ec import b64encode, private_raw

from .conftest import API_KEY, BUSINESS_ID, FakeAPI, User, error_response, ref_of

SECRET_TEXT = "the secret order details 4242"
SIGNING_SECRET = "whsec_" + "Z" * 43


def _forbidden(key: MessagingKey) -> list[str]:
    pem = key.to_pem().decode()
    block_lines = [line for line in pem.splitlines() if line and not line.startswith(("#", "-----"))]
    return [
        API_KEY,
        API_KEY.split("_")[-1],
        SECRET_TEXT,
        ref_of("bob"),
        SIGNING_SECRET,
        private_raw(key._ka_private).hex(),
        private_raw(key._sig_private).hex(),
        *block_lines,
    ]


def _assert_clean(text: str, key: MessagingKey) -> None:
    for item in _forbidden(key):
        assert item not in text, f"leaked: {item[:12]}…"


def test_logs_are_clean(
    client: Client, fake: FakeAPI, messaging_key: MessagingKey, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        client.messages.send(ref_of("bob"), SECRET_TEXT)
        client.consents.get(ref_of("bob"))
        client.keys.recipient(ref_of("bob"))
        fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.ConnectError("boom"), error_response(503, "x")]
        client.consents.get(ref_of("bob"))
        client.keys.register()
        client.inbox.poll()
    sekro_records = [r for r in caplog.records if r.name == "sekro"]
    assert sekro_records
    for record in sekro_records:
        _assert_clean(record.getMessage(), messaging_key)
    messages = [r.getMessage() for r in sekro_records]
    assert any(m.startswith("POST /v1/messages 202 ") and m.endswith("ms") for m in messages)
    assert any(m.startswith("GET /v1/customers/{customer_ref}/consent 200") for m in messages)
    _assert_clean(caplog.text, messaging_key)


def test_reprs_are_clean(client: Client, messaging_key: MessagingKey) -> None:
    sent = client.messages.send(ref_of("bob"), SECRET_TEXT)
    status = client.messages.get(sent.message_id)
    for obj in (client, messaging_key, client._http, sent, status, client.consents.get(ref_of("bob"))):
        _assert_clean(repr(obj), messaging_key)
        _assert_clean(str(obj), messaging_key)
    assert "MessagingKey(ka_key_id=" in repr(client)


def test_event_reprs_are_clean(messaging_key: MessagingKey) -> None:
    bob = User("bob")
    body = json.dumps(
        {
            "id": "evt_1",
            "type": "message.received",
            "created_at": "2026-12-08T10:00:00Z",
            "api_version": 1,
            "data": {
                "message_id": "msg_1",
                "customer_ref": bob.ref,
                "envelope": b64encode(bob.reply(messaging_key, 1, SECRET_TEXT)),
                "created_at": "2026-12-08T10:00:00Z",
                "sender_key": bob.sender_key(),
            },
        }
    ).encode()
    headers = {"Sekro-Signature": webhooks.signature_header(SIGNING_SECRET, int(time.time()), body)}
    event = webhooks.parse(headers, body, SIGNING_SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID)
    assert getattr(event, "text", None) == SECRET_TEXT
    _assert_clean(repr(event), messaging_key)


@pytest.mark.parametrize(
    "trigger",
    [
        "api_error",
        "transport_error",
        "signature_error",
        "timestamp_error",
        "decryption_error",
        "text_too_long",
        "invalid_text",
        "key_file_error",
        "key_required",
    ],
)
def test_exception_strings_are_clean(
    trigger: str, make_client: Callable[..., Client], fake: FakeAPI, messaging_key: MessagingKey
) -> None:
    fake.register(messaging_key)
    client = make_client(max_retries=0)
    exc: BaseException | None = None
    try:
        if trigger == "api_error":
            fake.inject["POST /v1/messages"] = [error_response(403, "no_consent", "No active consent")]
            client.messages.send(ref_of("bob"), SECRET_TEXT)
        elif trigger == "transport_error":
            fake.inject["GET /v1/customers/{ref}/consent"] = [
                httpx.ConnectError(f"failed for {API_KEY} {ref_of('bob')}")
            ]
            client.consents.get(ref_of("bob"))
        elif trigger == "signature_error":
            webhooks.parse({"Sekro-Signature": f"t={int(time.time())},v1={'0' * 64}"}, b"{}", SIGNING_SECRET)
        elif trigger == "timestamp_error":
            webhooks.parse(
                {"Sekro-Signature": webhooks.signature_header(SIGNING_SECRET, 1, b"{}")}, b"{}", SIGNING_SECRET
            )
        elif trigger == "decryption_error":
            bob = User("bob")
            body = json.dumps(
                {
                    "id": "evt_1",
                    "type": "message.received",
                    "created_at": "2026-12-08T10:00:00Z",
                    "api_version": 1,
                    "data": {
                        "message_id": "msg_1",
                        "customer_ref": bob.ref,
                        "envelope": b64encode(bob.reply(MessagingKey.generate(), 1, SECRET_TEXT)),
                        "created_at": "2026-12-08T10:00:00Z",
                        "sender_key": bob.sender_key(),
                    },
                }
            ).encode()
            headers = {"Sekro-Signature": webhooks.signature_header(SIGNING_SECRET, int(time.time()), body)}
            webhooks.parse(headers, body, SIGNING_SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID)
        elif trigger == "text_too_long":
            client.messages.send(ref_of("bob"), SECRET_TEXT * 100)
        elif trigger == "invalid_text":
            client.messages.send(ref_of("bob"), SECRET_TEXT + "‮")
        elif trigger == "key_file_error":
            MessagingKey.from_pem(messaging_key.to_pem().decode().split("# sekro messaging key v1: signing")[0])
        else:
            make_client(messaging_private_key=None).messages.send(ref_of("bob"), SECRET_TEXT)
    except errors.SekroError as e:
        exc = e
    assert exc is not None
    _assert_clean(str(exc), messaging_key)
    _assert_clean(repr(exc), messaging_key)


def test_transport_error_has_no_chained_url(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client(max_retries=0)
    fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.ConnectError("x")]
    with pytest.raises(errors.TransportError) as err:
        client.consents.get(ref_of("bob"))
    assert err.value.__cause__ is None and err.value.__suppress_context__
