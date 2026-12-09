"""The send digest (ENVELOPE.md § Send digest, API 1.0.12): a retried send that was encrypted again answers the first
result; the in-progress answer is waited on; a key rotation in between is a (documented) conflict."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from sekro import Client, IdempotencyConflict, IdempotencyInProgress, MessagingKey
from sekro.crypto import send_digest, send_digest_key

from .conftest import BUSINESS_ID, FakeAPI, error_response, load, ref_of

BOB = ref_of("bob")
ALICE = ref_of("alice")


def posts(fake: FakeAPI) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in fake.requests if r.url.path == "/v1/messages"]


def test_digest_is_sent_and_bound_to_everything(client: Client, fake: FakeAPI, messaging_key: MessagingKey) -> None:
    client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    body = posts(fake)[-1]
    key = send_digest_key(messaging_key._sig_private, BUSINESS_ID)
    assert body["content_digest"] == send_digest(key, "order-A1042", BOB, None, "New order #A1042")
    assert len(body["content_digest"]) == 43 and "=" not in body["content_digest"]
    variants = {
        send_digest(key, "order-A1043", BOB, None, "New order #A1042"),
        send_digest(key, "order-A1042", ALICE, None, "New order #A1042"),
        send_digest(key, "order-A1042", BOB, bytes(range(16)), "New order #A1042"),
        send_digest(key, "order-A1042", BOB, None, "New order #A1042 "),
        send_digest(
            send_digest_key(messaging_key._sig_private, "biz_other"), "order-A1042", BOB, None, "New order #A1042"
        ),
    }
    assert body["content_digest"] not in variants and len(variants) == 5


def test_retry_after_a_lost_answer_gets_the_first_result(client: Client, fake: FakeAPI) -> None:
    first = client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    again = client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")  # encrypted again
    a, b = posts(fake)
    assert a["envelope"] != b["envelope"] and a["content_digest"] == b["content_digest"]
    assert again.message_id == first.message_id and len(fake.messages) == 1


def test_same_id_other_text_or_recipient_is_a_conflict(client: Client, fake: FakeAPI) -> None:
    client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    with pytest.raises(IdempotencyConflict) as text:
        client.messages.send(BOB, "Order #A1042 shipped", client_message_id="order-A1042")
    assert text.value.details == {"reason": "different_content"}
    with pytest.raises(IdempotencyConflict) as recipient:
        client.messages.send(ALICE, "New order #A1042", client_message_id="order-A1042")
    assert recipient.value.details == {"reason": "different_recipient"}


def in_progress(retry_after: str = "1") -> httpx.Response:
    return error_response(409, "idempotency_in_progress", "Still sending", headers={"Retry-After": retry_after})


def test_waits_while_the_first_request_is_in_progress(client: Client, fake: FakeAPI, sleeps: list[float]) -> None:
    fake.inject["POST /v1/messages"] = [in_progress(), in_progress("2")]
    sent = client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    bodies = posts(fake)
    assert len(bodies) == 3 and bodies[0] == bodies[1] == bodies[2]  # the same request each time
    assert sleeps == [1.0, 2.0] and sent.message_id in fake.messages


def test_gives_up_waiting_after_45_seconds(client: Client, fake: FakeAPI, sleeps: list[float]) -> None:
    fake.inject["POST /v1/messages"] = [in_progress("5") for _ in range(20)]
    with pytest.raises(IdempotencyInProgress) as exc:
        client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    assert exc.value.retry_after == 5.0 and sum(sleeps) == 45.0 and fake.messages == {}


def test_a_retry_across_a_key_rotation_is_a_conflict(client: Client, fake: FakeAPI) -> None:
    """Documented: the digest's key is derived from the messaging key, so it changes at a rotation."""
    client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    client.keys.rotate(MessagingKey.generate())
    with pytest.raises(IdempotencyConflict) as exc:
        client.messages.send(BOB, "New order #A1042", client_message_id="order-A1042")
    assert exc.value.details == {"reason": "different_content"}


V = load("send_digest.json")


@pytest.mark.parametrize("case", V["cases"], ids=lambda c: c["name"])
def test_vectors(case: dict[str, Any]) -> None:
    from sekro.crypto._ec import private_from_raw

    key = send_digest_key(private_from_raw(bytes.fromhex(case["sig_private"])), case["business_id"])
    assert key.hex() == case["digest_key"]
    reply = bytes.fromhex(case["in_reply_to"]) if case["in_reply_to"] else None
    assert send_digest(key, case["client_message_id"], case["customer_ref"], reply, case["text"]) == case["digest"]


@pytest.mark.parametrize("case", V["cases"], ids=lambda c: c["name"])
def test_vectors_follow_the_spec_independently(case: dict[str, Any]) -> None:
    """The spec text (ENVELOPE.md § Send digest) implemented from scratch: the vectors aren't just the SDK's output."""
    import base64
    import hashlib
    import hmac

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    def lp(value: str) -> bytes:
        raw = value.encode()
        return bytes([len(raw)]) + raw

    k = HKDF(hashes.SHA256(), 32, b"sekro/v2/send-digest-key", lp(case["business_id"])).derive(
        bytes.fromhex(case["sig_private"])
    )
    assert k.hex() == case["digest_key"]
    reply = bytes.fromhex(case["in_reply_to"]) if case["in_reply_to"] else bytes(16)
    msg = b"sekro/v2/send-digest" + lp(case["client_message_id"]) + lp(case["customer_ref"]) + reply
    mac = hmac.new(k, msg + case["text"].encode(), hashlib.sha256).digest()
    assert base64.urlsafe_b64encode(mac).rstrip(b"=").decode() == case["digest"]
