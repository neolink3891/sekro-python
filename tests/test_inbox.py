"""The inbox (polling fallback): cursor, paging, decrypted replies, undecryptable ones don't block the cursor."""

from __future__ import annotations

from typing import Any

import pytest

from sekro import Client, MessageDelivered, MessageReceived, MessagingKey, UndecryptableMessage, errors
from sekro.crypto._ec import b64encode

from .conftest import FakeAPI, User, envelope_response


def _received(i: int, user: User, key: MessagingKey, text: str) -> dict[str, Any]:
    return {
        "id": f"evt_{i:04d}",
        "type": "message.received",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {
            "message_id": f"msg_{i}",
            "customer_ref": user.ref,
            "envelope": b64encode(user.reply(key, 1, text)),
            "created_at": "2026-12-08T10:00:00Z",
            "sender_key": user.sender_key(),
        },
    }


def _delivered(i: int) -> dict[str, Any]:
    return {
        "id": f"evt_{i:04d}",
        "type": "message.delivered",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {
            "message_id": "msg_x",
            "client_message_id": "cm",
            "customer_ref": "cr_x",
            "delivered_at": "2026-12-08T10:00:00Z",
        },
    }


def test_poll_and_cursor(client: Client, fake: FakeAPI, messaging_key: MessagingKey) -> None:
    bob = User("bob")
    fake.events = [_received(1, bob, messaging_key, "OK"), _delivered(2), _received(3, bob, messaging_key, "Later")]
    page = client.inbox.poll(limit=2)
    assert [e.id for e in page.events] == ["evt_0001", "evt_0002"] and page.next_cursor == "evt_0002"
    first = page.events[0]
    assert isinstance(first, MessageReceived) and first.text == "OK"
    assert isinstance(page.events[1], MessageDelivered)
    assert fake.requests[-1].url.params["limit"] == "2" and "after" not in fake.requests[-1].url.params
    page2 = client.inbox.poll(after=page.next_cursor)
    assert [e.id for e in page2.events] == ["evt_0003"]
    assert fake.requests[-1].url.params["after"] == "evt_0002"
    empty = client.inbox.poll(after=page2.next_cursor)
    assert empty.events == () and empty.next_cursor == "evt_0003"


def test_iter_pages_until_empty(client: Client, fake: FakeAPI) -> None:
    fake.events = [_delivered(i) for i in range(1, 8)]
    ids = [e.id for e in client.inbox.iter(limit=3)]
    assert ids == [f"evt_{i:04d}" for i in range(1, 8)]
    inbox_calls = [r for r in fake.requests if r.url.path == "/v1/messages/inbox"]
    assert len(inbox_calls) == 4  # 3 + 3 + 1 + the empty page
    assert list(client.inbox.iter(after="evt_0007")) == []


def test_undecryptable_does_not_block(client: Client, fake: FakeAPI, messaging_key: MessagingKey) -> None:
    bob = User("bob")
    bad = _received(1, bob, MessagingKey.generate(), "for another key")
    fake.events = [bad, _received(2, bob, messaging_key, "fine")]
    page = client.inbox.poll()
    assert isinstance(page.events[0], UndecryptableMessage) and page.events[0].reason == "not_for_you"
    assert isinstance(page.events[1], MessageReceived) and page.events[1].text == "fine"
    assert page.next_cursor == "evt_0002"


def test_limit_range(client: Client) -> None:
    with pytest.raises(ValueError):
        client.inbox.poll(limit=0)
    with pytest.raises(ValueError):
        client.inbox.poll(limit=101)


def test_bad_inbox_shape(client: Client, fake: FakeAPI) -> None:
    fake.inject["GET /v1/messages/inbox"] = [envelope_response({"events": "nope"})]
    with pytest.raises(errors.APIError) as err:
        client.inbox.poll()
    assert err.value.error_code == "invalid_response"


def test_inbox_without_messaging_key(make_client: Any, fake: FakeAPI) -> None:
    client: Client = make_client(messaging_private_key=None)
    fake.events = [_delivered(1)]
    assert isinstance(client.inbox.poll().events[0], MessageDelivered)
    fake.events = [_received(2, User("bob"), MessagingKey.generate(), "x")]
    with pytest.raises(errors.MessagingKeyRequired):
        client.inbox.poll()
