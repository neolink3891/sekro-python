"""The example shop end to end against the fake API: notify the seller, the seller replies OK through a webhook,
the order is accepted; a revoked consent stops messages; send_template.py and a quick-reply tap (ButtonPressed)."""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sekro import Client, MessagingKey, webhooks
from sekro.crypto._ec import b64encode

from .conftest import TEMPLATE_ID, FakeAPI, User, order_ready

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SECRET = "skwh_" + "E" * 43


def _shop_module() -> Any:
    spec = importlib.util.spec_from_file_location("shop", EXAMPLES / "shop.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["shop"] = module
    spec.loader.exec_module(module)
    return module


def _deliver(event: dict[str, Any]) -> tuple[dict[str, str], bytes]:
    body = json.dumps(event).encode()
    return {"Sekro-Signature": webhooks.signature_header(SECRET, int(time.time()), body)}, body


def test_order_flow(client: Client, fake: FakeAPI, messaging_key: MessagingKey) -> None:
    shop_mod = _shop_module()
    bob = User("bob")
    shop = shop_mod.Shop()
    order = shop_mod.Order(number="A1042", seller_ref=bob.ref, items=2)
    shop.orders[order.number] = order
    sent = client.messages.send(
        bob.ref, "New order #A1042 confirmed: 2 items, collect by 5 pm. Reply OK to accept.", "order-A1042"
    )
    order.status, order.envelope_id = "notified", sent.envelope_id
    assert fake.opened[-1].text.startswith("New order #A1042")

    reply = bob.reply(messaging_key, 1, "ok", in_reply_to=bytes.fromhex(sent.envelope_id))
    event = {
        "id": "evt_1",
        "type": "message.received",
        "created_at": "2026-12-08T10:00:00Z",
        "api_version": 1,
        "data": {
            "message_id": "msg_r1",
            "customer_ref": bob.ref,
            "envelope": b64encode(reply),
            "created_at": "2026-12-08T10:00:00Z",
            "sender_key": bob.sender_key(),
        },
    }
    parsed = client.webhooks.parse(*_deliver(event), SECRET)
    shop.handle(parsed)
    shop.handle(parsed)  # a retried delivery is deduped
    assert order.status == "accepted"

    revoked = {
        "id": "evt_2",
        "type": "consent.revoked",
        "created_at": "2026-12-08T11:00:00Z",
        "api_version": 1,
        "data": {
            "customer_ref": bob.ref,
            "purpose": "x",
            "revoked_at": "2026-12-08T11:00:00Z",
            "reason": "stop_messages",
        },
    }
    shop.handle(client.webhooks.parse(*_deliver(revoked), SECRET))
    assert bob.ref in shop.stopped_sellers


def _example(name: str) -> Any:
    _shop_module()
    spec = importlib.util.spec_from_file_location(name, EXAMPLES / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_template_flow(
    client: Client,
    make_client: Callable[..., Client],
    fake: FakeAPI,
    messaging_key: MessagingKey,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """send_template.py sends order_ready; the customer taps "I'll collect it"; the webhook's shop sees it."""
    fake.add_template(order_ready())
    bob = User("bob")
    send_template = _example("send_template")
    send_template.client_from_env = make_client  # main() closes it
    assert send_template.main(bob.ref) == 0
    out = capsys.readouterr().out
    assert out.startswith("Order A1042 is ready\n") and "with template v1" in out
    opened = fake.opened[-1]
    assert opened.kind == 2 and opened.template.template_id == TEMPLATE_ID

    shop_mod = sys.modules["shop"]
    shop = shop_mod.Shop(template_ids={TEMPLATE_ID})
    order = shop_mod.Order(number="A1042", seller_ref=bob.ref, items=2, status="ready")
    order.envelope_id = opened.message_id.hex()
    shop.orders[order.number] = order
    event = fake.button_event(bob, messaging_key, 1, opened, "confirm")
    shop.handle(client.webhooks.parse(*_deliver(event), SECRET))
    assert order.status == "collecting"

    fake.idempotency.clear()  # over 24 h later (the script's client_message_id is per order)
    alice = User("alice")
    fake.old_apps.add(alice.ref)  # no app that shows templates: the plain-text fallback
    assert send_template.main(alice.ref) == 0
    assert "as plain text" in capsys.readouterr().out
    assert fake.opened[-1].kind == 1 and "Track order: https://shop.example.com/orders/A1042" in fake.opened[-1].text
