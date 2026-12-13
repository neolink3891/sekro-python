"""The fictional shop shared by the examples: orders, the sellers' customer_refs, and what the webhook does.

A real integration keeps this in its database. Never store message texts longer than you need them.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from sekro import ButtonPressed, Client, ConsentRevoked, Event, MessageDelivered, MessageReceived, MessagingKey


@dataclass
class Order:
    number: str
    seller_ref: str  # the seller's customer_ref, stored when they verified with the shop
    items: int
    status: str = "confirmed"  # confirmed → notified → accepted; ready → collecting / reschedule (template buttons)
    envelope_id: str | None = None  # SentMessage.envelope_id: what the seller's reply names in in_reply_to


@dataclass
class Shop:
    orders: dict[str, Order] = field(default_factory=dict)
    stopped_sellers: set[str] = field(default_factory=set)  # consent revoked: never message them again
    seen_events: set[str] = field(default_factory=set)  # dedupe on event.id (a retry has the same id)
    template_ids: set[str] = field(default_factory=set)  # the templates whose buttons we handle (order_ready's tpl_ id)

    def handle(self, event: Event) -> None:
        if event.id in self.seen_events:
            return
        self.seen_events.add(event.id)
        if isinstance(event, MessageReceived):
            order = self._order_for_reply(event)
            if order is not None and event.text.strip().upper() == "OK":
                order.status = "accepted"
        elif isinstance(event, ButtonPressed):
            # A quick reply of the order_ready template (send_template.py). The SDK has checked the button belongs to
            # that template version; check the tap answers a message you sent (in_reply_to) to this customer.
            order = self._order_for_button(event)
            if order is not None:
                order.status = {"confirm": "collecting", "change_time": "reschedule"}.get(event.button_id, order.status)
        elif isinstance(event, ConsentRevoked):
            self.stopped_sellers.add(event.customer_ref)
        elif isinstance(event, MessageDelivered):
            pass  # optional: show "delivered" next to the order
        # Other events (webhook.test, newer types): nothing to do, answer 200.

    def _order_for_reply(self, event: MessageReceived) -> Order | None:
        for order in self.orders.values():
            if order.seller_ref != event.customer_ref or order.status != "notified":
                continue
            if event.in_reply_to is None or event.in_reply_to == order.envelope_id:
                return order
        return None

    def _order_for_button(self, event: ButtonPressed) -> Order | None:
        for order in self.orders.values():
            if (
                order.seller_ref == event.customer_ref
                and order.status == "ready"
                and order.envelope_id == event.in_reply_to
            ):
                return order
        return None


def client_from_env() -> Client:
    """SEKRO_API_KEY, SEKRO_BUSINESS_ID, and the messaging key in SEKRO_MESSAGING_KEY (PEM) or
    SEKRO_MESSAGING_KEY_FILE (a path)."""
    path = os.environ.get("SEKRO_MESSAGING_KEY_FILE")
    key = MessagingKey.from_file(path) if path else MessagingKey.from_env("SEKRO_MESSAGING_KEY")
    return Client(
        api_key=os.environ["SEKRO_API_KEY"],
        messaging_private_key=key,
        business_id=os.environ["SEKRO_BUSINESS_ID"],
    )
