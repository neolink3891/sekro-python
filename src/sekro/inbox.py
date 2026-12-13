"""``client.inbox``: the polling fallback for webhooks (§4.3). The same events, the same ids, last 7 days."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from ._http import Retry
from .errors import APIError, ConfigurationError, MessageDecryptionError
from .types import Event, InboxPage
from .webhooks import Opener, event_from_dict

if TYPE_CHECKING:
    from .client import Client


class Inbox:
    def __init__(self, client: Client) -> None:
        self._client = client

    def poll(self, after: str | None = None, limit: int = 50) -> InboxPage:
        """``GET /v1/messages/inbox``: up to ``limit`` (1…100) events after the cursor ``after`` (an event id),
        oldest first. Replies and button taps are decrypted and checked like webhooks; one that fails a check comes
        back as an :class:`~sekro.types.UndecryptableMessage` (so a bad message never blocks the cursor). Keep
        ``next_cursor`` and dedupe on ``event.id``."""
        if not 1 <= limit <= 100:
            raise ValueError("limit is 1…100")
        _, data = self._client._http.request(
            "GET",
            "/v1/messages/inbox",
            route="/v1/messages/inbox",
            retry=Retry.SAFE,
            params={"after": after, "limit": limit},
        )
        client = self._client
        opener = Opener(
            client.business_id,
            tuple(k for k in (client.messaging_key, *client.previous_keys) if k is not None),
            client.key_pins,
            client.templates,
        )
        try:
            raw_events = data["events"] if isinstance(data, dict) else None
            if not isinstance(raw_events, list):
                raise ValueError("missing events")
            events: list[Event] = [event_from_dict(item, opener, on_decryption_error="wrap") for item in raw_events]
        except (MessageDecryptionError, ConfigurationError):
            raise
        except (ValueError, KeyError, TypeError):
            raise APIError(200, "invalid_response", "unexpected inbox response") from None
        cursor = data.get("next_cursor")
        if not isinstance(cursor, str) or not cursor:
            cursor = events[-1].id if events else after
        return InboxPage(tuple(events), cursor)

    def iter(self, after: str | None = None, limit: int = 50) -> Iterator[Event]:
        """Yields every event after ``after``, page by page, until a page is empty."""
        cursor = after
        while True:
            page = self.poll(after=cursor, limit=limit)
            if not page.events:
                return
            yield from page.events
            if page.next_cursor == cursor:
                return
            cursor = page.next_cursor
