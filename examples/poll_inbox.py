"""Polling instead of (or as well as) webhooks: the inbox keeps every event for 7 days.

SEKRO_API_KEY=… SEKRO_BUSINESS_ID=… SEKRO_MESSAGING_KEY_FILE=… python examples/poll_inbox.py
"""

from __future__ import annotations

import time
from pathlib import Path

from shop import Shop, client_from_env

from sekro import TransportError, UndecryptableMessage, UpstreamUnavailable

CURSOR_FILE = Path("sekro-inbox.cursor")  # keep the cursor somewhere durable (your database)


def main() -> None:
    shop = Shop()
    cursor = CURSOR_FILE.read_text().strip() if CURSOR_FILE.exists() else None
    with client_from_env() as client:
        while True:
            try:
                page = client.inbox.poll(after=cursor, limit=100)
            except (TransportError, UpstreamUnavailable):
                time.sleep(30)
                continue
            for event in page.events:
                if isinstance(event, UndecryptableMessage):
                    print(f"Couldn't read reply {event.message_id}: {event.reason}")
                    continue
                shop.handle(event)  # dedupes on event.id
            if page.next_cursor and page.next_cursor != cursor:
                cursor = page.next_cursor
                CURSOR_FILE.write_text(cursor)
            if not page.events:
                time.sleep(15)


if __name__ == "__main__":
    main()
