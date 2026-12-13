"""The synchronous client."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from types import TracebackType
from typing import Any

import httpx

from ._http import DEFAULT_BASE_URL, HTTP
from .consents import Consents
from .errors import ConfigurationError, MessagingKeyMismatch, MessagingKeyMissing, MessagingKeyRequired
from .inbox import Inbox
from .keys import Keys, MessagingKey
from .messages import Messages
from .templates import Templates
from .types import BusinessKeys, RegisteredKey
from .verifications import Verifications
from .webhooks import KeyPinStore, Webhooks


class Client:
    """The Sekro Business API client.

    ``api_key``: ``sbk_live_…``. ``messaging_private_key``: only for messaging calls. ``business_id``: your business
    id (``biz_…``, shown in the Business Suite), needed for messaging: it's bound into every message and into the key
    registration proof. ``previous_keys``: older messaging keys, to open replies sealed just before a rotation.
    ``key_pins``: an optional :class:`~sekro.webhooks.KeyPinStore` (warns when a customer's key changes).

    The API key and private keys never appear in ``repr``, logs or exception messages."""

    def __init__(
        self,
        api_key: str,
        messaging_private_key: MessagingKey | None = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 10.0,
        max_retries: int = 3,
        previous_keys: Sequence[MessagingKey] = (),
        business_id: str | None = None,
        key_pins: KeyPinStore | None = None,
        transport: httpx.BaseTransport | None = None,
        _sleep: Callable[[float], None] | None = None,
    ) -> None:
        if messaging_private_key is not None and not isinstance(messaging_private_key, MessagingKey):
            raise TypeError("messaging_private_key must be a MessagingKey")
        if any(not isinstance(k, MessagingKey) for k in previous_keys):
            raise TypeError("previous_keys must be MessagingKeys")
        extra: dict[str, Any] = {} if _sleep is None else {"sleep": _sleep}
        self._http = HTTP(
            api_key, base_url=base_url, timeout=timeout, max_retries=max_retries, transport=transport, **extra
        )
        self.base_url = base_url
        self.messaging_key = messaging_private_key
        self.previous_keys: tuple[MessagingKey, ...] = tuple(previous_keys)
        self.business_id = business_id
        self.key_pins = key_pins
        self._lock = threading.Lock()
        self._business_key: RegisteredKey | None = None
        self.keys = Keys(self)
        self.templates = Templates(self)
        self.messages = Messages(self)
        self.webhooks = Webhooks(self)
        self.inbox = Inbox(self)
        self.verifications = Verifications(self)
        self.consents = Consents(self)

    # ------------------------------------------------------------------ lifecycle

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"Client(base_url={self.base_url!r}, business_id={self.business_id!r}, "
            f"messaging_key={self.messaging_key!r})"
        )

    # ------------------------------------------------------------------ internal state

    def _require_messaging_key(self) -> MessagingKey:
        if self.messaging_key is None:
            raise MessagingKeyRequired("this call needs a client created with messaging_private_key")
        return self.messaging_key

    def _require_business_id(self) -> str:
        if not self.business_id:
            raise ConfigurationError("messaging needs the client's business_id (biz_…, shown in the Business Suite)")
        return self.business_id

    def _matches(self, registered: RegisteredKey, key: MessagingKey) -> bool:
        return registered.ka_key_id.lower() == key.ka_key_id and registered.sig_key_id.lower() == key.sig_key_id

    def _remember_business_keys(self, keys: BusinessKeys) -> None:
        with self._lock:
            key = self.messaging_key
            if keys.current is not None and key is not None and self._matches(keys.current, key):
                self._business_key = keys.current
            else:
                self._business_key = None

    def _set_current_business_key(self, registered: RegisteredKey) -> None:
        with self._lock:
            self._business_key = registered

    def _forget_business_keys(self) -> None:
        with self._lock:
            self._business_key = None

    def _switch_key(self, new_key: MessagingKey, registered: RegisteredKey) -> None:
        with self._lock:
            old = self.messaging_key
            if old is not None and old != new_key and old not in self.previous_keys:
                self.previous_keys = (old, *self.previous_keys)
            self.previous_keys = tuple(k for k in self.previous_keys if k != new_key)
            self.messaging_key = new_key
            self._business_key = registered

    def _current_business_key_version(self) -> int:
        """The ``key_version`` of the client's key, which must be the business's current registered key."""
        key = self._require_messaging_key()
        with self._lock:
            cached = self._business_key
        if cached is not None and self._matches(cached, key):
            return cached.key_version
        keys = self.keys.get()
        if keys.current is None:
            raise MessagingKeyMissing(409, "messaging_key_missing", "No messaging key is registered for this business")
        if not self._matches(keys.current, key):
            raise MessagingKeyMismatch(
                "the client's messaging key isn't the business's current key: register it (client.keys.register()) "
                "or load the current key"
            )
        return keys.current.key_version
