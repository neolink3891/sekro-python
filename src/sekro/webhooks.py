"""Webhooks (§5): signature check, replay window, typed events, decryption of replies, key pins.

``Sekro-Signature: t=<unix seconds>,v1=<hex>[,v1=<hex with the previous secret>]`` where
``v1 = hex(HMAC-SHA256(key = UTF-8(secret), msg = "<t>." ‖ raw body))``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, TypeAlias, runtime_checkable

from .crypto._ec import b64decode, key_id, key_id_bytes, public_from_x963
from .crypto.body import DIRECTION_TO_BUSINESS
from .crypto.business import OpenedMessage, open_business_message
from .crypto.template import KIND_BUTTON, KIND_TEXT
from .errors import (
    ConfigurationError,
    MessageDecryptionError,
    MessagingKeyRequired,
    TemplateNotFound,
    WebhookPayloadError,
    WebhookSignatureError,
    WebhookTimestampError,
)
from .keys import MessagingKey
from .templates import TemplateSource
from .types import (
    ButtonPressed,
    ConsentRevoked,
    Event,
    MessageDelivered,
    MessageReceived,
    SenderKey,
    UndecryptableMessage,
    UnknownEvent,
    WebhookTest,
    parse_datetime,
    parse_optional_datetime,
)

if TYPE_CHECKING:
    from .client import Client

logger = logging.getLogger("sekro")


class HeaderLookup(Protocol):
    """Anything with ``get(name)`` returning the header's value or ``None``: a framework's case-insensitive headers
    (Flask / Werkzeug ``Headers``, Starlette / FastAPI, Django ``HttpHeaders``, aiohttp, ``http.client`` /
    ``email.message.Message``) or a plain dict."""

    def get(self, name: str, /) -> Any: ...


Headers: TypeAlias = "Mapping[str, str] | HeaderLookup"
"""The request headers :func:`parse` accepts: any mapping, or anything with a ``get(name)``."""

SIGNATURE_HEADER = "Sekro-Signature"
EVENT_ID_HEADER = "Sekro-Event-Id"
DEFAULT_TOLERANCE_SECONDS = 300
API_VERSION = 1


# --------------------------------------------------------------------------------------------- key pins


@dataclass(frozen=True)
class PinnedKey:
    """The sender key last seen for a customer."""

    key_version: int
    sig_key_id: str


@runtime_checkable
class KeyPinStore(Protocol):
    """Where the SDK remembers each customer's pairwise SIG key, to warn when it changes."""

    def get(self, customer_ref: str) -> PinnedKey | None: ...

    def set(self, customer_ref: str, key: PinnedKey) -> None: ...


class InMemoryKeyPinStore:
    """Pins kept for the life of the process."""

    def __init__(self) -> None:
        self._pins: dict[str, PinnedKey] = {}
        self._lock = threading.Lock()

    def get(self, customer_ref: str) -> PinnedKey | None:
        with self._lock:
            return self._pins.get(customer_ref)

    def set(self, customer_ref: str, key: PinnedKey) -> None:
        with self._lock:
            self._pins[customer_ref] = key

    def __repr__(self) -> str:
        return f"InMemoryKeyPinStore({len(self._pins)} pins)"


class JSONFileKeyPinStore:
    """Pins in a JSON file (mode 0600, replaced atomically on every change). One process at a time."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._pins: dict[str, PinnedKey] | None = None

    def _load(self) -> dict[str, PinnedKey]:
        if self._pins is None:
            pins: dict[str, PinnedKey] = {}
            if self._path.exists():
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                for ref, value in (raw.get("pins") or {}).items():
                    pins[str(ref)] = PinnedKey(int(value["key_version"]), str(value["sig_key_id"]))
            self._pins = pins
        return self._pins

    def get(self, customer_ref: str) -> PinnedKey | None:
        with self._lock:
            return self._load().get(customer_ref)

    def set(self, customer_ref: str, key: PinnedKey) -> None:
        with self._lock:
            pins = self._load()
            pins[customer_ref] = key
            payload = {
                "version": 1,
                "pins": {
                    ref: {"key_version": p.key_version, "sig_key_id": p.sig_key_id} for ref, p in sorted(pins.items())
                },
            }
            directory = self._path.parent
            fd, tmp = tempfile.mkstemp(prefix=".sekro-pins-", dir=directory)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=1)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self._path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise

    def __repr__(self) -> str:
        return f"JSONFileKeyPinStore({str(self._path)!r})"


def _check_pin(key_pins: KeyPinStore | None, customer_ref: str, sender: SenderKey) -> bool:
    """Pins the sender key; returns True (and logs a warning) when another key was pinned for this customer."""
    if key_pins is None:
        return False
    pinned = key_pins.get(customer_ref)
    current = PinnedKey(sender.key_version, sender.sig_key_id.lower())
    if pinned == current:
        return False
    key_pins.set(customer_ref, current)
    if pinned is None:
        return False
    logger.warning(
        "A customer's messaging key changed (key_version %d → %d); the user may have reset their keys",
        pinned.key_version,
        current.key_version,
    )
    return True


# --------------------------------------------------------------------------------------------- signatures


def compute_signature(secret: str, timestamp: int | str, body: bytes) -> str:
    """``hex(HMAC-SHA256(UTF-8(secret), "<t>." ‖ body))``."""
    return hmac.new(secret.encode("utf-8"), str(timestamp).encode("ascii") + b"." + body, hashlib.sha256).hexdigest()


def signature_header(secret: str, timestamp: int, body: bytes, previous_secret: str | None = None) -> str:
    """The ``Sekro-Signature`` value Sekro sends (useful to test your endpoint)."""
    value = f"t={timestamp},v1={compute_signature(secret, timestamp, body)}"
    if previous_secret:
        value += f",v1={compute_signature(previous_secret, timestamp, body)}"
    return value


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1")
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):  # a multi-valued mapping ({name: [values]}): the first value
        return _text(value[0]) if value else None
    raise TypeError("header values must be str or bytes")


def _header(headers: Headers, name: str) -> str | None:
    """``name``'s value, case-insensitively: the object's own ``get`` first (case-insensitive in every framework), then,
    for a plain dict with other casing, a scan of its ``items()``."""
    value = _text(headers.get(name))
    if value is not None:
        return value
    items = getattr(headers, "items", None)
    if callable(items):
        lower = name.lower()
        for pair in items():
            if isinstance(pair, tuple) and len(pair) == 2:
                key = pair[0].decode("latin-1") if isinstance(pair[0], (bytes, bytearray)) else pair[0]
                if isinstance(key, str) and key.lower() == lower:
                    return _text(pair[1])
    return None


def _parse_signature(value: str) -> tuple[str, list[str]]:
    timestamp: str | None = None
    signatures: list[str] = []
    for part in value.split(","):
        name, sep, item = part.strip().partition("=")
        if not sep:
            continue
        name, item = name.strip(), item.strip()
        if name == "t":
            if timestamp is not None or not item.isascii() or not item.isdigit() or len(item) > 15:
                raise WebhookSignatureError("malformed Sekro-Signature timestamp")
            timestamp = item
        elif name == "v1":
            if len(item) == 64 and item.isascii():
                try:
                    bytes.fromhex(item)
                except ValueError:
                    continue
                signatures.append(item.lower())
    if timestamp is None:
        raise WebhookSignatureError("Sekro-Signature has no timestamp")
    if not signatures:
        raise WebhookSignatureError("Sekro-Signature has no v1 signature")
    return timestamp, signatures


def verify_signature(
    header: str | None,
    body: bytes,
    signing_secret: str,
    *,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
    previous_secret: str | None = None,
    now: float | None = None,
) -> int:
    """Checks a ``Sekro-Signature`` header against the raw body; returns its timestamp.

    Raises :class:`WebhookTimestampError` when ``|now − t| > tolerance`` (both directions) and
    :class:`WebhookSignatureError` when no ``v1`` matches the secret (or ``previous_secret``)."""
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("body must be the raw request body (bytes)")
    if not isinstance(signing_secret, str) or not signing_secret:
        raise ConfigurationError("signing_secret is required")
    if not header:
        raise WebhookSignatureError("missing Sekro-Signature header")
    raw = bytes(body)
    timestamp, signatures = _parse_signature(header)
    current = time.time() if now is None else now
    if abs(current - int(timestamp)) > tolerance:
        raise WebhookTimestampError("the webhook timestamp is outside the replay window")
    secrets = [signing_secret] + ([previous_secret] if previous_secret else [])
    expected = [compute_signature(secret, timestamp, raw) for secret in secrets]
    matched = False
    for candidate in signatures:
        for value in expected:
            if hmac.compare_digest(candidate.encode("ascii"), value.encode("ascii")):
                matched = True
    if not matched:
        raise WebhookSignatureError("the webhook signature doesn't match")
    return int(timestamp)


# --------------------------------------------------------------------------------------------- events


@dataclass(frozen=True)
class Opener:
    """What opening ``message.received`` / ``message.button`` needs: this business's id and KA private keys (current
    first); for ``message.button``, where to read template versions (``client.templates``)."""

    business_id: str | None
    keys: tuple[MessagingKey, ...]
    key_pins: KeyPinStore | None = None
    templates: TemplateSource | None = None


def _str(data: Mapping[str, Any], name: str) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing {name}")
    return value


def _open_reply(
    event_id: str, data: Mapping[str, Any], opener: Opener, kind: int
) -> tuple[str, str, SenderKey, OpenedMessage]:
    customer_ref = _str(data, "customer_ref")
    message_id = _str(data, "message_id")
    envelope_text = _str(data, "envelope")
    sender = SenderKey.from_api(data.get("sender_key"))
    if not opener.keys:
        raise MessagingKeyRequired("a messaging key is needed to read replies")
    if not opener.business_id:
        raise ConfigurationError("business_id is needed to read replies")
    try:
        try:
            envelope = b64decode(envelope_text)
        except ValueError:
            raise MessageDecryptionError("malformed", "the envelope isn't base64") from None
        signer_keys: dict[bytes, bytes] = {}
        try:
            sig_x963 = b64decode(sender.sig_public_key)
            public_from_x963(sig_x963)
            if key_id(sig_x963) == sender.sig_key_id.lower():
                signer_keys[key_id_bytes(sig_x963)] = sig_x963
        except ValueError:
            pass  # no usable signer key → unverified_sender
        opened = open_business_message(
            envelope,
            ka_privates=[k._ka_private for k in opener.keys],
            signer_keys=signer_keys,
            direction=DIRECTION_TO_BUSINESS,
            business_id=opener.business_id,
            customer_ref=customer_ref,
            kinds=(kind,),
        )
    except MessageDecryptionError as exc:
        exc.event_id = event_id
        exc.message_id = message_id
        raise
    return customer_ref, message_id, sender, opened


def _open_received(event_id: str, created_at: Any, data: Mapping[str, Any], opener: Opener) -> MessageReceived:
    created = parse_datetime(data.get("created_at", created_at))
    customer_ref, message_id, sender, opened = _open_reply(event_id, data, opener, KIND_TEXT)
    changed = _check_pin(opener.key_pins, customer_ref, sender)
    return MessageReceived(
        id=event_id,
        customer_ref=customer_ref,
        message_id=message_id,
        text=opened.text,
        in_reply_to=opened.in_reply_to.hex() if opened.in_reply_to else None,
        created_at=created,
        envelope_id=opened.message_id.hex(),
        sent_at_ms=opened.created_at_ms,
        sender_key_version=sender.key_version,
        sender_key_changed=changed,
    )


def _open_button(event_id: str, created_at: Any, data: Mapping[str, Any], opener: Opener) -> ButtonPressed:
    """``message.button``: a body v2 kind 3, then rule 6 as far as the SDK can check it: the button is a quick reply
    of that template version (one of this business's templates, its digest checked)."""
    created = parse_datetime(data.get("created_at", created_at))
    if opener.templates is None:
        raise ConfigurationError("reading message.button needs templates (client.templates)")
    customer_ref, message_id, sender, opened = _open_reply(event_id, data, opener, KIND_BUTTON)
    button = opened.button
    assert button is not None and opened.in_reply_to is not None
    try:
        template = opener.templates.get(button.template_id, version=button.version)
        if button.button_id not in template.quick_reply_ids():
            raise MessageDecryptionError("malformed", "not a quick-reply button of that template version")
    except TemplateNotFound:
        exc = MessageDecryptionError("malformed", "the button names no template of this business")
        exc.event_id, exc.message_id = event_id, message_id
        raise exc from None
    except MessageDecryptionError as exc:
        exc.event_id, exc.message_id = event_id, message_id
        raise
    changed = _check_pin(opener.key_pins, customer_ref, sender)
    return ButtonPressed(
        id=event_id,
        customer_ref=customer_ref,
        message_id=message_id,
        in_reply_to=opened.in_reply_to.hex(),
        template_id=button.template_id,
        template_version=button.version,
        button_id=button.button_id,
        created_at=created,
        envelope_id=opened.message_id.hex(),
        sent_at_ms=opened.created_at_ms,
        sender_key_version=sender.key_version,
        sender_key_changed=changed,
    )


def event_from_dict(event: Any, opener: Opener, *, on_decryption_error: str = "raise") -> Event:
    """Builds a typed event from its JSON object. ``on_decryption_error``: ``"raise"`` (webhooks) or ``"wrap"``
    (the inbox: an :class:`UndecryptableMessage` instead). Raises ``ValueError`` / ``KeyError`` for a bad shape."""
    if not isinstance(event, Mapping):
        raise ValueError("an event is an object")
    event_id = _str(event, "id")
    event_type = _str(event, "type")
    api_version = event.get("api_version")
    data = event.get("data")
    if not isinstance(data, Mapping):
        raise ValueError("missing data")
    created_raw = event.get("created_at")
    if api_version != API_VERSION:
        return UnknownEvent(
            event_id,
            event_type,
            parse_optional_datetime(created_raw),
            api_version if isinstance(api_version, int) else None,
            dict(data),
        )
    created_at = parse_datetime(created_raw)
    if event_type in ("message.received", "message.button"):
        try:
            if event_type == "message.button":
                return _open_button(event_id, created_raw, data, opener)
            return _open_received(event_id, created_raw, data, opener)
        except MessageDecryptionError as exc:
            if on_decryption_error != "wrap":
                raise
            return UndecryptableMessage(
                id=event_id,
                customer_ref=_str(data, "customer_ref"),
                message_id=_str(data, "message_id"),
                reason=exc.reason,
                created_at=parse_datetime(data.get("created_at", created_raw)),
            )
    if event_type == "message.delivered":
        cmid = data.get("client_message_id")
        return MessageDelivered(
            id=event_id,
            message_id=_str(data, "message_id"),
            client_message_id=cmid if isinstance(cmid, str) else None,
            customer_ref=_str(data, "customer_ref"),
            delivered_at=parse_datetime(data.get("delivered_at")),
            created_at=created_at,
        )
    if event_type == "consent.revoked":
        purpose = data.get("purpose")
        return ConsentRevoked(
            id=event_id,
            customer_ref=_str(data, "customer_ref"),
            purpose=purpose if isinstance(purpose, str) else None,
            revoked_at=parse_datetime(data.get("revoked_at")),
            reason=_str(data, "reason"),
            created_at=created_at,
        )
    if event_type == "webhook.test":
        message = data.get("message")
        return WebhookTest(id=event_id, message=message if isinstance(message, str) else "", created_at=created_at)
    return UnknownEvent(event_id, event_type, created_at, api_version, dict(data))


def parse(
    headers: Headers,
    body: bytes,
    signing_secret: str,
    *,
    tolerance: int = DEFAULT_TOLERANCE_SECONDS,
    previous_secret: str | None = None,
    messaging_key: MessagingKey | None = None,
    previous_keys: Sequence[MessagingKey] = (),
    business_id: str | None = None,
    key_pins: KeyPinStore | None = None,
    templates: TemplateSource | None = None,
    now: float | None = None,
) -> Event:
    """Verifies and parses a webhook delivery without a :class:`~sekro.Client`.

    ``headers``: the request headers as your framework gives them (``request.headers`` in Flask, FastAPI, Django…)
    or a plain dict; names are matched case-insensitively; ``body``: the RAW body bytes, before
    any JSON parsing. ``message.received`` needs ``messaging_key`` (+ ``previous_keys``) and ``business_id``;
    ``message.button`` also ``templates`` (a :class:`~sekro.templates.Templates`, e.g. ``client.templates``)."""
    verify_signature(
        _header(headers, SIGNATURE_HEADER),
        body,
        signing_secret,
        tolerance=tolerance,
        previous_secret=previous_secret,
        now=now,
    )
    try:
        payload = json.loads(bytes(body).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise WebhookPayloadError("the webhook body isn't JSON") from None
    header_id = _header(headers, EVENT_ID_HEADER)
    if header_id is not None and isinstance(payload, Mapping) and payload.get("id") != header_id:
        raise WebhookPayloadError("Sekro-Event-Id doesn't match the event")
    keys = tuple(k for k in (messaging_key, *previous_keys) if k is not None)
    try:
        return event_from_dict(payload, Opener(business_id, keys, key_pins, templates))
    except (ValueError, KeyError, TypeError) as exc:
        if isinstance(exc, (MessageDecryptionError, ConfigurationError)):
            raise
        raise WebhookPayloadError("the webhook body isn't a valid Sekro event") from None


class Webhooks:
    """``client.webhooks``: parse deliveries with the client's keys and business id."""

    def __init__(self, client: Client) -> None:
        self._client = client

    def parse(
        self,
        headers: Headers,
        body: bytes,
        signing_secret: str,
        *,
        tolerance: int = DEFAULT_TOLERANCE_SECONDS,
        previous_secret: str | None = None,
        key_pins: KeyPinStore | None = None,
        now: float | None = None,
    ) -> Event:
        """Checks the signature (constant time) and the replay window, then returns the typed event; replies
        (``message.received``) and button taps (``message.button``) are decrypted with the client's keys (current +
        previous) and checked."""
        client = self._client
        return parse(
            headers,
            body,
            signing_secret,
            tolerance=tolerance,
            previous_secret=previous_secret,
            messaging_key=client.messaging_key,
            previous_keys=client.previous_keys,
            business_id=client.business_id,
            key_pins=key_pins if key_pins is not None else client.key_pins,
            templates=client.templates,
            now=now,
        )


__all__ = [
    "HeaderLookup",
    "Headers",
    "InMemoryKeyPinStore",
    "JSONFileKeyPinStore",
    "KeyPinStore",
    "PinnedKey",
    "Webhooks",
    "compute_signature",
    "parse",
    "signature_header",
    "verify_signature",
]
