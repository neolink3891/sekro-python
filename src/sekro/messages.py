"""``client.messages``: sending end-to-end encrypted messages to users (§4.2)."""

from __future__ import annotations

import dataclasses
import re
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

from ._http import Retry, path_segment
from .crypto._ec import b64decode, b64encode, key_id, public_from_x963
from .crypto.body import DIRECTION_TO_USER, check_text
from .crypto.business import seal_business_message
from .crypto.digest import send_digest, send_digest_key, send_digest_template
from .crypto.envelope import Recipient
from .crypto.template import encode_template_body, encode_template_section
from .errors import (
    BusinessKeyChanged,
    IdempotencyInProgress,
    InvalidRecipientKey,
    RecipientAppOutdated,
    RecipientKeyChanged,
    TemplateNotSendable,
)
from .templates import Template
from .types import ButtonPressed, MessageReceived, MessageStatus, RecipientKey, SentMessage

if TYPE_CHECKING:
    from .client import Client

CLIENT_MESSAGE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
RECIPIENT_KEY_TTL_SECONDS = 600.0
RECIPIENT_KEY_CACHE_MAX = 10_000
# How long send() keeps asking while the first request with the same client_message_id is still in progress (the API
# takes over an abandoned one after 30 s).
IN_PROGRESS_WAIT_SECONDS = 45.0
InReplyTo: TypeAlias = str | bytes | SentMessage | MessageReceived | ButtonPressed | None


def _in_reply_to_bytes(value: InReplyTo) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, (SentMessage, MessageReceived, ButtonPressed)):
        value = value.envelope_id
    if isinstance(value, bytes):
        raw = value
    else:
        try:
            raw = bytes.fromhex(value)
        except ValueError:
            raise ValueError("in_reply_to is a 32-character hex envelope id") from None
    if len(raw) != 16:
        raise ValueError("in_reply_to is 16 bytes (32 hex characters)")
    return None if raw == bytes(16) else raw


def _check_ref(customer_ref: str) -> None:
    if not isinstance(customer_ref, str):
        raise TypeError("customer_ref must be a str")
    if not customer_ref.isascii() or not 1 <= len(customer_ref) <= 64:
        raise ValueError("customer_ref must be 1…64 ASCII characters")


def validated_recipient_key(key: RecipientKey) -> tuple[bytes, bytes]:
    """The KA and SIG X9.63 points of a recipient key, checked (valid points, key ids that match)."""
    try:
        ka, sig = b64decode(key.ka_public_key), b64decode(key.sig_public_key)
        public_from_x963(ka)
        public_from_x963(sig)
    except ValueError:
        raise InvalidRecipientKey("the recipient key isn't a valid P-256 key") from None
    if key_id(ka) != key.ka_key_id.lower() or key_id(sig) != key.sig_key_id.lower():
        raise InvalidRecipientKey("the recipient key ids don't match the keys")
    if not 1 <= key.key_version <= 0xFFFF:
        raise InvalidRecipientKey("bad recipient key_version")
    return ka, sig


class RecipientKeyCache:
    """Recipient keys per ``customer_ref`` (with their version) for 10 minutes; bounded."""

    def __init__(self, ttl: float = RECIPIENT_KEY_TTL_SECONDS, max_entries: int = RECIPIENT_KEY_CACHE_MAX) -> None:
        self._ttl = ttl
        self._max = max_entries
        self._entries: OrderedDict[str, tuple[float, RecipientKey]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, customer_ref: str) -> RecipientKey | None:
        with self._lock:
            entry = self._entries.get(customer_ref)
            if entry is None:
                return None
            if time.monotonic() >= entry[0]:
                del self._entries[customer_ref]
                return None
            self._entries.move_to_end(customer_ref)
            return entry[1]

    def put(self, customer_ref: str, key: RecipientKey) -> None:
        with self._lock:
            self._entries[customer_ref] = (time.monotonic() + self._ttl, key)
            self._entries.move_to_end(customer_ref)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)

    def evict(self, customer_ref: str) -> None:
        with self._lock:
            self._entries.pop(customer_ref, None)

    def __len__(self) -> int:
        return len(self._entries)


class Messages:
    def __init__(self, client: Client) -> None:
        self._client = client
        self._recipient_keys = RecipientKeyCache()

    def _recipient_key(self, customer_ref: str, *, refresh: bool = False) -> RecipientKey:
        if refresh:
            self._recipient_keys.evict(customer_ref)
        cached = self._recipient_keys.get(customer_ref)
        if cached is not None:
            return cached
        key = self._client.keys.recipient(customer_ref)
        validated_recipient_key(key)
        self._recipient_keys.put(customer_ref, key)
        return key

    def _seal(
        self,
        customer_ref: str,
        text: str | None,
        in_reply_to: bytes | None,
        recipient: RecipientKey,
        body: bytes | None = None,
    ) -> tuple[bytes, int]:
        messaging_key = self._client._require_messaging_key()
        business_id = self._client._require_business_id()
        business_version = self._client._current_business_key_version()
        ka, _ = validated_recipient_key(recipient)
        parts = seal_business_message(
            direction=DIRECTION_TO_USER,
            business_id=business_id,
            customer_ref=customer_ref,
            text=text,
            in_reply_to=in_reply_to,
            body=body,
            sender_sig_private=messaging_key._sig_private,
            recipients=[
                Recipient(ka, recipient.key_version),
                Recipient(messaging_key.ka_public_x963, business_version),
            ],
        )
        return parts.envelope, business_version

    def send(
        self,
        customer_ref: str,
        text: str,
        client_message_id: str | None = None,
        in_reply_to: InReplyTo = None,
    ) -> SentMessage:
        """Encrypts ``text`` for the customer and sends it (``POST /v1/messages``).

        The text is checked first (at most 1,000 characters, the text rule: :class:`~sekro.errors.TextTooLong` /
        :class:`~sekro.errors.InvalidText`). ``client_message_id`` makes the call idempotent for 24 h (a UUID4 when
        not given; retries reuse it). ``in_reply_to``: the envelope id of the message this answers (a
        :class:`MessageReceived`, a :class:`SentMessage`, 16 bytes or 32 hex characters). If the user's key changed
        meanwhile, the SDK fetches the new one and re-seals once, with the same ``client_message_id``."""
        _check_ref(customer_ref)
        check_text(text)
        reply = _in_reply_to_bytes(in_reply_to)
        if client_message_id is None:
            client_message_id = str(uuid.uuid4())
        elif not isinstance(client_message_id, str) or not CLIENT_MESSAGE_ID.fullmatch(client_message_id):
            raise ValueError("client_message_id is 1–64 characters: letters, digits, '_' and '-'")
        messaging_key = self._client._require_messaging_key()
        business_id = self._client._require_business_id()
        # The send digest: lets the API recognise this message if it's sent again (re-encrypted) under the same id.
        digest = send_digest(
            send_digest_key(messaging_key._sig_private, business_id), client_message_id, customer_ref, reply, text
        )
        recipient = self._recipient_key(customer_ref)
        for attempt in range(2):
            envelope, business_version = self._seal(customer_ref, text, reply, recipient)
            body = {
                "customer_ref": customer_ref,
                "envelope": b64encode(envelope),
                "recipient_key_version": recipient.key_version,
                "business_key_version": business_version,
                "client_message_id": client_message_id,
                "content_digest": digest,
            }
            try:
                data = self._post(body)
            except RecipientKeyChanged:
                if attempt == 1:
                    raise
                recipient = self._recipient_key(customer_ref, refresh=True)
                continue
            except BusinessKeyChanged:
                self._client._forget_business_keys()
                raise
            return SentMessage.from_api(data, customer_ref=customer_ref, envelope_id=envelope[7:23].hex())
        raise AssertionError("unreachable")  # pragma: no cover

    def send_template(
        self,
        customer_ref: str,
        template: str | Template,
        values: Mapping[str, Any],
        client_message_id: str | None = None,
        in_reply_to: InReplyTo = None,
        fallback: Literal["text"] | None = None,
        *,
        fallback_language: str | None = None,
    ) -> SentMessage:
        """Sends an approved template, end-to-end encrypted (``POST /v1/messages`` with ``template``). Sekro sees which
        approved template was used, never the details inside it.

        ``template``: a name, a ``tpl_`` id (its current approved version) or a :class:`~sekro.templates.Template`.
        ``values``: one per placeholder: ``str``, ``int``, ``Decimal``, ``date``, an aware ``datetime`` or
        :class:`~sekro.templates.Amount`; converted to their canonical forms and checked before anything is sent
        (:class:`~sekro.errors.TemplateValueError`). ``client_message_id`` / ``in_reply_to``: as :meth:`send`.

        A changed recipient key is fetched and the message re-sealed once. A version superseded more than 24 h ago
        (``TemplateNotSendable``, reason ``superseded``) is retried once with the current version, only if its
        placeholders are the same. ``fallback="text"``: when none of the user's devices can show templates
        (``RecipientAppOutdated``, reason ``templates_unsupported``), sends :meth:`Template.render` in
        ``fallback_language`` (default: the template's) as a plain text under the same ``client_message_id``
        (``fallback_used=True``; at most 1,000 characters, else ``TextTooLong``)."""
        _check_ref(customer_ref)
        if fallback not in (None, "text"):
            raise ValueError('fallback is None or "text"')
        reply = _in_reply_to_bytes(in_reply_to)
        if client_message_id is None:
            client_message_id = str(uuid.uuid4())
        elif not isinstance(client_message_id, str) or not CLIENT_MESSAGE_ID.fullmatch(client_message_id):
            raise ValueError("client_message_id is 1–64 characters: letters, digits, '_' and '-'")
        tpl = template if isinstance(template, Template) else self._client.templates.get(template)
        canonical = tpl.canonical_values(values)
        messaging_key = self._client._require_messaging_key()
        business_id = self._client._require_business_id()
        digest_key = send_digest_key(messaging_key._sig_private, business_id)
        recipient = self._recipient_key(customer_ref)
        resealed = superseded_retried = False
        while True:
            section = encode_template_section(tpl.template_id, tpl.version, tpl.digest_bytes, canonical)
            body_bytes = encode_template_body(business_id, customer_ref, reply, section)
            envelope, business_version = self._seal(customer_ref, None, reply, recipient, body=body_bytes)
            body = {
                "customer_ref": customer_ref,
                "envelope": b64encode(envelope),
                "recipient_key_version": recipient.key_version,
                "business_key_version": business_version,
                "client_message_id": client_message_id,
                "content_digest": send_digest_template(digest_key, client_message_id, customer_ref, reply, section),
                "template": {"template_id": tpl.template_id, "version": tpl.version},
            }
            try:
                data = self._post(body)
            except RecipientKeyChanged:
                if resealed:
                    raise
                resealed = True
                recipient = self._recipient_key(customer_ref, refresh=True)
                continue
            except BusinessKeyChanged:
                self._client._forget_business_keys()
                raise
            except TemplateNotSendable as exc:
                if exc.reason != "superseded" or superseded_retried:
                    raise
                superseded_retried = True
                current = self._client.templates.get(tpl.template_id, refresh=True)
                if current.version == tpl.version or not current.same_placeholders(tpl):
                    raise
                tpl, canonical = current, current.canonical_values(values)
                continue
            except RecipientAppOutdated as exc:
                if fallback != "text" or exc.reason != "templates_unsupported":
                    raise
                text = tpl.render(values, fallback_language or tpl.default_language)
                sent = self.send(customer_ref, text, client_message_id=client_message_id, in_reply_to=reply)
                return dataclasses.replace(sent, fallback_used=True)
            return SentMessage.from_api(
                data,
                customer_ref=customer_ref,
                envelope_id=envelope[7:23].hex(),
                template_id=tpl.template_id,
                template_version=tpl.version,
            )

    def _post(self, body: dict[str, Any]) -> Any:
        """POST /v1/messages; while the first request with this id is still in progress, waits and asks again (the
        same body: the API then answers the first result)."""
        http = self._client._http
        waited = 0.0
        while True:
            try:
                _, data = http.request(
                    "POST",
                    "/v1/messages",
                    route="/v1/messages",
                    retry=Retry.SAFE,  # idempotent through client_message_id (the same envelope and digest)
                    json_body=body,
                )
                return data
            except IdempotencyInProgress as exc:
                wait = min(max(exc.retry_after or 1.0, 0.5), 5.0)
                if waited + wait > IN_PROGRESS_WAIT_SECONDS:
                    raise
                http._sleep(wait)
                waited += wait

    def get(self, message_id: str) -> MessageStatus:
        """``GET /v1/messages/{message_id}``: when it was accepted and delivered."""
        _, data = self._client._http.request(
            "GET",
            f"/v1/messages/{path_segment(message_id)}",
            route="/v1/messages/{message_id}",
            retry=Retry.SAFE,
        )
        return MessageStatus.from_api(data)
