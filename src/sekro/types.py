"""Typed results (frozen dataclasses). ``customer_ref`` fields are left out of every ``repr``."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, TypeAlias

# --------------------------------------------------------------------------------------------- parsing helpers

_FRACTION = re.compile(r"\.(\d+)")


def parse_datetime(value: Any) -> datetime:
    """ISO-8601 → an aware UTC datetime (accepts ``Z``, offsets and any number of fraction digits)."""
    if not isinstance(value, str):
        raise ValueError("expected an ISO-8601 string")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    match = _FRACTION.search(text)
    if match:  # Python 3.10's fromisoformat needs exactly 3 or 6 fraction digits
        digits = (match.group(1) + "000000")[:6]
        text = text[: match.start()] + "." + digits + text[match.end() :]
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_optional_datetime(value: Any) -> datetime | None:
    return None if value is None else parse_datetime(value)


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("expected an object")
    return value


# --------------------------------------------------------------------------------------------- verification API


@dataclass(frozen=True)
class VerificationRequest:
    """``POST /v1/verifications``: always the same shape, whether or not the username exists."""

    verification_id: str
    expires_at: datetime

    @classmethod
    def from_api(cls, data: Any) -> VerificationRequest:
        d = _mapping(data)
        return cls(str(d["verification_id"]), parse_datetime(d["expires_at"]))


@dataclass(frozen=True)
class Consent:
    """What the user agreed to when they verified."""

    purpose: str
    scope: str  # "order" | "30_days" | "unlimited"
    expires_at: datetime | None

    @classmethod
    def from_api(cls, data: Any) -> Consent:
        d = _mapping(data)
        return cls(str(d["purpose"]), str(d["scope"]), parse_optional_datetime(d.get("expires_at")))


@dataclass(frozen=True)
class VerificationResult:
    """``POST /v1/verifications/{id}/check``: ``verified`` with a ``customer_ref`` and ``consent``, or not with
    ``attempts_left``."""

    verified: bool
    customer_ref: str | None = field(default=None, repr=False)
    consent: Consent | None = None
    attempts_left: int | None = None

    @classmethod
    def from_api(cls, data: Any) -> VerificationResult:
        d = _mapping(data)
        if d.get("verified") is True:
            consent = d.get("consent")
            return cls(True, str(d["customer_ref"]), Consent.from_api(consent) if consent is not None else None)
        return cls(False, attempts_left=int(d.get("attempts_left", 0)))


@dataclass(frozen=True)
class ConsentStatus:
    """``GET /v1/customers/{customer_ref}/consent``: the consent this business holds now."""

    active: bool
    purpose: str | None
    scope: str | None
    expires_at: datetime | None

    @classmethod
    def from_api(cls, data: Any) -> ConsentStatus:
        d = _mapping(data)
        return cls(
            bool(d.get("active")),
            d.get("purpose"),
            d.get("scope"),
            parse_optional_datetime(d.get("expires_at")),
        )


# --------------------------------------------------------------------------------------------- messaging keys


@dataclass(frozen=True)
class RegisteredKey:
    """A business messaging key as the API lists it (``GET /v1/messaging/keys``)."""

    key_version: int
    ka_public_key: str  # base64 X9.63
    sig_public_key: str
    ka_key_id: str
    sig_key_id: str
    created_at: datetime | None = None
    retired_at: datetime | None = None

    @classmethod
    def from_api(cls, data: Any) -> RegisteredKey:
        d = _mapping(data)
        return cls(
            int(d["key_version"]),
            str(d["ka_public_key"]),
            str(d["sig_public_key"]),
            str(d["ka_key_id"]),
            str(d["sig_key_id"]),
            parse_optional_datetime(d.get("created_at")),
            parse_optional_datetime(d.get("retired_at")),
        )


@dataclass(frozen=True)
class BusinessKeys:
    """``GET /v1/messaging/keys``: the current key (or ``None``) and the retired ones."""

    current: RegisteredKey | None
    retired: tuple[RegisteredKey, ...]

    @classmethod
    def from_api(cls, data: Any) -> BusinessKeys:
        d = _mapping(data)
        current = d.get("current")
        return cls(
            RegisteredKey.from_api(current) if current is not None else None,
            tuple(RegisteredKey.from_api(k) for k in d.get("retired") or ()),
        )


@dataclass(frozen=True)
class RecipientKey:
    """A user's pairwise public keys for this business (``GET /v1/customers/{ref}/messaging-key``)."""

    key_version: int
    ka_public_key: str
    sig_public_key: str
    ka_key_id: str
    sig_key_id: str

    @classmethod
    def from_api(cls, data: Any) -> RecipientKey:
        d = _mapping(data)
        return cls(
            int(d["key_version"]),
            str(d["ka_public_key"]),
            str(d["sig_public_key"]),
            str(d["ka_key_id"]),
            str(d["sig_key_id"]),
        )


@dataclass(frozen=True)
class SenderKey:
    """``data.sender_key`` of ``message.received``: the user's pairwise SIG key as Sekro lists it."""

    key_version: int
    sig_public_key: str
    sig_key_id: str

    @classmethod
    def from_api(cls, data: Any) -> SenderKey:
        d = _mapping(data)
        return cls(int(d["key_version"]), str(d["sig_public_key"]), str(d["sig_key_id"]))


# --------------------------------------------------------------------------------------------- messages


@dataclass(frozen=True)
class SentMessage:
    """``POST /v1/messages`` (202 accepted, or 200 for a repeated ``client_message_id``)."""

    message_id: str
    client_message_id: str
    customer_ref: str = field(repr=False)
    created_at: datetime
    status: str
    envelope_id: str  # hex of the envelope's message_id: what a reply's ``in_reply_to`` names
    template_id: str | None = None  # send_template: the template sent (None for text, and when fallback_used)
    template_version: int | None = None
    fallback_used: bool = False  # send_template(fallback="text") sent a plain-text rendering instead

    @classmethod
    def from_api(
        cls,
        data: Any,
        *,
        customer_ref: str,
        envelope_id: str,
        template_id: str | None = None,
        template_version: int | None = None,
        fallback_used: bool = False,
    ) -> SentMessage:
        d = _mapping(data)
        return cls(
            str(d["message_id"]),
            str(d["client_message_id"]),
            customer_ref,
            parse_datetime(d["created_at"]),
            str(d.get("status", "accepted")),
            envelope_id,
            template_id,
            template_version,
            fallback_used,
        )


@dataclass(frozen=True)
class MessageStatus:
    """``GET /v1/messages/{message_id}``."""

    message_id: str
    client_message_id: str | None
    customer_ref: str = field(repr=False)
    created_at: datetime
    delivered_at: datetime | None

    @classmethod
    def from_api(cls, data: Any) -> MessageStatus:
        d = _mapping(data)
        cmid = d.get("client_message_id")
        return cls(
            str(d["message_id"]),
            None if cmid is None else str(cmid),
            str(d["customer_ref"]),
            parse_datetime(d["created_at"]),
            parse_optional_datetime(d.get("delivered_at")),
        )


# --------------------------------------------------------------------------------------------- events


@dataclass(frozen=True)
class MessageReceived:
    """``message.received``: a reply from a user, decrypted and checked."""

    id: str
    customer_ref: str = field(repr=False)
    message_id: str
    text: str = field(repr=False)
    in_reply_to: str | None  # hex envelope id of the message this answers (see SentMessage.envelope_id)
    created_at: datetime
    envelope_id: str = ""  # hex of this reply's envelope message_id (pass it as in_reply_to to answer it)
    sent_at_ms: int = 0  # the sender's clock (inner created_at_ms); order by created_at
    sender_key_version: int = 0
    sender_key_changed: bool = False  # a KeyPinStore had another key pinned for this customer
    type: Literal["message.received"] = "message.received"


@dataclass(frozen=True)
class ButtonPressed:
    """``message.button``: the user tapped a quick-reply button of a template message, decrypted and checked. Sekro
    knows a button was tapped, never which one: ``button_id`` comes from inside the envelope."""

    id: str
    customer_ref: str = field(repr=False)
    message_id: str
    in_reply_to: str  # hex envelope id of the template message (see SentMessage.envelope_id)
    template_id: str
    template_version: int
    button_id: str
    created_at: datetime
    envelope_id: str = ""  # hex of this reply's envelope message_id
    sent_at_ms: int = 0  # the sender's clock (inner created_at_ms); order by created_at
    sender_key_version: int = 0
    sender_key_changed: bool = False  # a KeyPinStore had another key pinned for this customer
    type: Literal["message.button"] = "message.button"


@dataclass(frozen=True)
class MessageDelivered:
    """``message.delivered``: the first of the user's devices fetched the message."""

    id: str
    message_id: str
    client_message_id: str | None
    customer_ref: str = field(repr=False)
    delivered_at: datetime
    created_at: datetime
    type: Literal["message.delivered"] = "message.delivered"


@dataclass(frozen=True)
class ConsentRevoked:
    """``consent.revoked``: the user revoked consent in the app. Stop messaging this customer."""

    id: str
    customer_ref: str = field(repr=False)
    purpose: str | None
    revoked_at: datetime
    reason: str  # "user_revoked" | "stop_messages" | "not_me"
    created_at: datetime
    type: Literal["consent.revoked"] = "consent.revoked"


@dataclass(frozen=True)
class WebhookTest:
    """``webhook.test``: from the portal's "Send test event"."""

    id: str
    message: str
    created_at: datetime
    type: Literal["webhook.test"] = "webhook.test"


@dataclass(frozen=True)
class UndecryptableMessage:
    """Inbox only: a ``message.received`` or ``message.button`` event that failed a reading rule (``reason`` as
    :class:`~sekro.errors.MessageDecryptionError`). Webhooks raise instead."""

    id: str
    customer_ref: str = field(repr=False)
    message_id: str
    reason: str
    created_at: datetime
    type: Literal["message.undecryptable"] = "message.undecryptable"


@dataclass(frozen=True)
class UnknownEvent:
    """An event type this SDK version doesn't know (forward-compatible): the raw fields."""

    id: str
    type: str
    created_at: datetime | None
    api_version: int | None
    data: Mapping[str, Any] = field(repr=False)


Event: TypeAlias = (
    MessageReceived
    | ButtonPressed
    | MessageDelivered
    | ConsentRevoked
    | WebhookTest
    | UndecryptableMessage
    | UnknownEvent
)


@dataclass(frozen=True)
class InboxPage:
    """``GET /v1/messages/inbox``: events oldest first, and the cursor for the next call."""

    events: tuple[Event, ...]
    next_cursor: str | None
