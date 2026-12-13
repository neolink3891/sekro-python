"""Exceptions raised by the SDK.

No exception message ever contains an API key, a private key, a webhook secret, a message text or a
``customer_ref``.
"""

from __future__ import annotations

from typing import Any, Literal

DecryptionReason = Literal["not_for_you", "tampered", "unverified_sender", "malformed", "unsupported"]

DECRYPTION_REASONS: tuple[DecryptionReason, ...] = (
    "not_for_you",
    "tampered",
    "unverified_sender",
    "malformed",
    "unsupported",
)


class SekroError(Exception):
    """Base class of every error the SDK raises."""


# --------------------------------------------------------------------------------------------- local errors


class ConfigurationError(SekroError, ValueError):
    """The client is missing something a call needs (for example the business id for messaging)."""


class MessagingKeyRequired(ConfigurationError):
    """A messaging call was made on a client created without ``messaging_private_key``."""


class MessagingKeyFileError(SekroError, ValueError):
    """A messaging key PEM couldn't be read (wrong layout, not P-256, encrypted, ...)."""


class MessagingKeyMismatch(SekroError):
    """The client's messaging key isn't the business's current registered key (register or rotate it first)."""


class InvalidRecipientKey(SekroError):
    """The server returned a recipient key that isn't a valid P-256 point or whose key ids don't match it."""


class InvalidText(SekroError, ValueError):
    """The text breaks the message text rule (empty, control characters, bidi overrides, invalid UTF-8)."""


class TextTooLong(InvalidText):
    """The text is over 1,000 characters (code points) or 4,000 bytes of UTF-8."""


class TemplateValueError(SekroError, ValueError):
    """A template value was refused before anything was sent: ``name`` is the placeholder (``None`` for the message as a
    whole) and ``reason`` one of ``missing``, ``unexpected``, ``wrong_type``, ``too_long``, ``newline``,
    ``control_character``, ``bidi_control``, ``invalid_value``, ``too_many_decimals``, ``naive_datetime``,
    ``link_not_allowed`` (a link that isn't https on an approved link domain), ``url_not_allowed`` (a URL button's
    final URL isn't on an approved domain), ``too_many_values`` or ``rendered_too_long``. The value itself is never
    in the message."""

    def __init__(self, name: str | None, reason: str) -> None:
        where = f"template value {name!r}" if name is not None else "template message"
        super().__init__(f"{where} refused: {reason}")
        self.name = name
        self.reason = reason


class TemplateIntegrityError(SekroError):
    """The API returned a template whose definition doesn't match its ``template_digest`` (SHA-256 of its canonical
    JSON), or another template than the one asked for. Nothing is sent with it."""


def _detail_reason(details: Any) -> str | None:
    if isinstance(details, dict):
        reason = details.get("reason")
        if isinstance(reason, str):
            return reason
    return None


class TransportError(SekroError):
    """The request couldn't be completed (connection error or timeout), after the allowed retries."""

    def __init__(self, message: str, *, before_send: bool = False) -> None:
        super().__init__(message)
        self.before_send = before_send


class MessageDecryptionError(SekroError):
    """A business message couldn't be opened or failed a check. ``reason`` is one of
    ``not_for_you``, ``tampered``, ``unverified_sender``, ``malformed``, ``unsupported``."""

    def __init__(self, reason: DecryptionReason, message: str | None = None) -> None:
        if reason not in DECRYPTION_REASONS:
            raise ValueError("unknown decryption reason")
        super().__init__(message or f"business message refused: {reason}")
        self.reason: DecryptionReason = reason
        self.event_id: str | None = None
        self.message_id: str | None = None


class WebhookError(SekroError):
    """Base class of webhook verification errors."""


class WebhookSignatureError(WebhookError):
    """The ``Sekro-Signature`` header is missing, malformed or doesn't match the body."""


class WebhookTimestampError(WebhookError):
    """The signature's timestamp is outside the replay window."""


class WebhookPayloadError(WebhookError):
    """The signed body isn't a valid Sekro event."""


# --------------------------------------------------------------------------------------------- API errors


class APIError(SekroError):
    """The API answered with an error envelope ``{status: "error", message, data: {error_code, details}}``."""

    def __init__(
        self,
        status: int,
        error_code: str,
        message: str,
        details: Any = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(f"{status} {error_code}: {message}")
        self.status = status
        self.error_code = error_code
        self.message = message
        self.details = details
        self.request_id = request_id


class InvalidApiKey(APIError):
    pass


class BusinessSuspended(APIError):
    pass


class RateLimited(APIError):
    def __init__(
        self,
        status: int,
        error_code: str,
        message: str,
        details: Any = None,
        request_id: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(status, error_code, message, details, request_id)
        self.retry_after = retry_after


class ValidationError(APIError):
    pass


class PurposeNotApproved(APIError):
    pass


class NoConsent(APIError):
    pass


class PurposeNotMessaging(APIError):
    pass


class RecipientAppOutdated(APIError):
    """The user's app can't receive this message yet. ``reason``: ``"templates_unsupported"`` when none of their
    devices runs an app that shows templates (``send_template(..., fallback="text")`` sends a plain-text rendering
    instead), else ``None`` (no usable messaging key for this consent)."""

    @property
    def reason(self) -> str | None:
        return _detail_reason(self.details)


class RecipientKeyChanged(APIError):
    pass


class BusinessKeyChanged(APIError):
    pass


class MessagingNotEnabled(APIError):
    pass


class MessagingPaused(APIError):
    pass


class MessagingKeyMissing(APIError):
    pass


class IdempotencyConflict(APIError):
    """This ``client_message_id`` was already used within 24 h for another message: ``details["reason"]`` is
    ``different_content`` or ``different_recipient``. A retry of the same text to the same customer is recognised
    (the send digest, API 1.0.12) and answers the first result instead, except across a messaging-key rotation: the
    digest's key changes with the key, so such a retry is reported here as ``different_content``."""


class IdempotencyInProgress(APIError):
    """The first request with this ``client_message_id`` is still being sent (API 1.0.12). ``messages.send`` waits and
    asks again by itself; you only see this if it's still in progress after about 45 seconds."""

    def __init__(
        self,
        status: int,
        error_code: str,
        message: str,
        details: Any = None,
        request_id: str | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(status, error_code, message, details, request_id)
        self.retry_after = retry_after


class InvalidEnvelope(APIError):
    pass


class InvalidMessagingKey(APIError):
    pass


class UpstreamUnavailable(APIError):
    pass


class TemplateNotFound(APIError):
    """No template with this id or name (and version) for this business."""


class TemplateNotSendable(APIError):
    """The template version can't be sent: ``reason`` is ``not_approved``, ``superseded`` (a newer version was approved
    more than 24 h ago) or ``retired``."""

    @property
    def reason(self) -> str | None:
        if self.error_code == "template_retired":
            return "retired"
        return _detail_reason(self.details)


ERROR_CLASSES: dict[str, type[APIError]] = {
    "invalid_api_key": InvalidApiKey,
    "business_suspended": BusinessSuspended,
    "rate_limited": RateLimited,
    "validation_error": ValidationError,
    "purpose_not_approved": PurposeNotApproved,
    "no_consent": NoConsent,
    "purpose_not_messaging": PurposeNotMessaging,
    "recipient_app_outdated": RecipientAppOutdated,
    "recipient_key_changed": RecipientKeyChanged,
    "business_key_changed": BusinessKeyChanged,
    "messaging_not_enabled": MessagingNotEnabled,
    "messaging_paused": MessagingPaused,
    "messaging_key_missing": MessagingKeyMissing,
    "idempotency_conflict": IdempotencyConflict,
    "idempotency_in_progress": IdempotencyInProgress,
    "invalid_envelope": InvalidEnvelope,
    "invalid_messaging_key": InvalidMessagingKey,
    "upstream_unavailable": UpstreamUnavailable,
    "template_not_found": TemplateNotFound,
    "template_not_sendable": TemplateNotSendable,
    "template_retired": TemplateNotSendable,
}


def api_error(
    status: int,
    error_code: str,
    message: str,
    details: Any = None,
    request_id: str | None = None,
    retry_after: float | None = None,
) -> APIError:
    """The exception for an error envelope: the class for its ``error_code``, else :class:`APIError`."""
    cls = ERROR_CLASSES.get(error_code, APIError)
    if cls is RateLimited:
        return RateLimited(status, error_code, message, details, request_id, retry_after)
    if cls is IdempotencyInProgress:
        return IdempotencyInProgress(status, error_code, message, details, request_id, retry_after)
    return cls(status, error_code, message, details, request_id)
