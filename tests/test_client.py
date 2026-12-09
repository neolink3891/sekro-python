"""The client against a fake Business API (httpx.MockTransport): every route, every error code, retries,
idempotency, the recipient key cache and the automatic re-seal."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

import sekro
from sekro import (
    APIError,
    Client,
    MessagingKey,
    errors,
)
from sekro.crypto._ec import b64decode, key_id_bytes, public_from_x963, verify_raw
from sekro.crypto.pairwise import registration_proof_message

from .conftest import API_KEY, BUSINESS_ID, FakeAPI, User, envelope_response, error_response, ref_of

BOB = ref_of("bob")

# ------------------------------------------------------------------------------------- basics


def test_version_and_exports() -> None:
    assert sekro.__version__ == "0.2.0"
    for name in sekro.__all__:
        assert hasattr(sekro, name)


def test_default_base_url_and_headers(fake: FakeAPI) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return envelope_response({"active": False, "purpose": None, "scope": None, "expires_at": None})

    with Client(API_KEY, transport=httpx.MockTransport(handler)) as client:
        client.consents.get(BOB)
    request = seen[0]
    assert str(request.url).startswith("https://sekro-business.bhtapp.com/v1/customers/")
    assert request.headers["authorization"] == f"Bearer {API_KEY}"
    assert request.headers["user-agent"] == "sekro-python/0.2.0"


def test_api_key_required() -> None:
    with pytest.raises(ValueError):
        Client("")


def test_path_values_are_escaped(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client()
    with pytest.raises(APIError):  # the fake doesn't know this ref's route; only the path sent matters
        client.consents.get("cr_a/../b?x")
    assert fake.requests[-1].url.raw_path.decode() == "/v1/customers/cr_a%2F..%2Fb%3Fx/consent"


# ------------------------------------------------------------------------------------- verification API


def test_verifications_create_and_check(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client(messaging_private_key=None, business_id=None)
    created = client.verifications.create("maya", "order_dispatch", reference="A-10293")
    assert created.verification_id.startswith("vf_")
    assert created.expires_at == datetime(2026, 12, 5, 12, 10, tzinfo=timezone.utc)
    assert json.loads(fake.requests[-1].content) == {
        "username": "maya",
        "purpose": "order_dispatch",
        "reference": "A-10293",
    }
    client.verifications.create("maya", "order_dispatch")
    assert "reference" not in json.loads(fake.requests[-1].content)

    ok = client.verifications.check(created.verification_id, "K7MQ2X")
    assert ok.verified and ok.customer_ref == BOB and ok.attempts_left is None
    assert ok.consent is not None and ok.consent.scope == "order"
    assert ok.consent.expires_at == datetime(2026, 12, 6, 12, 4, 0, 123456, tzinfo=timezone.utc)
    wrong = client.verifications.check(created.verification_id, "AAAAAA")
    assert not wrong.verified and wrong.attempts_left == 4 and wrong.customer_ref is None


def test_consents_get(make_client: Callable[..., Client]) -> None:
    client = make_client()
    active = client.consents.get(BOB)
    assert active.active and active.scope == "30_days" and active.expires_at is not None
    inactive = client.consents.get("cr_unknown")
    assert not inactive.active and inactive.purpose is None and inactive.expires_at is None


# ------------------------------------------------------------------------------------- keys


def test_keys_register_get_rotate(
    make_client: Callable[..., Client], fake: FakeAPI, messaging_key: MessagingKey
) -> None:
    client = make_client()
    assert client.keys.get().current is None
    first = client.keys.register()
    assert first.key_version == 1 and first.ka_key_id == messaging_key.ka_key_id
    body = json.loads(fake.requests[-1].content)
    assert set(body) == {"ka_public_key", "sig_public_key", "proof"}
    msg = registration_proof_message(BUSINESS_ID, b64decode(body["ka_public_key"]), b64decode(body["sig_public_key"]))
    assert verify_raw(public_from_x963(b64decode(body["sig_public_key"])), b64decode(body["proof"]), msg)
    again = client.keys.register()  # same keys → 200 unchanged
    assert again.key_version == 1

    new_key = MessagingKey.generate()
    rotated = client.keys.rotate(new_key)
    assert rotated.key_version == 2
    assert client.messaging_key == new_key
    assert client.previous_keys == (messaging_key,)
    listing = client.keys.get()
    assert listing.current is not None and listing.current.key_version == 2
    assert [k.key_version for k in listing.retired] == [1]
    assert listing.retired[0].retired_at is not None


def test_register_needs_business_id_and_key(make_client: Callable[..., Client]) -> None:
    with pytest.raises(errors.ConfigurationError):
        make_client(business_id=None).keys.register()
    with pytest.raises(errors.MessagingKeyRequired):
        make_client(messaging_private_key=None).keys.register()


def test_invalid_messaging_key_error(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client(business_id="biz_another")  # the proof is for the wrong business
    with pytest.raises(errors.InvalidMessagingKey) as err:
        client.keys.register()
    assert err.value.status == 422 and err.value.error_code == "invalid_messaging_key"


def test_recipient_key(client: Client) -> None:
    key = client.keys.recipient(BOB)
    assert key.key_version == User("bob").key_version
    with pytest.raises(errors.NoConsent):
        client.keys.recipient("cr_nobody")


# ------------------------------------------------------------------------------------- messages


def test_send_seals_for_the_user(client: Client, fake: FakeAPI) -> None:
    sent = client.messages.send(BOB, "New order #A1042 confirmed: 2 items, collect by 5 pm. Reply OK to accept.")
    assert sent.status == "accepted" and sent.message_id.startswith("msg_")
    opened = fake.opened[-1]
    assert opened.text.startswith("New order #A1042")
    assert opened.customer_ref == BOB and opened.business_id == BUSINESS_ID and opened.in_reply_to is None
    assert sent.envelope_id == opened.message_id.hex()
    body = json.loads(fake.requests[-1].content)
    assert body["recipient_key_version"] == 1 and body["business_key_version"] == 1
    import uuid

    assert uuid.UUID(body["client_message_id"]).version == 4
    assert sent.client_message_id == body["client_message_id"]
    status = client.messages.get(sent.message_id)
    assert status.message_id == sent.message_id and status.delivered_at is None
    assert status.customer_ref == BOB


def test_send_with_in_reply_to_and_client_id(client: Client, fake: FakeAPI) -> None:
    reply_to = bytes(range(16))
    client.messages.send(BOB, "Thanks!", client_message_id="order-A1042", in_reply_to=reply_to.hex())
    assert fake.opened[-1].in_reply_to == reply_to
    assert json.loads(fake.requests[-1].content)["client_message_id"] == "order-A1042"
    client.messages.send(BOB, "Again", in_reply_to=reply_to)
    assert fake.opened[-1].in_reply_to == reply_to


def test_send_validates_before_any_request(client: Client, fake: FakeAPI) -> None:
    before = len(fake.requests)
    with pytest.raises(errors.TextTooLong):
        client.messages.send(BOB, "a" * 1001)
    with pytest.raises(ValueError):
        client.messages.send(BOB, "🌊" * 1001)
    with pytest.raises(errors.InvalidText):
        client.messages.send(BOB, "")
    with pytest.raises(errors.InvalidText):
        client.messages.send(BOB, "evil ‮ txt")
    with pytest.raises(ValueError):
        client.messages.send(BOB, "ok", client_message_id="bad id!")
    with pytest.raises(ValueError):
        client.messages.send(BOB, "ok", in_reply_to="xyz")
    assert len(fake.requests) == before
    client.messages.send(BOB, "é" * 1000)  # exactly 1,000 characters is fine


def test_send_needs_messaging_key(make_client: Callable[..., Client]) -> None:
    with pytest.raises(errors.MessagingKeyRequired):
        make_client(messaging_private_key=None).messages.send(BOB, "hi")
    with pytest.raises(errors.ConfigurationError):
        make_client(business_id=None).messages.send(BOB, "hi")


def test_send_without_registered_key(make_client: Callable[..., Client]) -> None:
    with pytest.raises(errors.MessagingKeyMissing):
        make_client().messages.send(BOB, "hi")


def test_send_with_unregistered_key(client: Client, make_client: Callable[..., Client]) -> None:
    other = make_client(messaging_private_key=MessagingKey.generate())
    with pytest.raises(errors.MessagingKeyMismatch):
        other.messages.send(BOB, "hi")


def test_recipient_key_cached(client: Client, fake: FakeAPI) -> None:
    client.messages.send(BOB, "one")
    client.messages.send(BOB, "two")
    key_fetches = [r for r in fake.requests if r.url.path.endswith("/messaging-key")]
    keys_fetches = [r for r in fake.requests if r.url.path == "/v1/messaging/keys"]
    assert len(key_fetches) == 1 and len(keys_fetches) == 1


def test_recipient_key_cache_expires(monkeypatch: pytest.MonkeyPatch, client: Client, fake: FakeAPI) -> None:
    clock = [1000.0]
    monkeypatch.setattr("sekro.messages.time.monotonic", lambda: clock[0])
    client.messages.send(BOB, "one")
    clock[0] += 599
    client.messages.send(BOB, "two")
    clock[0] += 2
    client.messages.send(BOB, "three")
    assert len([r for r in fake.requests if r.url.path.endswith("/messaging-key")]) == 2


def test_recipient_key_changed_reseals_once(client: Client, fake: FakeAPI) -> None:
    client.messages.send(BOB, "first")  # caches bob's key v1
    fake.users[BOB] = User("bob", key_version=2)  # bob reset his keys
    sent = client.messages.send(BOB, "after the reset", client_message_id="cm-1")
    posts = [json.loads(r.content) for r in fake.requests if r.url.path == "/v1/messages"]
    assert [p["recipient_key_version"] for p in posts[-2:]] == [1, 2]
    assert posts[-1]["client_message_id"] == posts[-2]["client_message_id"] == "cm-1"
    assert posts[-1]["envelope"] != posts[-2]["envelope"]
    assert fake.opened[-1].text == "after the reset" and sent.client_message_id == "cm-1"


def test_recipient_key_changed_twice_raises(client: Client, fake: FakeAPI) -> None:
    changed = error_response(409, "recipient_key_changed", "Recipient key changed")
    fake.inject["POST /v1/messages"] = [changed, changed]
    with pytest.raises(errors.RecipientKeyChanged):
        client.messages.send(BOB, "hi")
    assert len([r for r in fake.requests if r.url.path == "/v1/messages"]) == 2


def test_business_key_changed_forgets_the_cached_version(client: Client, fake: FakeAPI) -> None:
    client.messages.send(BOB, "one")
    fake.inject["POST /v1/messages"] = [error_response(409, "business_key_changed", "Business key changed")]
    with pytest.raises(errors.BusinessKeyChanged):
        client.messages.send(BOB, "two")
    client.messages.send(BOB, "three")  # refetches the business key list
    assert len([r for r in fake.requests if r.url.path == "/v1/messaging/keys"]) == 2


def test_idempotent_send(client: Client, fake: FakeAPI) -> None:
    """A 5xx after the server stored the message: the retry resends the same envelope and gets the first answer."""
    original = fake.h_POST__v1_messages
    calls = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        response = original(request)
        return error_response(502, "bad_gateway", "Bad gateway") if calls["n"] == 1 else response

    fake.inject["POST /v1/messages"] = [flaky, flaky]
    sent = client.messages.send(BOB, "once", client_message_id="cm-idem")
    posts = [r for r in fake.requests if r.url.path == "/v1/messages"]
    assert len(posts) == 2 and posts[0].content == posts[1].content
    assert len(fake.messages) == 1 and sent.message_id in fake.messages


def test_idempotency_conflict(client: Client, fake: FakeAPI) -> None:
    client.messages.send(BOB, "one", client_message_id="cm-x")
    with pytest.raises(errors.IdempotencyConflict):
        client.messages.send(BOB, "different text", client_message_id="cm-x")


# ------------------------------------------------------------------------------------- errors

ALL_CODES: list[tuple[str, int, type[APIError]]] = [
    ("invalid_api_key", 401, errors.InvalidApiKey),
    ("business_suspended", 403, errors.BusinessSuspended),
    ("rate_limited", 429, errors.RateLimited),
    ("validation_error", 422, errors.ValidationError),
    ("purpose_not_approved", 422, errors.PurposeNotApproved),
    ("no_consent", 403, errors.NoConsent),
    ("purpose_not_messaging", 403, errors.PurposeNotMessaging),
    ("recipient_app_outdated", 409, errors.RecipientAppOutdated),
    ("recipient_key_changed", 409, errors.RecipientKeyChanged),
    ("business_key_changed", 409, errors.BusinessKeyChanged),
    ("messaging_not_enabled", 403, errors.MessagingNotEnabled),
    ("messaging_paused", 403, errors.MessagingPaused),
    ("messaging_key_missing", 409, errors.MessagingKeyMissing),
    ("idempotency_conflict", 409, errors.IdempotencyConflict),
    ("idempotency_in_progress", 409, errors.IdempotencyInProgress),
    ("invalid_envelope", 422, errors.InvalidEnvelope),
    ("invalid_messaging_key", 422, errors.InvalidMessagingKey),
    ("upstream_unavailable", 503, errors.UpstreamUnavailable),
    ("something_new", 418, APIError),
]


@pytest.mark.parametrize(("code", "status", "cls"), ALL_CODES)
def test_error_codes(
    code: str, status: int, cls: type[APIError], make_client: Callable[..., Client], fake: FakeAPI
) -> None:
    client = make_client(max_retries=0)
    details = {"scope": "recipient"} if code == "rate_limited" else [{"field": "x", "message": "bad"}]
    fake.inject["GET /v1/customers/{ref}/consent"] = [
        error_response(status, code, "Readable message", details, {"X-Request-ID": "req_1", "Retry-After": "7"})
    ]
    with pytest.raises(cls) as err:
        client.consents.get(BOB)
    e = err.value
    assert type(e) is cls and isinstance(e, APIError) and isinstance(e, errors.SekroError)
    assert (e.status, e.error_code, e.message, e.details, e.request_id) == (
        status,
        code,
        "Readable message",
        details,
        "req_1",
    )
    if cls is errors.RateLimited:
        assert isinstance(e, errors.RateLimited) and e.retry_after == 7


@pytest.mark.parametrize(
    ("route", "call"),
    [
        ("POST /v1/messages", lambda c: c.messages.send(BOB, "hi")),
        ("GET /v1/customers/{ref}/messaging-key", lambda c: c.keys.recipient(BOB)),
        ("GET /v1/messaging/keys", lambda c: c.keys.get()),
        ("POST /v1/messaging/keys", lambda c: c.keys.register()),
        ("GET /v1/messages/inbox", lambda c: c.inbox.poll()),
        ("GET /v1/messages/{id}", lambda c: c.messages.get("msg_1")),
        ("POST /v1/verifications", lambda c: c.verifications.create("maya", "delivery")),
        ("POST /v1/verifications/{id}/check", lambda c: c.verifications.check("vf_1", "AAAAAA")),
        ("GET /v1/customers/{ref}/consent", lambda c: c.consents.get(BOB)),
    ],
)
@pytest.mark.parametrize(
    ("status", "code", "cls"),
    [
        (403, "messaging_not_enabled", errors.MessagingNotEnabled),
        (403, "messaging_paused", errors.MessagingPaused),
        (401, "invalid_api_key", errors.InvalidApiKey),
        (403, "business_suspended", errors.BusinessSuspended),
    ],
)
def test_every_route_maps_errors(
    route: str,
    call: Callable[[Client], Any],
    status: int,
    code: str,
    cls: type[APIError],
    client: Client,
    fake: FakeAPI,
) -> None:
    fake.inject[route] = [error_response(status, code)]
    with pytest.raises(cls):
        call(client)


@pytest.mark.parametrize(
    ("code", "status", "cls"),
    [
        ("no_consent", 403, errors.NoConsent),
        ("purpose_not_messaging", 403, errors.PurposeNotMessaging),
        ("recipient_app_outdated", 409, errors.RecipientAppOutdated),
        ("messaging_key_missing", 409, errors.MessagingKeyMissing),
        ("invalid_envelope", 422, errors.InvalidEnvelope),
    ],
)
def test_send_errors(code: str, status: int, cls: type[APIError], client: Client, fake: FakeAPI) -> None:
    fake.inject["POST /v1/messages"] = [error_response(status, code)]
    with pytest.raises(cls):
        client.messages.send(BOB, "hi")


def test_non_envelope_error_and_bad_success(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client(max_retries=0)
    fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.Response(500, text="<html>oops</html>")]
    with pytest.raises(APIError) as err:
        client.consents.get(BOB)
    assert err.value.status == 500 and err.value.error_code == "http_error"
    fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.Response(200, json={"weird": True})]
    with pytest.raises(APIError) as err2:
        client.consents.get(BOB)
    assert err2.value.error_code == "invalid_response"


# ------------------------------------------------------------------------------------- retries


def test_retry_5xx_with_full_jitter(make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]) -> None:
    client = make_client()
    fake.inject["GET /v1/customers/{ref}/consent"] = [error_response(503, "upstream_unavailable")] * 3
    assert client.consents.get(BOB).active
    assert len(sleeps) == 3
    for attempt, delay in enumerate(sleeps):
        assert 0 <= delay <= 0.5 * 2**attempt


def test_retry_gives_up_after_max_retries(
    make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]
) -> None:
    client = make_client(max_retries=2)
    fake.inject["GET /v1/customers/{ref}/consent"] = [error_response(503, "upstream_unavailable")] * 5
    with pytest.raises(errors.UpstreamUnavailable):
        client.consents.get(BOB)
    assert len(sleeps) == 2
    assert len([r for r in fake.requests if r.url.path.endswith("/consent")]) == 3


def test_retry_after_honoured(make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]) -> None:
    client = make_client()
    fake.inject["GET /v1/customers/{ref}/consent"] = [
        error_response(429, "rate_limited", headers={"Retry-After": "12"}),
        error_response(429, "rate_limited"),
    ]
    assert client.consents.get(BOB).active
    assert sleeps[0] == 12 and 0 <= sleeps[1] <= 1.0


def test_retry_after_over_60_raises(make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]) -> None:
    client = make_client()
    fake.inject["GET /v1/customers/{ref}/consent"] = [
        error_response(429, "rate_limited", headers={"Retry-After": "61"})
    ]
    with pytest.raises(errors.RateLimited) as err:
        client.consents.get(BOB)
    assert err.value.retry_after == 61 and sleeps == []


def test_connection_errors_retried_for_safe_calls(
    make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]
) -> None:
    client = make_client()
    fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.ReadTimeout("timed out"), httpx.ConnectError("refused")]
    assert client.consents.get(BOB).active and len(sleeps) == 2
    fake.inject["GET /v1/customers/{ref}/consent"] = [httpx.ReadError("reset")] * 4
    with pytest.raises(errors.TransportError) as err:
        client.consents.get(BOB)
    assert "ReadError" in str(err.value) and "{customer_ref}" in str(err.value) and BOB not in str(err.value)


def test_verification_create_retry_rules(
    make_client: Callable[..., Client], fake: FakeAPI, sleeps: list[float]
) -> None:
    client = make_client()
    route = "POST /v1/verifications"
    # 5xx: never retried (the user could be asked twice).
    fake.inject[route] = [error_response(503, "upstream_unavailable")]
    with pytest.raises(errors.UpstreamUnavailable):
        client.verifications.create("maya", "delivery")
    # A read timeout after sending: never retried.
    fake.inject[route] = [httpx.ReadTimeout("timed out")]
    with pytest.raises(errors.TransportError) as err:
        client.verifications.create("maya", "delivery")
    assert not err.value.before_send
    assert sleeps == []
    # 429 and a connection error before sending: retried.
    fake.inject[route] = [error_response(429, "rate_limited", headers={"Retry-After": "1"}), httpx.ConnectError("x")]
    assert client.verifications.create("maya", "delivery").verification_id
    assert len(sleeps) == 2
    posts = [r for r in fake.requests if r.url.path == "/v1/verifications"]
    assert len(posts) == 5


def test_send_retries_on_429_and_5xx(client: Client, fake: FakeAPI, sleeps: list[float]) -> None:
    fake.inject["POST /v1/messages"] = [
        error_response(429, "rate_limited", details={"scope": "recipient"}, headers={"Retry-After": "2"}),
        error_response(503, "upstream_unavailable"),
    ]
    sent = client.messages.send(BOB, "hi", client_message_id="cm-r")
    posts = [r for r in fake.requests if r.url.path == "/v1/messages"]
    assert len(posts) == 3 and len({p.content for p in posts}) == 1  # the same envelope each time
    assert sent.client_message_id == "cm-r" and sleeps[0] == 2


def test_no_redirects_followed(make_client: Callable[..., Client], fake: FakeAPI) -> None:
    client = make_client(max_retries=0)
    fake.inject["GET /v1/customers/{ref}/consent"] = [
        httpx.Response(302, headers={"Location": "https://elsewhere.example/"})
    ]
    with pytest.raises(APIError):
        client.consents.get(BOB)
    assert all(r.url.host == "sekro-business.bhtapp.com" for r in fake.requests)


def test_key_id_helpers_are_consistent(messaging_key: MessagingKey) -> None:
    assert key_id_bytes(messaging_key.ka_public_x963).hex() == messaging_key.ka_key_id
