"""Templates (sekro 0.3.0, API 1.0.13): client.templates (digest check, cache), values → canonical forms and refusals,
send_template (sealing, digest, reseal, superseded retry, text fallback), Template.render, ButtonPressed."""

from __future__ import annotations

import json
import logging
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import httpx
import pytest

from sekro import (
    Amount,
    ButtonPressed,
    Client,
    ConfigurationError,
    MessageDecryptionError,
    MessageReceived,
    MessagingKey,
    RecipientAppOutdated,
    Template,
    TemplateIntegrityError,
    TemplateNotFound,
    TemplateNotSendable,
    TemplateValueError,
    TextTooLong,
    UndecryptableMessage,
    webhooks,
)
from sekro.crypto import send_digest_key, send_digest_template, template_digest
from sekro.crypto._ec import b64encode
from sekro.crypto.template import encode_template_section

from .conftest import BUSINESS_ID, TEMPLATE_ID, FakeAPI, User, error_response, order_ready, ref_of

BOB = ref_of("bob")
SECRET = "skwh_" + "T" * 43
READY_AT = datetime(2026, 12, 20, 17, 0, tzinfo=timezone.utc)
VALUES: dict[str, Any] = {
    "customer": "Ana",
    "order": "A1042",
    "total": Amount("24.50", "EUR"),
    "ready_at": READY_AT,
    "track": "A1042",
}


@pytest.fixture
def shop(fake: FakeAPI) -> FakeAPI:
    fake.add_template(order_ready())
    return fake


def posts(fake: FakeAPI) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in fake.requests if r.url.path == "/v1/messages"]


def deliver(client: Client, event: dict[str, Any]) -> Any:
    body = json.dumps(event).encode()
    headers = {"Sekro-Signature": webhooks.signature_header(SECRET, int(time.time()), body)}
    return client.webhooks.parse(headers, body, SECRET)


# ------------------------------------------------------------------------------------------- client.templates


def test_get_checks_the_digest_and_caches(client: Client, shop: FakeAPI) -> None:
    tpl = client.templates.get("order_ready")
    assert tpl.template_id == TEMPLATE_ID and tpl.version == 1 and tpl.name == "order_ready"
    assert tpl.template_digest == template_digest(order_ready()).hex()
    assert tpl.link_domains == ("shop.example.com",) and tpl.status == "approved"
    assert [p.name for p in tpl.placeholders] == ["customer", "order", "total", "ready_at", "track"]
    assert tpl.quick_reply_ids() == {"confirm", "change_time"}
    assert tpl.languages == ("en-US", "es-ES")
    assert client.templates.get("order_ready") is tpl  # current: cached 60 s
    assert client.templates.get(TEMPLATE_ID, version=1) is tpl  # by version: cached
    assert len([r for r in shop.requests if r.url.path.startswith("/v1/templates/")]) == 1
    client.templates.get("order_ready", refresh=True)
    assert len([r for r in shop.requests if r.url.path.startswith("/v1/templates/")]) == 2


def test_get_refuses_a_definition_that_does_not_match_its_digest(client: Client, shop: FakeAPI) -> None:
    good = shop.h_GET__v1_templates_id

    def tampered(request: Any) -> Any:
        response = good(request)
        payload = json.loads(response.content)
        payload["data"]["definition"]["localizations"]["en-US"]["body"] = (
            "Pay {{total}} at evil.example now, {{customer}}"
        )
        response._content = json.dumps(payload).encode()
        return response

    shop.inject["GET /v1/templates/{id}"] = [tampered]
    with pytest.raises(TemplateIntegrityError):
        client.templates.get("order_ready")


def test_get_refuses_another_template_or_business(client: Client, shop: FakeAPI) -> None:
    shop.add_template(order_ready(2))
    other = order_ready(business_id="biz_SomeoneElse0001", template_id="tpl_Other0000001")
    shop.add_template(other)
    with pytest.raises(TemplateIntegrityError):
        client.templates.get("tpl_Other0000001")
    version_1 = httpx.Request("GET", "https://x/v1/templates/order_ready?version=1")
    shop.inject["GET /v1/templates/{id}"] = [shop.h_GET__v1_templates_id(version_1)]
    with pytest.raises(TemplateIntegrityError):  # asked for version 2, got 1
        client.templates.get("order_ready", version=2)


def test_get_unknown_and_list(client: Client, shop: FakeAPI) -> None:
    with pytest.raises(TemplateNotFound):
        client.templates.get("nope")
    with pytest.raises(TemplateNotFound):
        client.templates.get(TEMPLATE_ID, version=9)
    (summary,) = client.templates.list()
    assert summary.template_id == TEMPLATE_ID and summary.current_version == 1
    assert summary.languages == ("en-US", "es-ES") and summary.retired_at is None
    shop.templates[TEMPLATE_ID]["retired_at"] = "2026-12-13T10:00:00Z"
    assert client.templates.list() == ()
    assert client.templates.list(status="all")[0].retired_at is not None
    with pytest.raises(ValueError):
        client.templates.list(status="draft")  # type: ignore[arg-type]


# ------------------------------------------------------------------------------------------- values


def test_values_to_canonical_forms(client: Client, shop: FakeAPI) -> None:
    tpl = client.templates.get("order_ready")
    values = {v.name: v.value for v in tpl.canonical_values(VALUES)}
    assert values == {
        "customer": "Ana",
        "order": "A1042",
        "total": "24.50 EUR",
        "ready_at": "2026-12-20T17:00:00Z",
        "track": "A1042",
    }
    plus_one = datetime(2026, 12, 20, 18, 0, 0, 999, tzinfo=timezone(timedelta(hours=1)))
    more = {**VALUES, "total": Amount(Decimal("24.5"), "eur"), "ready_at": plus_one}
    values = {v.name: v.value for v in tpl.canonical_values(more)}
    assert values["total"] == "24.50 EUR" and values["ready_at"] == "2026-12-20T18:00:00+01:00"
    assert {v.name: v.value for v in tpl.canonical_values({**VALUES, "total": Amount(1500, "JPY")})}[
        "total"
    ] == "1500 JPY"
    assert {v.name: v.value for v in tpl.canonical_values({**VALUES, "total": "7.125 KWD"})}["total"] == "7.125 KWD"
    assert [v.name for v in tpl.canonical_values(VALUES)] == sorted(VALUES)


@pytest.mark.parametrize(
    ("change", "name", "reason"),
    [
        ({"customer": None}, "customer", "wrong_type"),
        ({"customer": ""}, "customer", "missing"),
        ({"customer": "A" * 61}, "customer", "too_long"),
        ({"customer": "Ana\nSmith"}, "customer", "newline"),
        ({"customer": "Ana‮Smith"}, "customer", "bidi_control"),
        ({"customer": "Ana\x07"}, "customer", "control_character"),
        ({"customer": "see evil.com"}, "customer", "link_not_allowed"),
        ({"customer": "https://evil.example/x"}, "customer", "link_not_allowed"),
        ({"customer": "http://shop.example.com/x"}, "customer", "link_not_allowed"),
        ({"customer": "www.shop.example.com"}, "customer", "link_not_allowed"),
        ({"order": "A 1042"}, "order", "invalid_value"),
        ({"order": "a.pdf.com"}, "order", "link_not_allowed"),
        ({"total": Amount("24.505", "EUR")}, "total", "too_many_decimals"),
        ({"total": Amount("1500.5", "JPY")}, "total", "too_many_decimals"),
        ({"total": Amount(24.5, "EUR")}, "total", "wrong_type"),  # type: ignore[arg-type]
        ({"total": Amount("24.50", "EURO")}, "total", "invalid_value"),
        ({"total": 24}, "total", "wrong_type"),
        ({"total": "24.50EUR"}, "total", "invalid_value"),
        ({"ready_at": datetime(2026, 12, 20, 17, 0)}, "ready_at", "naive_datetime"),
        ({"ready_at": date(2026, 12, 20)}, "ready_at", "wrong_type"),
        ({"ready_at": "2026-12-20T17:00:00.5Z"}, "ready_at", "invalid_value"),
        ({"track": "A1042@evil.com"}, "track", "invalid_value"),
        ({"track": 1042}, "track", "wrong_type"),
    ],
)
def test_value_refusals(client: Client, shop: FakeAPI, change: dict[str, Any], name: str, reason: str) -> None:
    tpl = client.templates.get("order_ready")
    with pytest.raises(TemplateValueError) as err:
        tpl.canonical_values({**VALUES, **change})
    assert (err.value.name, err.value.reason) == (name, reason)
    assert "evil" not in str(err.value) and "Ana" not in str(err.value)  # never the value


def test_missing_extra_and_approved_links(client: Client, shop: FakeAPI) -> None:
    tpl = client.templates.get("order_ready")
    with pytest.raises(TemplateValueError) as err:
        tpl.canonical_values({k: v for k, v in VALUES.items() if k != "track"})
    assert (err.value.name, err.value.reason) == ("track", "missing")
    with pytest.raises(TemplateValueError) as err:
        tpl.canonical_values({**VALUES, "note": "x"})
    assert (err.value.name, err.value.reason) == ("note", "unexpected")
    ok = tpl.canonical_values({**VALUES, "customer": "Ana (https://help.shop.example.com/a)"})
    assert ok[0].value.startswith("Ana (https://")


def test_number_date_and_url_button_rules(client: Client, fake: FakeAPI) -> None:
    definition = order_ready(
        placeholders=[
            {"name": "count", "type": "number"},
            {"name": "day", "type": "date"},
            {"name": "path", "type": "url_suffix"},
        ],
        buttons=[{"id": "open", "type": "url", "url": "https://shop.example.com{{path}}"}],
        localizations={"en-GB": {"body": "You have {{count}} parcels arriving on {{day}}.", "buttons": ["Open"]}},
        default_language="en-GB",
    )
    fake.add_template(definition)
    tpl = client.templates.get("order_ready")
    good: dict[str, Any] = {"count": 1234567, "day": date(2026, 12, 20), "path": "/orders/A1042"}
    assert [v.value for v in tpl.canonical_values(good)] == ["1234567", "2026-12-20", "/orders/A1042"]
    assert tpl.canonical_values({**good, "count": Decimal("-12.500000")})[0].value == "-12.500000"
    cases: list[tuple[dict[str, Any], str]] = [
        ({"count": Decimal("1.0000001")}, "too_many_decimals"),
        ({"count": True}, "wrong_type"),
        ({"count": 1.5}, "wrong_type"),
        ({"count": 10**15}, "invalid_value"),
        ({"count": Decimal("NaN")}, "invalid_value"),
        ({"day": datetime(2026, 12, 20, tzinfo=timezone.utc)}, "wrong_type"),
        ({"day": "2026-02-30"}, "invalid_value"),
        ({"path": ".evil.com/x"}, "url_not_allowed"),  # https://shop.example.com.evil.com/x
    ]
    for bad, reason in cases:
        with pytest.raises(TemplateValueError) as err:
            tpl.canonical_values({**good, **bad})
        assert err.value.reason == reason, bad
    assert (
        tpl.render(good)
        == "You have 1,234,567 parcels arriving on 20 Dec 2026.\n\nOpen: https://shop.example.com/orders/A1042"
    )


def test_render_languages_and_fallback_order(client: Client, shop: FakeAPI) -> None:
    tpl = client.templates.get("order_ready")
    assert tpl.render(VALUES) == (
        "Order A1042 is ready\n\nHi Ana, your order (24.50 EUR) is ready for collection from Dec 20, 2026, 5:00 PM UTC."
        "\n\nExample Shop\n\nReply with: I'll collect it / Change time\nTrack order: https://shop.example.com/orders/A1042"
    )
    es = tpl.render({**VALUES, "total": Amount("1234.5", "EUR")}, "es-419", include_buttons=False)  # → es-ES
    assert es == (
        "Tu pedido A1042 está listo\n\nHola, Ana: tu pedido (1234,50 EUR) se puede recoger desde el "
        "20 dic 2026, 17:00 UTC.\n\nExample Shop"
    )
    london = timezone(timedelta(hours=0), "GMT")
    assert "Dec 20, 2026, 5:00 PM GMT" in tpl.render(VALUES, "fr-FR", tz=london)
    assert tpl.pick_language("en-GB") == "en-US" and tpl.pick_language("es-ES") == "es-ES"


# ------------------------------------------------------------------------------------------- send_template


def test_send_template_seals_a_v2_body(client: Client, shop: FakeAPI, messaging_key: MessagingKey) -> None:
    sent = client.messages.send_template(BOB, "order_ready", VALUES, client_message_id="ready-A1042")
    assert sent.template_id == TEMPLATE_ID and sent.template_version == 1 and not sent.fallback_used
    body = posts(shop)[-1]
    assert body["template"] == {"template_id": TEMPLATE_ID, "version": 1}
    opened = shop.opened[-1]
    assert opened.kind == 2 and opened.text == "" and opened.template.template_id == TEMPLATE_ID
    assert {v.name: v.value for v in opened.template.values}["total"] == "24.50 EUR"
    assert opened.message_id.hex() == sent.envelope_id
    section = encode_template_section(TEMPLATE_ID, 1, template_digest(order_ready()), opened.template.values)
    key = send_digest_key(messaging_key._sig_private, BUSINESS_ID)
    assert body["content_digest"] == send_digest_template(key, "ready-A1042", BOB, None, section)
    again = client.messages.send_template(BOB, "order_ready", VALUES, client_message_id="ready-A1042")
    assert again.message_id == sent.message_id  # a re-sealed retry answers the first result


def test_send_template_refuses_before_any_request(client: Client, shop: FakeAPI) -> None:
    client.templates.get("order_ready")
    count = len(shop.requests)
    with pytest.raises(TemplateValueError):
        client.messages.send_template(BOB, "order_ready", {**VALUES, "customer": "visit evil.com"})
    with pytest.raises(ValueError):
        client.messages.send_template(BOB, "order_ready", VALUES, fallback="email")  # type: ignore[arg-type]
    assert len(shop.requests) == count


def test_send_template_errors(client: Client, shop: FakeAPI) -> None:
    tpl = client.templates.get("order_ready")
    shop.templates[TEMPLATE_ID]["retired_at"] = "2026-12-13T10:00:00Z"
    with pytest.raises(TemplateNotSendable) as err:
        client.messages.send_template(BOB, tpl, VALUES)
    assert err.value.reason == "retired"
    shop.inject["POST /v1/messages"] = [error_response(409, "template_retired", "Retired")]
    with pytest.raises(TemplateNotSendable) as err:
        client.messages.send_template(BOB, tpl, VALUES)
    assert err.value.reason == "retired"
    shop.inject["POST /v1/messages"] = [error_response(404, "template_not_found", "Not found")]
    with pytest.raises(TemplateNotFound):
        client.messages.send_template(BOB, tpl, VALUES)


def test_recipient_key_changed_reseals_once(client: Client, shop: FakeAPI) -> None:
    client.keys.recipient(BOB)
    client.messages.send_template(BOB, "order_ready", VALUES)
    shop.users[BOB].key_version = 2
    sent = client.messages.send_template(BOB, "order_ready", VALUES, client_message_id="after-reset")
    a, b = posts(shop)[-2:]
    assert a["client_message_id"] == b["client_message_id"] == "after-reset"
    assert a["recipient_key_version"] == 1 and b["recipient_key_version"] == 2 and sent.template_version == 1


def test_superseded_retries_once_with_the_current_version(client: Client, shop: FakeAPI) -> None:
    old = client.templates.get("order_ready")
    shop.add_template(order_ready(2))
    shop.expire_grace(TEMPLATE_ID, 1)
    sent = client.messages.send_template(BOB, old, VALUES, client_message_id="ready-2")
    assert sent.template_version == 2
    a, b = posts(shop)[-2:]
    assert a["template"]["version"] == 1 and b["template"]["version"] == 2
    assert a["content_digest"] != b["content_digest"]


def test_superseded_with_other_placeholders_raises(client: Client, shop: FakeAPI) -> None:
    old = client.templates.get("order_ready")
    changed = order_ready(2)
    changed["placeholders"] = [p for p in changed["placeholders"] if p["name"] != "customer"]
    for loc in changed["localizations"].values():
        loc["body"] = loc["body"].replace("{{customer}}", "there")
    shop.add_template(changed)
    shop.expire_grace(TEMPLATE_ID, 1)
    with pytest.raises(TemplateNotSendable) as err:
        client.messages.send_template(BOB, old, VALUES)
    assert err.value.reason == "superseded"


def test_superseded_within_grace_is_sent(client: Client, shop: FakeAPI) -> None:
    old = client.templates.get("order_ready")
    shop.add_template(order_ready(2))
    assert client.messages.send_template(BOB, old, VALUES).template_version == 1


def test_old_apps_and_the_text_fallback(client: Client, shop: FakeAPI) -> None:
    shop.old_apps.add(BOB)
    with pytest.raises(RecipientAppOutdated) as err:
        client.messages.send_template(BOB, "order_ready", VALUES)
    assert err.value.reason == "templates_unsupported"
    sent = client.messages.send_template(BOB, "order_ready", VALUES, client_message_id="ready-x", fallback="text")
    assert sent.fallback_used and sent.template_id is None
    opened = shop.opened[-1]
    assert opened.kind == 1 and opened.text.startswith("Order A1042 is ready\n\nHi Ana")
    assert "Reply with: I'll collect it / Change time" in opened.text
    assert posts(shop)[-1]["client_message_id"] == "ready-x" and "template" not in posts(shop)[-1]
    es = client.messages.send_template(BOB, "order_ready", VALUES, fallback="text", fallback_language="es-ES")
    assert es.fallback_used and shop.opened[-1].text.startswith("Tu pedido A1042")
    shop.inject["POST /v1/messages"] = [error_response(409, "recipient_app_outdated", "Outdated")]
    with pytest.raises(RecipientAppOutdated) as err:  # no key for this consent: no fallback
        client.messages.send_template(BOB, "order_ready", VALUES, fallback="text")
    assert err.value.reason is None


def test_fallback_text_is_still_capped(client: Client, fake: FakeAPI) -> None:
    long_body = "Your parcel {{note}} is on its way. " + "Thanks for shopping with us. " * 34
    fake.add_template(order_ready(placeholders=[{"name": "note", "type": "text"}], buttons=[],
                                  localizations={"en-US": {"body": long_body, "buttons": []}}))  # fmt: skip
    fake.old_apps.add(BOB)
    with pytest.raises(TextTooLong):
        client.messages.send_template(BOB, "order_ready", {"note": "A1042"}, fallback="text")


def test_no_values_or_ref_in_logs(client: Client, shop: FakeAPI, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        client.messages.send_template(BOB, "order_ready", VALUES)
        shop.old_apps.add(BOB)
        client.messages.send_template(BOB, "order_ready", VALUES, fallback="text")
    for needle in ("Ana", "24.50", BOB):
        assert needle not in caplog.text
    assert "GET /v1/templates/{template} 200" in caplog.text


# ------------------------------------------------------------------------------------------- ButtonPressed


def _template_message(client: Client, shop: FakeAPI) -> Any:
    client.messages.send_template(BOB, "order_ready", VALUES)
    return shop.opened[-1]


def test_button_pressed(client: Client, shop: FakeAPI, messaging_key: MessagingKey) -> None:
    message = _template_message(client, shop)
    event = shop.button_event(User("bob"), messaging_key, 1, message, "confirm")
    parsed = deliver(client, event)
    assert isinstance(parsed, ButtonPressed)
    assert parsed.button_id == "confirm" and parsed.template_id == TEMPLATE_ID and parsed.template_version == 1
    assert parsed.in_reply_to == message.message_id.hex() and parsed.customer_ref == BOB
    assert "confirm" in repr(parsed) and BOB not in repr(parsed)
    client.messages.send(BOB, "See you at 5.", in_reply_to=parsed)  # answer it


@pytest.mark.parametrize(
    ("button", "kwargs"),
    [
        ("track", {}),  # a URL button, not a quick reply
        ("cancel", {}),  # not in that version
        ("confirm", {"version": 7}),  # no such version
        ("confirm", {"template_id": "tpl_NotOurs000001"}),
    ],
)
def test_button_pressed_refused(
    client: Client, shop: FakeAPI, messaging_key: MessagingKey, button: str, kwargs: dict[str, Any]
) -> None:
    message = _template_message(client, shop)
    event = shop.button_event(User("bob"), messaging_key, 1, message, button, **kwargs)
    with pytest.raises(MessageDecryptionError) as err:
        deliver(client, event)
    assert err.value.reason == "malformed" and err.value.event_id == "evt_b1"


def test_kinds_in_the_wrong_event(client: Client, shop: FakeAPI, messaging_key: MessagingKey) -> None:
    message = _template_message(client, shop)
    event = shop.button_event(User("bob"), messaging_key, 1, message, "confirm")
    event["type"] = "message.received"  # a button reply delivered as a text reply
    with pytest.raises(MessageDecryptionError) as err:
        deliver(client, event)
    assert err.value.reason == "malformed"
    reply = User("bob").reply(messaging_key, 1, "OK")  # a text reply delivered as a button
    event["type"] = "message.button"
    event["data"]["envelope"] = b64encode(reply)
    with pytest.raises(MessageDecryptionError) as err:
        deliver(client, event)
    assert err.value.reason == "malformed"


def test_button_needs_templates_without_a_client(client: Client, shop: FakeAPI, messaging_key: MessagingKey) -> None:
    message = _template_message(client, shop)
    event = shop.button_event(User("bob"), messaging_key, 1, message, "confirm")
    body = json.dumps(event).encode()
    headers = {"Sekro-Signature": webhooks.signature_header(SECRET, int(time.time()), body)}
    with pytest.raises(ConfigurationError):
        webhooks.parse(headers, body, SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID)
    parsed = webhooks.parse(
        headers, body, SECRET, messaging_key=messaging_key, business_id=BUSINESS_ID, templates=client.templates
    )
    assert isinstance(parsed, ButtonPressed)


def test_inbox_buttons(client: Client, shop: FakeAPI, messaging_key: MessagingKey) -> None:
    message = _template_message(client, shop)
    good = shop.button_event(User("bob"), messaging_key, 1, message, "change_time", event_id="evt_1")
    bad = shop.button_event(User("bob"), messaging_key, 1, message, "track", event_id="evt_2")
    text = User("bob").reply(messaging_key, 1, "Can I come at 6?")
    shop.events += [good, bad]
    shop.events.append(
        {
            "id": "evt_3",
            "type": "message.received",
            "created_at": "2026-12-20T10:00:00Z",
            "api_version": 1,
            "data": {"message_id": "msg_r", "customer_ref": BOB, "envelope": b64encode(text),
                     "created_at": "2026-12-20T10:00:00Z", "sender_key": User("bob").sender_key()},
        }
    )  # fmt: skip
    first, second, third = client.inbox.poll().events
    assert isinstance(first, ButtonPressed) and first.button_id == "change_time"
    assert isinstance(second, UndecryptableMessage) and second.reason == "malformed"
    assert isinstance(third, MessageReceived) and third.text == "Can I come at 6?"


def test_template_from_api_needs_a_definition() -> None:
    with pytest.raises(TemplateIntegrityError):
        Template.from_api({"template_digest": "00" * 32})
    definition = order_ready()
    with pytest.raises(TemplateIntegrityError):  # a float has no canonical form here
        Template.from_api({"definition": {**definition, "version": 1.5}, "template_digest": "00" * 32})
    ok = Template.from_api({"definition": definition, "template_digest": template_digest(definition).hex().upper()})
    assert ok.template_digest == template_digest(definition).hex()
