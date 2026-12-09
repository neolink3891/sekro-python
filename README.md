# Sekro — Python SDK

The official Python SDK for the **Sekro Business API**: verify that a customer owns a Sekro username, and exchange
**end-to-end encrypted** messages with the users who allowed it. Sekro relays only ciphertext: your private keys never
leave your server, and the user's never leave their phone.

- Python ≥ 3.10, typed (`py.typed`), dependencies: `cryptography` and `httpx` only.
- Message format, for other languages: [`docs/MESSAGE_FORMAT.md`](docs/MESSAGE_FORMAT.md) and the envelope it travels
  in, [`docs/ENVELOPE.md`](docs/ENVELOPE.md), with test vectors in [`tests/vectors/`](tests/vectors/).

```bash
pip install sekro
```

## Quickstart

```python
import os
from sekro import Client, MessagingKey

client = Client(
    api_key=os.environ["SEKRO_API_KEY"],                                   # sbk_live_…
    messaging_private_key=MessagingKey.from_env("SEKRO_MESSAGING_KEY"),   # or MessagingKey.from_file("key.pem")
    business_id=os.environ["SEKRO_BUSINESS_ID"],                          # biz_…, shown in the Business Suite
)
```

`MessagingKey.from_env` and `from_pem` also accept the PEM on one line with literal `\n` sequences, as some secrets
managers store it. `messaging_private_key` and `business_id` are needed only for messaging; verification works with the API key alone.
The default base URL is `https://sekro-business.bhtapp.com`.

## Verification

```python
request = client.verifications.create("maya", purpose="order_dispatch", reference="A-10293")
# Ask your customer for the 6-character code shown in their Sekro app, then:
result = client.verifications.check(request.verification_id, "K7MQ2X")
if result.verified:
    save_customer(result.customer_ref, result.consent)    # store the customer_ref: stable for your business
else:
    print(result.attempts_left)                            # 0: start a new verification

status = client.consents.get(customer_ref)                 # check before every contact
```

`verifications.create` always answers the same way, whether or not the username exists.

## Messaging

Messaging must be enabled for your business by Sekro. You can message a user only while you hold an **active
consent** for a purpose that allows messaging (the user picked it when they verified, and can revoke it at any time
with "Stop messages").

### 1. Keys

```bash
sekro keys generate messaging-key.pem                              # mode 0600; never overwrites a file
sekro keys export-public messaging-key.pem --business-id biz_…     # prints {ka_public_key, sig_public_key, proof}
```

Register the public key in the Business Suite (Messaging › Public key: paste what `export-public` printed), or from
code with `client.keys.register()`. Rotate with `client.keys.rotate(MessagingKey.from_file("new.pem"))`: the client
switches to the new key and keeps the old one to open replies sealed just before the rotation (pass older keys as
`Client(..., previous_keys=[old_key])` after a restart).

### 2. Send

```python
sent = client.messages.send(
    customer_ref,
    "New order #A1042 confirmed: 2 items, collect by 5 pm. Reply OK to accept.",
    client_message_id="order-A1042",        # optional; idempotent for 24 h (a UUID4 by default)
)
print(sent.message_id, sent.envelope_id)
client.messages.get(sent.message_id).delivered_at
```

The SDK fetches the user's key (cached 10 minutes), encrypts and signs the text, and posts the envelope. Texts are at
most 1,000 characters, without control characters (newlines are fine) or bidi overrides (`TextTooLong` /
`InvalidText`, before anything is sent). If the user reset their keys meanwhile, the SDK re-encrypts once with the
same `client_message_id`. Pass `in_reply_to=event` (a `MessageReceived`) to answer a reply.

**Retries are safe.** Calling `send` again with the same `client_message_id`, text and customer (after a timeout or a
crash) returns the first result instead of sending twice: each message carries a keyed digest of its text that only
your key can compute, so Sekro recognises the retry without learning anything about the content
([`docs/ENVELOPE.md` §9](docs/ENVELOPE.md#9-send-digest); API 1.0.12). If the first attempt is still being sent, `send`
waits for it (up to 45 s, else `IdempotencyInProgress`). The same id with another text or customer raises
`IdempotencyConflict` (`details["reason"]`: `different_content` / `different_recipient`). One exception: a retry that
spans a messaging-key rotation is reported as `different_content` (the digest's key changes with your key), so treat
that conflict as "probably already sent".

### 3. Receive replies: webhooks

Set the webhook URL in the Business Suite (webhooks are configured there only); you get a signing secret
(`skwh_…`) once.

```python
from sekro import ConsentRevoked, MessageDecryptionError, MessageReceived, WebhookError

@app.post("/sekro/webhook")
async def sekro_webhook(request):
    body = await request.body()                     # the RAW body
    try:
        event = client.webhooks.parse(request.headers, body, os.environ["SEKRO_WEBHOOK_SECRET"])
    except WebhookError:
        return Response(status_code=400)            # bad signature or outside the 5-minute window
    except MessageDecryptionError as exc:
        return {"ok": True}                         # authentic, but the reply failed a check (exc.reason)
    if already_seen(event.id):                      # a retry has the same id
        return {"ok": True}
    if isinstance(event, MessageReceived):
        handle_reply(event.customer_ref, event.text, event.in_reply_to)
    elif isinstance(event, ConsentRevoked):
        stop_messaging(event.customer_ref)
    return {"ok": True}                             # answer 2xx within 10 s; do slow work later
```

Pass `request.headers` as your framework gives it (Flask / Werkzeug, FastAPI / Starlette, Django, aiohttp, or a plain
dict): header names are matched case-insensitively. `parse` checks the `Sekro-Signature` HMAC in constant time and the replay window (300 s), then decrypts
`message.received` with your keys, verifies the user's signature and checks the message belongs to your business and
that customer. Events: `MessageReceived`, `MessageDelivered`, `ConsentRevoked`, `WebhookTest`, and `UnknownEvent` for
newer types. During a secret rotation pass `previous_secret=`. Without a client:
`sekro.webhooks.parse(headers, body, secret, messaging_key=…, business_id=…)`.

Optional key pinning: `Client(..., key_pins=JSONFileKeyPinStore("pins.json"))` warns (and sets
`event.sender_key_changed`) when a customer's key changes, which happens when they reset their Sekro keys.

### 4. Or poll the inbox

```python
cursor = load_cursor()
for event in client.inbox.iter(after=cursor):
    handle(event)                       # same events and ids as webhooks (last 7 days); dedupe on event.id
    save_cursor(event.id)
```

A reply that fails a check comes back as `UndecryptableMessage` so it never blocks the cursor.

## Errors

Every error is a `SekroError`. API errors are `APIError(status, error_code, message, details, request_id)`, with one
subclass per code: `InvalidApiKey`, `BusinessSuspended`, `RateLimited` (`retry_after`), `ValidationError`,
`PurposeNotApproved`, `NoConsent`, `PurposeNotMessaging`, `RecipientAppOutdated`, `RecipientKeyChanged`,
`BusinessKeyChanged`, `MessagingNotEnabled`, `MessagingPaused`, `MessagingKeyMissing`, `IdempotencyConflict`,
`InvalidEnvelope`, `InvalidMessagingKey`, `UpstreamUnavailable`; an unknown code is a plain `APIError`. Local errors:
`TransportError`, `MessagingKeyRequired`, `ConfigurationError`, `TextTooLong` / `InvalidText`, the webhook errors and
`MessageDecryptionError(reason)`.

Retries: 429 (honouring `Retry-After` up to 60 s), 5xx and connection errors are retried with exponential backoff and
full jitter (`max_retries=3`), **only for safe calls**: reads, `messages.send` (idempotent through
`client_message_id`) and key registration. `verifications.create` and `check` are retried only on 429 and on a
connection error before the request was sent.

## Security notes

- Keep the messaging key PEM and the API key **out of your repository** and out of logs; load them from a secret
  store or environment variables. The SDK never logs them, nor texts or `customer_ref`s (its logger, `sekro`, writes
  method, path template, status and duration).
- Rotate the messaging key (`client.keys.rotate`) and the webhook secret (Business Suite) on any suspicion. A lost
  messaging key can't be recovered: rotate; messages sealed to the old key can't be read any more.
- Read the webhook body raw and verify it before parsing JSON.

## Examples

[`examples/`](examples/): a fictional shop that notifies its seller of a confirmed order and handles the reply —
`send_order.py`, `fastapi_webhook.py`, `flask_webhook.py`, `poll_inbox.py`.

## Development

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements-dev.txt
./venv/bin/ruff check . && ./venv/bin/ruff format --check . && ./venv/bin/mypy && ./venv/bin/pytest
./venv/bin/python scripts/make_vectors.py      # regenerates tests/vectors/ (only when adding cases)
```

Releases are published to PyPI by `.github/workflows/release.yml` when a `vX.Y.Z` tag matching `project.version` is
pushed (PyPI Trusted Publishing, no token).

## License

MIT
