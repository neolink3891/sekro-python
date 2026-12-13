# Sekro business messages — format specification (v1, templates in body version 2)

This document specifies, byte for byte, everything a business needs to exchange end-to-end encrypted messages with
Sekro users, so that an SDK can be written in any language. The Python SDK (`sekro`, this repository) implements it,
and the vectors in [`tests/vectors/business_messages.json`](../tests/vectors/business_messages.json) and
[`tests/vectors/webhook_signature.json`](../tests/vectors/webhook_signature.json) check it, and
[`tests/vectors/business_templates.json`](../tests/vectors/business_templates.json) the template messages (§11–§14).
The Sekro apps (iOS, Android) use the same vectors.

Contents: 1 Conventions · 2 Keys · 3 The user's pairwise key · 4 Registration proof · 5 The envelope (SKRE v2) ·
6 Business messages (`payload_type = 14`) · 7 Reading rules · 8 Text rule · 9 Webhook signatures · 10 Vectors ·
11 Template definition and digest · 12 Template messages: body version 2 · 13 Template value forms · 14 URL buttons,
links in values, language

## 1. Conventions

- Integers are **big-endian**. `u8` / `u16` / `u32` / `u64` are unsigned integers of 1 / 2 / 4 / 8 bytes.
- `‖` is concatenation. Labels such as `"sekro/v2/sig"` are ASCII bytes, without a terminator.
- **Base64** is the standard alphabet with `=` padding (RFC 4648 §4), no line breaks. **Hex** is lowercase.
- Crypto: NIST **P-256** (secp256r1), **ECDH** (the shared secret is the 32-byte x-coordinate), **HKDF-SHA256**
  (RFC 5869), **AES-256-GCM** (12-byte nonces, 16-byte tags appended to the ciphertext), **ECDSA-P256-SHA256** with
  signatures encoded as raw `r ‖ s` (32 + 32 bytes). ECDSA signatures are randomised: implementations verify the
  vectors' signatures, they don't reproduce them.
- Public keys are **X9.63 uncompressed points** (65 bytes, `04 ‖ X ‖ Y`). A key's **key id** is
  `hex(SHA-256(x963)[0..16))` (32 hex characters).
- `business_id` (`biz_…`) and `customer_ref` (`cr_…`) are ASCII strings of 1…64 bytes.

## 2. Keys

Every party holds two P-256 key pairs, versioned together by a `key_version` (u16: 1, 2, …; +1 on every change):

| Key | Use |
|---|---|
| **KA** (key agreement) | receives the wrapped content keys of envelopes |
| **SIG** (signing) | signs envelopes |

A KA key and a SIG key are never the same key.

- **The business** generates its pair (`sekro keys generate PATH`) and registers the public keys with a proof (§4).
  Registering a new pair rotates: it becomes current (`key_version + 1`) and the previous one is retired. Retired
  public keys stay listed (old signatures still verify).
- The private key file is PEM: two PKCS#8 `PRIVATE KEY` blocks, **KA first, then SIG**, each preceded by a comment line
  that PEM readers skip:

  ```
  # sekro messaging key v1: key agreement
  -----BEGIN PRIVATE KEY-----
  …
  -----END PRIVATE KEY-----
  # sekro messaging key v1: signing
  -----BEGIN PRIVATE KEY-----
  …
  -----END PRIVATE KEY-----
  ```
- **A user** has account keys on their devices. A business never sees them: it gets the user's **pairwise** keys for
  that business (§3).

## 3. The user's pairwise key (per business)

A business never encrypts to a user's account key: the same public key at two businesses would let them link one
person. Instead the user's devices derive, from the account's KA private scalar (`ka_private`, 32 bytes) for the
account's current `key_version`, a key pair set that only this business sees:

```
salt   = "sekro/v2/bizkey"
ctx    = u8(len(business_id)) ‖ business_id ‖ u16(key_version)
okm_ka = HKDF-SHA256(IKM = ka_private, salt, info = "sekro/v2/bizkey/ka"  ‖ ctx, L = 48)
okm_sg = HKDF-SHA256(IKM = ka_private, salt, info = "sekro/v2/bizkey/sig" ‖ ctx, L = 48)
d      = (OS2IP(okm) mod (n − 1)) + 1            // n = the order of P-256
```

`d` from `okm_ka` is the pairwise KA private key, from `okm_sg` the pairwise SIG private key. `OS2IP` reads the 48
bytes as a big-endian integer; the reduction always gives a valid scalar in 1…n − 1 with a bias below 2⁻¹²⁸ (FIPS 186-5
A.2.1). A key reset (`key_version + 1`) gives new pairwise keys.

The app publishes the two pairwise public keys when the user consents (verifies for a purpose that allows messaging),
with a proof signed by the pairwise SIG key and by the account SIG key over:

```
"sekro/v2/bizkey-user" ‖ ctx ‖ ka_x963 ‖ sig_x963
```

Sekro checks both signatures. The business receives only `{key_version, ka_public_key, sig_public_key, ka_key_id,
sig_key_id}` (`GET /v1/customers/{customer_ref}/messaging-key`); replies carry the sender's pairwise SIG key
(`data.sender_key` of `message.received`).

## 4. Registration proof

A business key is accepted only with a proof of possession of the SIG private key:

```
message = "sekro/v2/bizkey-register" ‖ u8(len(business_id)) ‖ business_id ‖ ka_x963 ‖ sig_x963
proof   = ECDSA-P256-SHA256(sig_private, message)            // raw r ‖ s, base64
```

The registration body (`POST /v1/messaging/keys`, or pasted in the Business Suite) is
`{"ka_public_key": "<base64 x963>", "sig_public_key": "<base64 x963>", "proof": "<base64>"}` — what
`sekro keys export-public PATH --business-id biz_…` prints.

## 5. The envelope (SKRE v2)

Business messages travel in the same envelope as every Sekro message, specified byte for byte in
[`ENVELOPE.md`](ENVELOPE.md): its layout, sealing, inner plaintext (`payload_type`, `created_at_ms`,
`sender_sig_key_id`, `sender_user_id`, `body`, `signature`), opening and error reasons. For business messages:

- `recipient_count` is exactly **2**: the user's pairwise KA key (§3) and the business's KA key, each with its
  `key_version`, so both sides can read what they sent.
- `payload_type` is `14` and `body` is §6.
- `sender_user_id` is the business id (business → user) or the `customer_ref` (user → business).
- The Python SDK tries each entry's `key_version`, so a business key needn't know its own version; the apps look only
  at entries carrying their current version.

## 6. Business messages (`payload_type = 14`)

**Recipients**: always exactly 2 entries.

| Direction | Entry 1 | Entry 2 | Signer (`sender_user_id`, SIG key) |
|---|---|---|---|
| 1: business → user | the user's pairwise KA key (`key_version` = the user's account key version) | the business's own KA key (its `key_version`) | the `business_id`, the business SIG key |
| 2: user → business (reply) | the business's current KA key | the user's own pairwise KA key | the `customer_ref`, the pairwise SIG key |

**Body** (version 1: text; template messages and button replies use body version 2, §12):

| Size | Field |
|---|---|
| 1 | `body_version` = `0x01` |
| 1 | `direction`: 1 business → user, 2 user → business |
| 1 + n | `business_id`, ASCII (1…64) |
| 1 + n | `customer_ref`, ASCII (1…64) |
| 16 | `in_reply_to`: the `message_id` (envelope bytes 7…22) of the message this answers; zeros = none |
| 2 + n | `text`, UTF-8, 1…4,000 bytes |
| … | zero padding to the next multiple of 256 bytes (none when already a multiple) |

The whole envelope is at most **8 KiB** (8,192 bytes); Sekro refuses larger ones. `created_at_ms` is the sender's
clock: order messages by the server's `created_at`.

## 7. Reading rules

Any failure means the message is shown or returned as damaged, never partially. The result names:

| Result | Meaning |
|---|---|
| `not_for_you` | no recipient entry for the reader's keys |
| `tampered` | a GCM tag failed, or the message is bound to another party / thread (moved) |
| `unverified_sender` | the signature doesn't verify with the expected signer's key |
| `malformed` | a layout rule is broken |
| `unsupported` | a newer or different format (the apps say "needs a newer app") |

In order:

1. **The envelope opens** (an entry for my key, the CEK unwraps, the inner plaintext decrypts) and `payload_type =
   14`. Unknown `version` / `suite` / `flags` → `unsupported`; a layout error (bad lengths, `recipient_count` ≠ 2,
   envelope over 8 KiB, inner lengths that don't add up) → `malformed`; `inner_version` other than `0x02` →
   `unsupported` (`0x03` with a zero flags byte → `malformed`); `payload_type` ≠ 14 → `unsupported`.
2. **Signature** verifies with the signer's SIG key whose key id is `sender_sig_key_id`. A business (the SDK) uses
   `data.sender_key` of the `message.received` event (its `sig_key_id` must match its key); a user (the apps) uses
   the business's key history (current and retired keys). Unknown key or bad signature → `unverified_sender`.
3. **Signer binding**: `sender_user_id` = `business_id` for direction 1, = `customer_ref` for direction 2, where
   `business_id` / `customer_ref` are the thread's (for the SDK: its own business id and the event's
   `customer_ref`). Else `tampered`.
4. **Body**: `body_version` 0, `direction` not 1 or 2, a length out of range, an id byte ≥ 0x80, text not UTF-8 or
   empty, non-zero padding bytes, 256 or more padding bytes, or a total length that isn't a multiple of 256 →
   `malformed`. `body_version` ≥ 2 → `unsupported` (a newer layout, not an error) for a reader of text messages only;
   a reader of templates reads body version 2 with §12 and treats `body_version` ≥ 3 as `unsupported`. The text must
   also pass the text rule (§8), else `malformed`.
5. **Body binding**: the body's `direction` is the expected one, and its `business_id` and `customer_ref` equal the
   thread's. Else `tampered`.

Sekro says what kind of message an event carries (`message.received`: a text reply, body v1; `message.button`: a
button reply, body v2 kind 3). A well-formed body of another kind than the event says is `malformed` (checked after
step 4, before step 5).

## 8. Text rule

Byte-level, the same everywhere:

- 1…4,000 bytes of valid UTF-8 (no surrogates, no overlong forms);
- no control characters except `\n` (U+000A): U+0000–U+0009, U+000B–U+001F and U+007F–U+009F are refused (so tab and
  carriage return are refused);
- no bidi overrides or isolates: U+202A–U+202E and U+2066–U+2069 are refused.

Senders also cap the text at **1,000 characters** (the apps count what the user types; the SDK counts Unicode code
points and refuses more before sealing). Readers enforce only the byte rule.

Links in a business message are clickable in the apps only when they're `https` links to one of the business's
domains approved by Sekro (or a subdomain); any other link is shown as plain text.

## 9. Webhook signatures

Sekro delivers events (`message.received`, `message.button`, `message.delivered`, `consent.revoked`, `webhook.test`)
with:

```
Content-Type: application/json
User-Agent: Sekro-Webhooks/1
Sekro-Event-Id: evt_…
Sekro-Signature: t=1765185600,v1=<hex HMAC>[,v1=<hex HMAC with the previous secret>]
```

```
v1 = hex(HMAC-SHA256(key = UTF-8(secret), msg = ASCII(t) ‖ "." ‖ raw body))
```

`secret` is the whole signing secret string (`skwh_` + 43 base64url characters), `t` the Unix time in seconds when
this attempt was signed. During a secret rotation (24 hours) Sekro sends a second `v1` made with the previous secret.

The receiver:
1. reads the **raw** body bytes (before any JSON parsing);
2. parses the header: comma-separated `name=value` items; exactly one `t` (decimal digits); one or more `v1` (64 hex
   characters); unknown items are ignored;
3. refuses when `|now − t| > 300 s` (in either direction);
4. computes the expected `v1` with its secret (and its previous secret, if it rotated) and accepts when any received
   `v1` equals any expected value, comparing in constant time;
5. dedupes on `Sekro-Event-Id` / the event's `id` (a retry has the same id and a new `t`).

Event body: `{id, type, created_at, api_version: 1, data}`. `message.received` `data` = `{message_id, customer_ref,
envelope (base64), created_at, sender_key: {key_version, sig_public_key, sig_key_id}}` — open the envelope with §7
(direction 2). `message.button` has exactly the same `data`; its envelope holds a button reply (§12, kind 3). Unknown
event types should be accepted and ignored.

## 10. Vectors

`tests/vectors/business_messages.json` (hex unless a field says base64). Users are the apps' test accounts
`alice` (account key_version 2), `bob` and `carol` (key_version 1), repeated in `accounts` with their private scalars.
The businesses (`businesses`, each with its keys: private scalars, public keys, key ids, retired flag) and the
`customer_refs` are fictional.

| Section | Contents | Check |
|---|---|---|
| `pairwise.cases` | account `ka_private`, `business_id`, `key_version` → `okm_ka`, `okm_sig`, `d_ka`, `d_sig`, public keys, key ids, `user_proof_message` | derive and compare every field |
| `pairwise.reduction` | `okm` → `d`, including `OS2IP(okm) mod (n − 1)` = 0 (→ d = 1) and = n − 2 (→ d = n − 1) | compare |
| `registration_proof` | `business_id`, public keys, `message`, `proof`, `valid` | rebuild `message`; verify `proof` → `valid` |
| `seal_fixed` | every input of a seal (keys, `ephemeral_private`, `message_id`, `cek`, `content_nonce`, `wrap_nonces`, `created_at_ms`, text, `in_reply_to`) → `body`, `header_full`, `inner_without_signature`, `signed_part` (= header_full ‖ inner_without_signature), plus one `envelope` with its random signature | reproduce `signed_part` byte for byte; verify the envelope's signature |
| `business_to_user` | envelopes from the business; `opens_as` (the user, `business`), `not_for` (`carol`), `signer_keys` (the business's history), `expected` | open as each of `opens_as` with every rule of §7 and compare; `not_for_you` for `not_for` |
| `user_to_business` | replies; `sender_key` as in the event | the same |
| `refused` | wrong signer, moved to another ref, moved to another business, retired-key signature with no history, flipped tag, not a business message, three recipients, over 8 KiB, bad padding, newer body | opening as `open_as` with `signer_keys` fails with `error` |
| `bodies` | body bytes → fields, `"unknown"` (a newer `body_version`: `unsupported`) or `"malformed"` | decode |
| `text_rule` | UTF-8 bytes (hex) → `valid` (the byte rule) and `sdk_accepts` (+ the 1,000-character cap) | check |

To open a vector as a user, derive their pairwise keys for `business_id` (§3) from `accounts.<name>.ka_private` and
`accounts.<name>.key_version`; as `business`, use the business's current KA key.

`tests/vectors/webhook_signature.json`: `secret`, `previous_secret`, `t`, `body` → `signed_payload_hex`, `v1`,
`v1_previous`, `header`, `header_during_rotation`, and `verify` cases (`header`, `now` → `ok`, `timestamp` or
`signature`).

`tests/vectors/business_templates.json` (everything deterministic; fictional ids):

| Section | Contents | Check |
|---|---|---|
| `currency_decimals` | the ISO 4217 minor units that aren't 2 (§13) | the same table |
| `definitions` | the definitions `template_checks` refers to | — |
| `jcs` | `value` → `jcs` (text), `jcs_hex` (its UTF-8 bytes), `sha256`: two definitions (non-ASCII, every placeholder type) and pure-JCS cases (UTF-16 key order, escapes, integers) | canonicalize and hash (§11) |
| `values` | `type`, `value` → `valid` (§13: every type, every edge, amount decimals per currency) | check the canonical form |
| `template_bodies` | body v2 bytes → `expected` fields (`values` sorted; `section`: the bytes the template send digest covers), `"unknown"` (→ `unsupported`) or `"malformed"`: wrong kind for the direction, unknown kinds and value types, values out of order or duplicated, bad forms, bad ids, trailing bytes, padding | decode (§12); encode the fields back to the same bytes |
| `template_checks` | rule 5: a kind-2 body, the plain metadata and a definition → `ok`, `digest`, `metadata`, `missing_value`, `unexpected_value`, `wrong_type` | §12 rule 5 |
| `send_digest_template` | `sig_private`, ids, `in_reply_to`, `section` → `digest_key`, `digest`; one case shows a text with the same bytes gets another digest | [`ENVELOPE.md` §9.1](ENVELOPE.md#91-template-messages) |
| `language_fallback` | `available`, `default_language`, `app_language` → `expected` | §14.3 |
| `url_buttons` | `url`, `suffix`, `link_domains` → `final_url` (null: not a valid suffix), `allowed`: approved, subdomain, look-alikes, `http`, userinfo, ports, IDN, suffixes that try to add a host or a scheme | §14.1 |

Rendering (formatting numbers, amounts and dates for a language and region) isn't in the vectors: each platform
uses its own locale data.

[`tests/vectors/apps_records_v2.json`](../tests/vectors/apps_records_v2.json) (three synthetic test accounts and a chat
text sealed by the Sekro apps; [`ENVELOPE.md` §8](ENVELOPE.md#8-vectors)) proves this SDK's SKRE v2 code opens what the
apps seal.

## 11. Template definition and digest

A **template** is wording approved by Sekro for one business: a `name`, a category, and versions. Each version is one
**definition**, a JSON object the business can read (`GET /v1/templates/{template_id or name}?version=`) and the apps
fetch from Sekro:

```json
{
  "business_id": "biz_…", "template_id": "tpl_…", "version": 3, "name": "order_ready", "category": "utility",
  "default_language": "en-US",
  "placeholders": [{"name": "customer", "type": "name"}, {"name": "order", "type": "reference"},
                   {"name": "total", "type": "amount"}, {"name": "ready_at", "type": "datetime"},
                   {"name": "track", "type": "url_suffix"}],
  "buttons": [{"id": "confirm", "type": "quick_reply"}, {"id": "change_time", "type": "quick_reply"},
              {"id": "track", "type": "url", "url": "https://shop.example.com/orders/{{track}}"}],
  "localizations": {
    "en-US": {"header": "Order {{order}} is ready",
              "body": "Hi {{customer}}, your order ({{total}}) is ready for collection from {{ready_at}}.",
              "footer": "Example Shop", "buttons": ["I'll collect it", "Change time", "Track order"]},
    "es-ES": {"header": "Tu pedido {{order}} está listo",
              "body": "Hola, {{customer}}: tu pedido ({{total}}) se puede recoger desde el {{ready_at}}.",
              "footer": "Example Shop", "buttons": ["Lo recogeré", "Cambiar hora", "Ver pedido"]}
  }
}
```

- `header` and `footer` are optional, `body` required; `buttons` in a localization are the labels, in the order of
  the definition's `buttons` (at most 3). Languages: one to four of `en-US`, `en-GB`, `es-ES`, `es-419`.
- Placeholders are written `{{name}}` (names `[a-z][a-z0-9_]{0,31}`) in the header and body; a `url_suffix`
  placeholder appears only at the very end of a URL button's `url`. Footer and labels are fixed text.
- Button ids are `[a-z0-9_]{1,32}`; `type` is `quick_reply` or `url`.

**The digest** binds a message to the exact approved wording, so not even Sekro can change what a signed message
says:

```
template_digest = SHA-256(JCS(definition))
```

`JCS` is the JSON Canonicalization Scheme, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): object members
sorted by their keys' **UTF-16 code units**, no whitespace, strings as ECMAScript's `JSON.stringify` writes them (`"`
and `\` escaped, U+0008/0009/000A/000C/000D as `\b \t \n \f \r`, other code points below U+0020 as `\u00xx` in
lower-case hex, everything else as is), the whole in UTF-8. A definition holds only strings, integers (`version`, at
most 2⁵³ − 1), arrays and objects; a reader refuses anything else (a float has no canonical form here). JSON answers
carry the digest as 64 lower-case hex characters; the body carries the 32 raw bytes.

A reader checks the digest of every definition it fetches before using it (the Python SDK raises
`TemplateIntegrityError`; the apps show "Couldn't verify this message").

## 12. Template messages: body version 2

Envelope, recipients, signer and signature are those of §5–§6; only the body changes.

| Size | Field |
|---|---|
| 1 | `body_version` = `0x02` |
| 1 | `direction`: 1 business → user, 2 user → business |
| 1 + n | `business_id`, ASCII (1…64) |
| 1 + n | `customer_ref`, ASCII (1…64) |
| 16 | `in_reply_to` (zeros = none) |
| 1 | `kind`: **2** template (direction 1 only), **3** button reply (direction 2 only) |
| … | kind-specific, below |
| … | zero padding to the next multiple of 256 bytes (none when already a multiple), as in version 1 |

**Kind 2 (template)**, the **template section**:

| Size | Field |
|---|---|
| 1 + n | `template_id`, ASCII, `tpl_` + 1…60 of `[A-Za-z0-9_-]` |
| 2 | `version` (u16, ≥ 1) |
| 32 | `template_digest` (§11) |
| 1 | `value_count` (0…11) |
| per value, **sorted by name** (byte order, no duplicates): | |
| 1 + n | `name`, ASCII, `[a-z][a-z0-9_]{0,31}` |
| 1 | `type`: 1 `text`, 2 `name`, 3 `reference`, 4 `number`, 5 `amount`, 6 `date`, 7 `datetime`, 8 `url_suffix` |
| 2 + n | `value`, UTF-8, 1 byte or more, in the canonical form of its type (§13) |

**Kind 3 (button reply)**: `template_id` (1 + n, as above) · `version` (u16, ≥ 1) · `button_id` (1 + n,
`[a-z0-9_]{1,32}`). `in_reply_to` is required: the `message_id` of the template message whose button was tapped.

**Reading** (steps 1–3 of §7, then):

4. **Body**. Version 1 as §7. Version 2: the common fields as version 1 (direction 1 or 2, ids, `in_reply_to`); a
   `kind` other than 2 and 3 → `unsupported` (the rest isn't read); kind 2 with direction 2 or kind 3 with direction
   1 → `malformed`; then every field above (lengths, patterns, `version` ≥ 1, `value_count` ≤ 11, names in strictly
   increasing order, no empty value, kind 3 with a non-zero `in_reply_to`) and the padding (§6) → else `malformed`.
   Only when all of that holds: a value `type` the reader doesn't know → `unsupported`; a value that isn't UTF-8 or
   isn't in the canonical form of its type → `malformed`. Version ≥ 3 → `unsupported`.
5. **Kind 2** (the apps): `template_id` and `version` equal the message's plain metadata; the definition fetched for
   them has this `template_digest`; the values are exactly the declared placeholders, with the declared types; the
   rendered message is at most 4,000 bytes. Any failure → "Couldn't verify this message" (never shown in part).
6. **Kind 3** (the business): `in_reply_to` names a template message this business sent to this `customer_ref`, and
   `button_id` is a `quick_reply` button of that template version. Else `malformed`. (The Python SDK checks the
   button against the definition of `template_id` / `version`, fetched from the API; whether `in_reply_to` is a
   message you sent is yours to check, as with text replies.)

Then step 5 of §7 (body binding). What Sekro sees: the plain metadata of a send names the template id and version (so
the kind of message), and a reply's event type says it was a button tap. **Sekro sees which approved template was
used, never the details inside it.** Sekro knows a button was tapped, never which button.

## 13. Template value forms

Each value travels as one canonical string; readers refuse any other form (`malformed`).

| Type | Canonical form | Shown by the apps |
|---|---|---|
| `text` | 1…100 characters (code points); the text rule (§8) with **no** newline: no U+0000–U+001F, U+007F–U+009F, U+202A–U+202E, U+2066–U+2069 | as is |
| `name` | 1…60 characters, the same rule | as is |
| `reference` | 1…32 of `[A-Za-z0-9#/._-]` | as is |
| `number` | `-?[0-9]{1,15}(\.[0-9]{1,6})?` | grouped for the app's language and region |
| `amount` | `<number> <code>`: a `number`, one space, three capital letters; at most as many decimals as the currency has (fewer is fine) | currency formatter for the app's language and region |
| `date` | `YYYY-MM-DD`, a real calendar day | medium date, no time-zone conversion |
| `datetime` | `YYYY-MM-DDTHH:MM:SS` then `Z` or `±HH:MM` (capital `T` and `Z`; no fractions; hour ≤ 23, minute and second ≤ 59, offset hour ≤ 23, offset minute ≤ 59; a real calendar day) | in the device's time zone, medium date + short time |
| `url_suffix` | 1…200 of `[A-Za-z0-9-._~/?=&%+]` | never shown: completes a URL button (§14.1) |

Currency decimals (ISO 4217 minor units): **0** for BIF, CLP, DJF, GNF, ISK, JPY, KMF, KRW, PYG, RWF, UGX, VND, VUV,
XAF, XOF, XPF; **3** for BHD, IQD, JOD, KWD, LYD, OMR, TND; **4** for CLF, UYW; **2** for every other code.

The Python SDK converts `str`, `int`, `Decimal`, `date`, aware `datetime` and `Amount(value, currency)` to these forms
(an amount is padded to the currency's decimals; a date-time loses its microseconds; nothing is ever rounded) and
refuses anything else before sealing.

## 14. URL buttons, links in values, language

### 14.1 URL buttons

A URL button's **final URL** is its `url` with the trailing `{{placeholder}}` (if any) replaced by that `url_suffix`
value. It may be opened only if it passes the business link rule, the same as links in text messages:

1. it starts with `https://` (any letter case);
2. the authority (up to the first `/`, `?` or `#`) is not empty and contains no `@` (no userinfo);
3. no port, or port `443`;
4. the host, lower-cased, is ASCII letters, digits, `-` and `.` only, at least two labels, none empty, none starting
   or ending with `-`, each at most 63 characters, the whole at most 253;
5. the host equals one of the business's approved link domains or ends with `.` + one of them
   (`track.shop.example.com` for `shop.example.com`; never `evilshop.example.com` or `shop.example.com.evil.example`).

Else the button is disabled. Because a suffix can't hold `@` or `:` and comes after a fixed `https://host`, it can only
extend the path or query; if the template's URL ends right after the host, a suffix such as `.evil.example/x` would
change the host, which rule 5 refuses.

### 14.2 Links in values

Sekro can't read values, so the sender checks them: the Python SDK refuses (`TemplateValueError`, reason
`link_not_allowed`) a `text`, `name` or `reference` value holding a link that doesn't pass §14.1, where a link is any
`scheme://…`, any `www.…`, or a bare domain whose last label is a common top-level domain (`evil.com`). Bare domains
and `www.` links are refused even on an approved domain (they aren't `https`). The apps never make other links
clickable anyway (§8).

### 14.3 Language

The localization shown is the first of: the app's language → its sibling (`en-US` ↔ `en-GB`, `es-ES` ↔ `es-419`) →
the definition's `default_language` → the first of `en-US`, `en-GB`, `es-ES`, `es-419` the definition has.
