# Sekro business messages — format specification (v1)

This document specifies, byte for byte, everything a business needs to exchange end-to-end encrypted messages with
Sekro users, so that an SDK can be written in any language. The Python SDK (`sekro`, this repository) implements it,
and the vectors in [`tests/vectors/business_messages.json`](../tests/vectors/business_messages.json) and
[`tests/vectors/webhook_signature.json`](../tests/vectors/webhook_signature.json) check it. The Sekro apps (iOS,
Android) use the same vectors.

Contents: 1 Conventions · 2 Keys · 3 The user's pairwise key · 4 Registration proof · 5 The envelope (SKRE v2) ·
6 Business messages (`payload_type = 14`) · 7 Reading rules · 8 Text rule · 9 Webhook signatures · 10 Vectors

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

The same envelope as every Sekro message. Layout:

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `SKRE` |
| 4 | 1 | `version` | `0x02` |
| 5 | 1 | `suite` | `0x01` = P-256 ECDH / HKDF-SHA256 / AES-256-GCM / ECDSA-P256-SHA256 |
| 6 | 1 | `flags` | `0x00` |
| 7 | 16 | `message_id` | random |
| 23 | 65 | `ephemeral_public_key` | X9.63, fresh per envelope |
| 88 | 1 | `recipient_count` | 1…32 (business messages: exactly 2) |
| 89 | 70 × n | `recipients[]` | `key_version` (2) ‖ `recipient_hint` (8) ‖ `wrap_nonce` (12) ‖ `wrapped_cek` (48) |
| … | 12 | `content_nonce` | random |
| … | 4 | `ciphertext_length` | = len(inner) + 16 |
| … | L | `ciphertext` | AES-256-GCM(inner) ‖ tag |

`header_prefix` = bytes `[0, 88)`; `header_full` = everything before `ciphertext`.

**Key wrapping.** A random 32-byte content key `CEK`. For each recipient KA public key `R` (X9.63) with version `v`:

```
Z       = ECDH(ephemeral_private, R)
salt    = message_id
ctx     = ephemeral_public_key (65) ‖ R (65) ‖ u16(v)
KEK     = HKDF-SHA256(IKM = Z, salt, info = "sekro/v2/kek"  ‖ ctx, L = 32)
hint    = HKDF-SHA256(IKM = Z, salt, info = "sekro/v2/hint" ‖ ctx, L = 8)
wrapped = AES-256-GCM(KEK, wrap_nonce, plaintext = CEK, aad = header_prefix)
ciphertext = AES-256-GCM(CEK, content_nonce, plaintext = inner, aad = header_full)
```

**Inner plaintext** (`inner_version = 0x02`):

| Size | Field |
|---|---|
| 1 | `inner_version` = `0x02` |
| 1 | `payload_type` (`14` for business messages) |
| 8 | `created_at_ms` (the sender's clock, Unix ms) |
| 16 | `sender_sig_key_id` (first 16 bytes of SHA-256 of the signer's SIG x963) |
| 1 + n | `sender_user_id` (u8 length ‖ UTF-8) |
| 4 + n | `body` (u32 length ‖ bytes) |
| 64 | `signature` |

**Signature.**

```
M         = "sekro/v2/sig" ‖ header_full ‖ inner_without_signature
signature = ECDSA-P256-SHA256(signer's SIG private key, M)          // raw r ‖ s
```

**Opening.** Parse; for each recipient entry, derive `hint` with the reader's KA key and the entry's `key_version`; the
entry whose hint matches is the reader's (none → `not_for_you`). Unwrap the CEK, decrypt the inner plaintext (either
tag failing → `tampered`). The Python SDK tries each entry's `key_version`, so a business key needn't know its own
version; the apps look only at entries carrying their current version.

## 6. Business messages (`payload_type = 14`)

**Recipients**: always exactly 2 entries.

| Direction | Entry 1 | Entry 2 | Signer (`sender_user_id`, SIG key) |
|---|---|---|---|
| 1: business → user | the user's pairwise KA key (`key_version` = the user's account key version) | the business's own KA key (its `key_version`) | the `business_id`, the business SIG key |
| 2: user → business (reply) | the business's current KA key | the user's own pairwise KA key | the `customer_ref`, the pairwise SIG key |

**Body**:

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
   `malformed`. `body_version` ≥ 2 → `unsupported` (a newer layout, not an error). The text must also pass the text
   rule (§8), else `malformed`.
5. **Body binding**: the body's `direction` is the expected one, and its `business_id` and `customer_ref` equal the
   thread's. Else `tampered`.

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

Sekro delivers events (`message.received`, `message.delivered`, `consent.revoked`, `webhook.test`) with:

```
Content-Type: application/json
User-Agent: Sekro-Webhooks/1
Sekro-Event-Id: evt_…
Sekro-Signature: t=1765185600,v1=<hex HMAC>[,v1=<hex HMAC with the previous secret>]
```

```
v1 = hex(HMAC-SHA256(key = UTF-8(secret), msg = ASCII(t) ‖ "." ‖ raw body))
```

`secret` is the whole signing secret string (`whsec_` + 43 base64url characters), `t` the Unix time in seconds when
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
(direction 2). Unknown event types should be accepted and ignored.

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

The apps' own vector file (`tests/vectors/apps_records_v2.json`, a copy of the apps' `records.json` sections `accounts`
and `chat_text`) proves this SDK's SKRE v2 code opens what the apps seal.
