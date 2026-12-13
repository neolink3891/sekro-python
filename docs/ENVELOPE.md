# The SKRE v2 envelope

Every Sekro message, between users and between a business and a user, travels in this envelope. This document
specifies it byte for byte and is self-contained: with it, [`MESSAGE_FORMAT.md`](MESSAGE_FORMAT.md) (what a business
message carries inside it) and the vectors in [`tests/vectors/`](../tests/vectors/), an SDK can be written in any
language. The Python SDK implements it in [`src/sekro/crypto/envelope.py`](../src/sekro/crypto/envelope.py).

Contents: 1 Conventions · 2 Layout · 3 Sealing · 4 The inner plaintext · 5 Opening · 6 The signature ·
7 Payload types · 8 Vectors · 9 Send digest

## 1. Conventions

- Integers are **big-endian**. `u8` / `u16` / `u32` / `u64` are unsigned integers of 1 / 2 / 4 / 8 bytes.
- `‖` is concatenation. Labels such as `"sekro/v2/sig"` are ASCII bytes, without a terminator.
- **Base64** is the standard alphabet with `=` padding (RFC 4648 §4), no line breaks; decoders are strict (characters
  outside the alphabet, or bad padding, are an error). **Hex** is lowercase.
- Crypto suite `0x01`: NIST **P-256** (secp256r1), **ECDH** (the shared secret `Z` is the 32-byte x-coordinate),
  **HKDF-SHA256** (RFC 5869: extract with the salt, then expand with the info), **AES-256-GCM** (12-byte nonces, the
  16-byte tag appended to the ciphertext), **ECDSA-P256-SHA256**.
- **Public keys** are X9.63 uncompressed points: 65 bytes, `04 ‖ X ‖ Y`. Anything else (compressed points, other
  lengths, points not on the curve) is refused.
- A key's **key id** is `SHA-256(x963)[0..16)`: 16 bytes, written as 32 hex characters.
- **Signatures** are raw `r ‖ s`, 32 + 32 bytes, each a big-endian integer in `[1, n)` (n = the order of P-256). ECDSA
  signatures are randomised: implementations verify the vectors' signatures, they don't reproduce them.
- **Private keys** in the vectors are the 32-byte big-endian scalar, in hex.

Every party has two P-256 key pairs, versioned together by a `key_version` (u16): **KA** (key agreement: receives
content keys) and **SIG** (signing). A KA key and a SIG key are never the same key.

## 2. Layout

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `SKRE` |
| 4 | 1 | `version` | `0x02` |
| 5 | 1 | `suite` | `0x01` (§1) |
| 6 | 1 | `flags` | `0x00` |
| 7 | 16 | `message_id` | random |
| 23 | 65 | `ephemeral_public_key` | X9.63, a fresh key pair per envelope |
| 88 | 1 | `recipient_count` | `n`, 1…32 |
| 89 | 70 × n | `recipients[]` | per entry: `key_version` (u16) ‖ `recipient_hint` (8) ‖ `wrap_nonce` (12) ‖ `wrapped_cek` (48 = 32 + 16-byte tag) |
| 89 + 70n | 12 | `content_nonce` | random |
| 101 + 70n | 4 | `ciphertext_length` | u32, = the length of `ciphertext` |
| 105 + 70n | L | `ciphertext` | AES-256-GCM of the inner plaintext, tag appended |

Two byte ranges are authenticated data:

- `header_prefix` = bytes `[0, 88)` (magic … ephemeral_public_key);
- `header_full` = bytes `[0, 105 + 70n)`: everything before `ciphertext`.

## 3. Sealing

Inputs: the payload type and body (§4, §7), the sender's user id (or business id) and SIG private key, the
`created_at_ms`, and the recipients: each a KA public key `R` (X9.63) with its `key_version` `v`. Fresh randomness:
an ephemeral P-256 key pair, a 16-byte `message_id`, a 32-byte content key `CEK`, a 12-byte `content_nonce` and one
12-byte `wrap_nonce` per recipient.

1. `header_prefix = "SKRE" ‖ 0x02 ‖ 0x01 ‖ 0x00 ‖ message_id ‖ ephemeral_public_key`.
2. For each recipient, in order:

   ```
   Z       = ECDH(ephemeral_private, R)
   ctx     = ephemeral_public_key (65) ‖ R (65) ‖ u16(v)
   KEK     = HKDF-SHA256(IKM = Z, salt = message_id, info = "sekro/v2/kek"  ‖ ctx, L = 32)
   hint    = HKDF-SHA256(IKM = Z, salt = message_id, info = "sekro/v2/hint" ‖ ctx, L = 8)
   wrapped = AES-256-GCM(key = KEK, nonce = wrap_nonce, plaintext = CEK, aad = header_prefix)   // 48 bytes
   entry   = u16(v) ‖ hint ‖ wrap_nonce ‖ wrapped
   ```

3. `inner_without_signature` (§4) with `sender_sig_key_id` = the key id of the sender's SIG public key.
4. `ciphertext_length = len(inner_without_signature) + 64 + 16`.
5. `header_full = header_prefix ‖ u8(n) ‖ entries ‖ content_nonce ‖ u32(ciphertext_length)`.
6. `signature = ECDSA-P256-SHA256(SIG private, "sekro/v2/sig" ‖ header_full ‖ inner_without_signature)` (raw, §1).
7. `ciphertext = AES-256-GCM(key = CEK, nonce = content_nonce, plaintext = inner_without_signature ‖ signature,
   aad = header_full)`.
8. The envelope is `header_full ‖ ciphertext`.

The signature covers the whole header (so the recipient table can't be swapped) and the inner plaintext; the content
is bound to the header by the GCM additional data.

## 4. The inner plaintext

`inner_version = 0x02`:

| Size | Field |
|---|---|
| 1 | `inner_version` = `0x02` |
| 1 | `payload_type` (§7) |
| 8 | `created_at_ms` (u64, the sender's clock, Unix milliseconds) |
| 16 | `sender_sig_key_id` (§1) |
| 1 + k | `sender_user_id`: u8 length `k` (1…255) ‖ UTF-8 |
| 4 + m | `body`: u32 length `m` ‖ bytes |
| 64 | `signature` (§6) |

`inner_without_signature` is everything but the last 64 bytes.

`inner_version = 0x03` is followed by a non-zero flags byte (a flags byte of 0 isn't canonical: `malformed`). No flag
is defined for business messages: a reader without support for a flag answers `unsupported`.

## 5. Opening

A reader holds one or more KA private keys. Errors are reported by reason:

| Reason | When |
|---|---|
| `malformed` | the layout is wrong: shorter than its fields, magic not `SKRE`, `recipient_count` 0 or > 32, `ciphertext_length` ≠ the remaining bytes or < 16, an ephemeral key that isn't a valid point, an inner plaintext whose lengths don't add up exactly, `sender_user_id` empty or not UTF-8 |
| `unsupported` | `version`, `suite` or `flags` other than `0x02` / `0x01` / `0x00`; an unknown `inner_version`; inner flags (§4) |
| `not_for_you` | no recipient entry's hint matches any of the reader's keys |
| `tampered` | a hint matched but the content key didn't unwrap, or the content didn't decrypt (a GCM tag failed) |

Steps:

1. Parse §2 (`malformed` / `unsupported` as above).
2. For each KA private key, compute `Z = ECDH(ka_private, ephemeral_public_key)`; for each entry, with the entry's own
   `key_version` `v` and the reader's KA public key `R`, derive `hint` as in §3. The first entry whose hint matches is
   the reader's. A reader needn't know its own `key_version`: trying each entry's `v` finds it (the hint binds `v`).
3. Derive `KEK` the same way and unwrap: `CEK = AES-256-GCM-Decrypt(KEK, wrap_nonce, wrapped_cek, aad =
   header_prefix)`. A failed tag → `tampered` (don't try the other entries).
4. Decrypt: `inner = AES-256-GCM-Decrypt(CEK, content_nonce, ciphertext, aad = header_full)`; failure → `tampered`.
5. Parse §4: the inner plaintext must be exactly `27 + k + 4 + m + 64` bytes.
6. Verify the signature (§6) before trusting anything in the inner plaintext.

## 6. The signature

```
M = "sekro/v2/sig" ‖ header_full ‖ inner_without_signature
```

The verifier needs the sender's SIG public key, found by `sender_sig_key_id` (and, for business messages, the rules in
[`MESSAGE_FORMAT.md` §7](MESSAGE_FORMAT.md#7-reading-rules)). Check that the key's key id equals
`sender_sig_key_id`, that `r` and `s` are in `[1, n)`, then verify ECDSA-P256-SHA256 over `M`. Any failure: the message
is not authentic and is not shown.

## 7. Payload types

| `payload_type` | Body | Where |
|---|---|---|
| `2` | a chat text: UTF-8 | user-to-user chats in the Sekro apps; only in the interop vector (§8) |
| `14` | a business message | [`MESSAGE_FORMAT.md` §6](MESSAGE_FORMAT.md#6-business-messages-payload_type--14) |

Other payload types exist between the Sekro apps; a business SDK refuses any type it doesn't expect.

## 8. Vectors

- [`tests/vectors/business_messages.json`](../tests/vectors/business_messages.json): `seal_fixed` fixes every random
  input of §3 (ephemeral key, `message_id`, `CEK`, nonces), so an implementation can compare `header_full`,
  `inner_without_signature` and `signed_part` byte for byte (the signature itself is randomised); the other sections
  open, verify and refuse envelopes (MESSAGE_FORMAT.md §10).
- [`tests/vectors/send_digest.json`](../tests/vectors/send_digest.json): §9, fully deterministic: the digest key
  and the digest for each case, to reproduce exactly.
- [`tests/vectors/apps_records_v2.json`](../tests/vectors/apps_records_v2.json): three test accounts (`alice` with
  `key_version` 2, `bob`, `carol`; synthetic keys) and one chat text (`payload_type` 2) sealed by the Sekro apps from
  Alice to Bob. It opens for `opens_as` (Bob and Alice) with the expected text, time and sender, its signature
  verifies with Alice's SIG key, and it's `not_for_you` for `not_for` (Carol): proof that this envelope is
  byte-for-byte the apps' own.

## 9. Send digest

Sealing is randomised (§3), so sending the same message twice gives two different envelopes. To let the Business API
recognise a retry (the same `client_message_id`, encrypted again) **without learning anything about the content**, a
business sends a keyed digest of the plaintext with each message (`content_digest` in `POST /v1/messages`, API
1.0.12). The key is derived from the business's own private signing key, so Sekro can't compute or test digests: it
only compares the digest of a retry with the digest stored for the first request with that `client_message_id`.

```
K      = HKDF-SHA256(ikm  = the business's SIG private key, 32-byte big-endian scalar,
                     salt = "sekro/v2/send-digest-key",
                     info = u8(len(business_id)) ‖ business_id,
                     L    = 32)
digest = base64url_nopad(HMAC-SHA256(K,
           "sekro/v2/send-digest"
           ‖ u8(len(client_message_id)) ‖ client_message_id
           ‖ u8(len(customer_ref)) ‖ customer_ref
           ‖ in_reply_to                       (16 bytes: the replied-to envelope's message_id; 16 zero bytes if none)
           ‖ UTF-8(text)))                     (exactly the text that is sealed)
```

Strings are UTF-8 (ids are ASCII), each 1 to 255 bytes. `base64url_nopad` is RFC 4648 §5 without `=` padding: always
43 characters.

What the API does with it (1.0.12): for a repeated `client_message_id` within 24 h, the `customer_ref` is always
compared (`409 idempotency_conflict`, `details.reason = different_recipient`); then, when both requests carry a
digest, the digests (equal → the first answer, `200`; else `different_content`); without digests, the envelopes, as
before. A first request still being sent answers `409 idempotency_in_progress` with `Retry-After`: send the **same
request** again after that delay (the Python SDK waits up to 45 s).

Properties and limits:

- Sekro learns one bit per retry: whether it matches the first request with the same `client_message_id`. Because
  the `client_message_id` is inside the HMAC, digests of different messages can't be compared with each other, so
  identical texts sent under different ids aren't revealed as identical.
- **A key rotation changes `K`.** A retry sent after the business registered a new messaging key, of a message first
  sent before it, gets `different_content`. Treat a conflict on a retry that spans a rotation as "probably already
  sent": the API can't tell it from a different message under the same id.
- The digest says nothing about the ciphertext: it's for idempotency only, never an integrity check (that's the
  signature, §6).

### 9.1 Template messages

A template message (`POST /v1/messages` with `template`, API 1.0.13; body version 2, kind 2,
[`MESSAGE_FORMAT.md` §12](MESSAGE_FORMAT.md#12-template-messages-body-version-2)) uses the same key `K` with another
label, and the body's **template section** in place of the text:

```
digest = base64url_nopad(HMAC-SHA256(K,
           "sekro/v2/send-digest-template"
           ‖ u8(len(client_message_id)) ‖ client_message_id
           ‖ u8(len(customer_ref)) ‖ customer_ref
           ‖ in_reply_to                       (16 bytes; zeros if none)
           ‖ template section))                (the kind-2 body from template_id to the last value: template_id
                                                with its length byte, version, template_digest, value_count and
                                                every value, exactly as sealed; no kind byte, no padding)
```

The same properties as text digests. The label differs, so a text and a template can never share a digest; the
section holds the template version and digest, so a retry that moved to a newer version is a different message.
Vectors: [`tests/vectors/business_templates.json`](../tests/vectors/business_templates.json) › `send_digest_template`.

