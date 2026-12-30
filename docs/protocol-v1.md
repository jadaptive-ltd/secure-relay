# Secure Relay v1

This describes the standalone browser flow. [RelayClient](../src/secureRelay/client.mjs) and the [JDK 25 test client](../integration/RelayInterop.java) exercise the wire format. Use HTTPS. Separate hosts are the default. An explicit shared-host deployment routes by path and rejects browser-originated control requests. Binary values use unpadded base64url. Times on the wire are Unix milliseconds except for TTL in seconds.

## Register and connect

POST JSON under `/api/v1/secure-relay/` on the control origin. Keep the exact case of the instance UUID throughout. Signature inputs below use ASCII, one LF between lines, no trailing newline.

1. Generate and retain a source Ed25519 key pair. Export its public key as DER SubjectPublicKeyInfo. Send `enrol` with the invitation as a Bearer credential and JSON fields `instanceId`, `publicKey`, `proof`. Sign the following with the source key for proof.

   ```text
   jadaptive.secure-relay.enrol.v1
   {instanceId}
   {publicKey}
   ```

   A 204 consumes the invitation. The local provider permits no key replacement. A 400 or 401 indicates an invalid request or credential. A 403 denies access.
2. POST `challenge` with `instanceId`. Sign the following using the returned challenge.

   ```text
   jadaptive.secure-relay.proof.v1
   {instanceId}
   {challenge}
   ```

3. POST `ticket` with `instanceId`, `challenge`, `signature`. Each challenge and returned ticket is single use and expires after 30 seconds.
4. Upgrade to WSS at `/api/v1/secure-relay/connect` with `Authorization: Relay <ticket>` and no Origin header. Expect a `connected` frame containing the instance ID. Respond to pings. Reconnect with a fresh challenge and ticket after disconnection. A new connection replaces the previous one for the source. Open requests do not migrate.

## Share a form

For a conditional form or command review, use the [wizard extension](forms-v1.md). Its response shape replaces the flat field mapping below.

Send UTF-8 JSON text frames. The placeholders below must be replaced with new values per interaction.

```json
{
  "type": "share",
  "id": "request-1",
  "ttl": 90,
  "form": {
    "title": "Confirm operation",
    "description": "Enter the verification code.",
    "publicKey": "<1216-byte ephemeral X-Wing public key>",
    "challenge": "<32 random bytes>",
    "fields": [{"id":"code","label":"Verification code","type":"secret"}]
  }
}
```

Use a unique ID of 1–64 ASCII letters, digits, underscores or hyphens. TTL is 5–300 seconds. The server replies with `shared` containing id, url and expires, or `rejected` with a reason. Supply the URL privately to an authorised recipient. The local provider rejects profile or service routing. It grants access per source.

Titles allow 120 characters and descriptions 2048. Up to eight fields are supported, each text or secret. IDs match `[a-z][a-z0-9_-]{0,31}` and must be unique within their list. Field IDs cannot be action or cancel. Browser input is limited to 512 characters per field. Optional actions accept up to eight objects with id, label and type (primary or danger). Optional links accept up to three labelled HTTPS URLs without credentials or fragments. See [form validation](../src/services/secureRelay.js) for the accepted URL subset.

## Browser response

The browser loads `/s/{token}` and polls its `/form` suffix with HTTP Basic authentication. Open responses include status, id, expires and form. The browser posts JSON to the `/response` suffix using the exact browser Origin. HTTP 202 means pending, 409 reports current state and 400 indicates a malformed envelope. Recheck state after transport errors.

The source receives a submission frame with id, version (1), suite (`X-Wing/HKDF-SHA256/AES-256-GCM`), challenge, kem (1120 bytes), nonce (12 bytes) and ciphertext (including the 16-byte tag). Check the request identity and challenge before processing. Use the [reference encryption module](../src/secureRelay/crypto.mjs) for exact encoding. Associated data is the compact UTF-8 JSON array of version, suite, id, challenge, form public key and kem, in that order. HKDF uses the SHA-256 digest of that array as salt, info `jadaptive.secure-relay.response.v1` and a 32-byte output.

The encrypted UTF-8 JSON object contains field values by ID, an action ID under `action` for explicit buttons, or only `{"cancel":true}` for default cancellation. Validate values and action IDs at the source. A submitted response is pending until the source sends an outcome.

```json
{"type":"outcome","id":"request-1","challenge":"<original challenge>","outcome":"complete"}
```

An optional share deadline in Unix milliseconds can shorten the TTL. The earlier limit applies. Other outcomes are rejected, cancelled and retry. Retry requires a replacement form with a fresh challenge and ephemeral key and retains the original expiry. The source can send `withdraw` with the id before completion. Expiry produces an expired frame. Terminal states discard the form. A disconnected source leaves active requests unavailable.

## Bounds

The single process supports up to 128 source connections, 2,048 outstanding challenges, 2,048 tickets, 2,048 retained shares and 32 live forms per connection. The relay checks heartbeats and the 15-minute connection lifetime every 15 seconds. Share records are swept from 60 seconds after expiry. JSON bodies and frames are capped at 16 KiB, enrolment at 2 KiB and encoded ciphertext at 12,000 characters. Keep the total payload within these limits.

Per-minute limits are 60 API calls, 60 upgrades, 180 browser requests and 30 submissions per peer IP, and 120 inbound frames per source. HTTP rate limiting returns 429. Shared proxy addresses consume a shared IP allowance.
