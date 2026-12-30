# Secure Relay v2 • paired endpoints

Developer preview for self-hosted installations. See [deployment and examples](pairing.md). This is an application protocol using [JWS](https://www.rfc-editor.org/rfc/rfc7515), [JWE](https://www.rfc-editor.org/rfc/rfc7516) and [JOSE algorithms](https://www.rfc-editor.org/rfc/rfc7518). The pairing design has no independent security audit.

## Trust and keys

The relay is responsible for admission, routing, quotas and availability. A trusted, independently installed client must verify peer keys, consent, grants and message freshness itself. The v1 browser downloads its code from the relay and is outside this trust model.

Each installation generates separate P-256 signing and encryption key pairs per relay and role. Keep private keys in protected persistent storage. Public keys are DER SubjectPublicKeyInfo encoded using unpadded base64url. The signing key identifies a registered peer and is permanently bound to its role and encryption key. Each endpoint pins the peer and grant per channel. Never import pins supplied by a relay or restore stale revocation state.

## Transport and encoding

POST JSON `{"packet":"<compact JWS>"}` to `/api/v2/secure-relay` on the exact configured control origin over HTTPS. No redirects or browser Origin. JWS signs UTF-8 JSON with protected header `{"alg":"ES256","typ":"sr2+jws"}`. The protected header and payload are signed as transmitted. Never reformat a signed packet. Responses use HTTP 200 and either an empty object or a packet containing the original signed message. Treat denied, invalid, expired, missing and malformed messages as failure. A 403 may also mean pairing is still pending. Poll and result return an empty object when nothing is waiting. Rate limits return 429.

Every message has v (integer 2), op, origin (canonical HTTPS origin with no trailing slash), role (source or recipient), sign and box (the two public keys), id (fresh random 32 bytes in base64url) and exp (absolute Unix milliseconds). Synchronise endpoint clocks. Reject expired packets, lifetimes beyond 300 seconds, unknown versions or algorithms, and mismatched pins or origins. V2 never retries through v1. The SDK defaults to 300 seconds for approval and input requests, 120 seconds for pairing and 60 seconds for individual control messages. Command Bridge preserves the original operation deadline across delivery channels and follow-up prompts.

## Registration and pairing

1. Configure the two role policies independently. Disabled refuses new identities. Invitation accepts a five-minute, single-use admin credential in the signed register message's token field. External calls the embedding server's trusted registration verifier and requires explicit approval. Pairing admits a new client only at confirmation by a registered opposite role. Existing registered peers can still establish channels. A policy change invalidates outstanding admin invitations and pending unregistered claims for that role.
2. A registered issuer sends offer with grant (approval, input or both) and commit (SHA-256 of the ASCII ticket, encoded as base64url). Its id becomes the channel. Generate independent random 32-byte ticket and secret values. Display the following QR privately. The secret stays off the network.

   ```text
   sr2:<compact signed offer>:<ticket>:<secret>
   ```

3. The scanner verifies the configured relay, offer, ticket commitment and role. Require consent to the displayed grant. The scanner sends claim with channel, ticket, offerHash (SHA-256 of the exact ASCII offer JWS), proof and the offer expiry. Encode digests and the proof as unpadded base64url. The proof is HMAC-SHA-256 keyed by the decoded QR secret over the following ASCII lines separated by LF without a trailing newline.

   ```text
   sr2
   {offerHash}
   {claim.role}
   {claim.sign}
   {claim.box}
   {claim.id}
   ```

4. The first valid claim wins. The issuer sends inspect with channel and verifies the returned claim signature, expiry, proof and offer binding. Compare the scanner's public identity on a trusted screen and require explicit confirmation. The issuer sends confirm with channel, claimHash (hash of the exact signed claim) and the original expiry. Only this operation commits any new registration and the channel together.
5. The scanner sends accepted with channel. Verify the returned signed confirmation against the original issuer pin, channel, claim hash and expiry before saving. If pairing fails, discard the QR and revoke any partially created channel through administration. Pair again with fresh material.

## Interactions

The signed outer JWS authenticates routing fields and the complete compact JWE in data. Use ECDH-ES with a fresh ephemeral P-256 key for each message and A256GCM content encryption, no compression. Encrypt to the pinned peer box. Verify JWS and route before decryption. Enforce the locally pinned grant before display. The relay transports ciphertext and cannot check the truthfulness or sensitivity of user-facing text.

| Operation | Sender | Fields and semantics |
| --- | --- | --- |
| request | source | channel, kind (approval or input), data encrypting a JSON object with string prompt and optional [wizard](forms-v1.md). The id identifies this interaction. |
| poll | recipient | channel. Returns the first live unanswered request. Keep one interaction active per channel for predictable ordering. |
| respond | recipient | channel, request (original id), original exp and data encrypting a JSON object with value. Use the [wizard response](forms-v1.md) for forms, otherwise boolean for approval or string for input. Null cancels either. |
| result | source | channel and request. Accept once for a matching outstanding request and exact expiry. |
| cancel | source | channel and request. Withdraw before a response arrives. Discard the local request immediately. |
| revoke | either | channel. Invalidate the pin locally and revoke the relay grant. Remove stored channel references too. |

The relay retains short-lived signed packet IDs in SQLite, checks registered keys and grants on every access and rejects duplicate answers. The Node client records received IDs in its local database before display. Java request handles only live in process memory. A restart abandons outstanding Java requests. Never accept unsolicited responses. Fail closed on uncertain delivery and issue a new interaction instead of repeating the same operation.

## Limits and recovery

One server process holds up to 1,024 offers and 2,048 encrypted requests in memory. Up to 32 unexpired requests per channel, including completed responses, and 50,000 unexpired registered packet IDs are supported. JSON requests are bounded by 16 KiB and JWS length by 15,000 characters. The v1 and v2 control routes share a 60-request per minute peer IP allowance. Include both endpoints in the budget behind NAT. A restart preserves registrations and channel grants but drops active pairings and encrypted messages.

The relay sees peer identities, grant, request type, size, timing and IPs. It can drop or delay traffic, lie about delivery or suppress revocations. It cannot be relied on to erase previously delivered data. A delayed valid message can arrive before expiry if withdrawal is suppressed. Independently check that the originating task is still live before using any answer. Revoke locally at both ends after suspected compromise. Exposure of a static decryption key may expose archived messages. This design does not provide forward secrecy or post-quantum protection. Require new keys and fresh pairing for rotation, loss, migration or recovery. A copied QR can be used to race enrolment. Never share it via an assistant, log or public link.
