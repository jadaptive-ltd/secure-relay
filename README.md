# Secure Relay

A self-hosted service for approvals and confidential input. No Jadaptive account or external identity service is required.

**Phase 3 developer preview.** V2 pairs independent endpoints and encrypts both directions. The v1 browser flow remains available separately. Review the [milestones](https://github.com/jadaptive-ltd/secure-relay/milestones) before deploying.

## Documentation

- [Form and wizard specification](docs/forms-v1.md) covers conditional pages, validation, command review and SDK examples. Try the [certificate wizard](examples/certificate.json).

- [Identity and storage](docs/providers.md) covers single-user operation and the MongoDB preview for clustered v2 relays.

- [Jadaptive Secure Relay for iOS and Android](mobile/README.md) covers native builds, pairing, device recovery and test coverage.
- [Pairing and SDK setup](docs/pairing.md) covers independent registration policies, QR enrolment and Java and Node examples.
- [Protocol v2](docs/protocol-v2.md) specifies the wire format, threat model, recovery and encryption limits.
- [Maverick SSH MCP example](examples/maverick/README.md) provides a single-operator integration.
- [Protocol v1](docs/protocol-v1.md) covers enrolment, frames, response handling and limits.
- [Operations](docs/operations.md) covers TLS passthrough, administration, backups, upgrades, migration and regression tests.
- [Standalone relay CI](https://github.com/jadaptive-ltd/secure-relay/actions/workflows/phase1.yml) runs Node.js, Java, browser and Docker checks.

## Licensing

The Secure Relay server and applications, including the browser app, use the [GNU GPL version 3 only](LICENSE) (`GPL-3.0-only`). This is the default for project code.

The reusable SDK code uses the [Apache License 2.0](LICENSES/Apache-2.0.txt) (`Apache-2.0`). In this checkout that covers the [reference client](src/secureRelay/client.mjs) and [shared encryption module](src/secureRelay/crypto.mjs).

The [form engine](src/forms/engine.cjs) uses Apache 2.0. The [Java SDK](sdk-java/), [Maverick example](examples/maverick/), [paired client](src/v2/client.js) and [v2 wire helpers](src/v2/wire.js) use Apache 2.0. Third-party components retain their respective licences.

## Run locally

Use Node.js 24 with npm and OpenSSL 3 or later on PATH. The full integration suite also requires JDK 25 and Playwright browsers. Run `npm ci` and `npm test`. The tests generate temporary TLS material and use loopback connections. Run `npm run build` after browser changes.

## Docker

For a single public hostname and TLS termination at a private gateway, see [Portainer with Aegis](deploy/README.md). The default deployment below uses separate origins.

Build from this checkout. Configure two distinct hostnames pointing to the same service, with a trusted certificate covering both. The example binds to loopback for testing. Adjust DNS, firewall and TLS passthrough for a remote deployment. Preserve Host and WebSocket upgrade headers. Keep URL paths, headers, bodies and CLI secrets out of logs.

```sh
docker build -t secure-relay:phase1 .
docker run -d --name relay -p 127.0.0.1:8443:8443 \
  -v relay-data:/data -v "$PWD/tls:/tls:ro" \
  -e CONTROL_ORIGIN=https://control.example.org:8443 \
  -e BROWSER_ORIGIN=https://relay.example.org:8443 \
  -e TLS_KEY=/tls/key.pem -e TLS_CERT=/tls/fullchain.pem \
  secure-relay:phase1
```

UID 1000 needs read access to the TLS files and write access to the private data volume. Keep TLS material outside source control. The standalone process reads the same environment variables with optional RELAY_DB and RELAY_HOST overrides. It listens on port 8443.

## V1 browser registration

Source enrolment starts closed. Use a fresh source UUID and a private administrator terminal. The invite command prints a single-use secret valid for five minutes. Deliver it privately to that source.

```sh
SOURCE_ID=$(uuidgen)
echo "$SOURCE_ID"
docker exec relay node src/admin.js registration open
docker exec relay node src/admin.js invite "$SOURCE_ID"
```

Use the reference client in `src/secureRelay/client.mjs`. Create a persistent Ed25519 key pair on the source, instantiate RelayClient with the control origin, exact UUID and key pair, then call enrol once with the invitation. Store the private key securely. Subsequent connections use connect with a message handler. See `test/standalone.test.js` for an executable interaction.

After successful enrolment, close registration and add the intended browser recipient.

```sh
docker exec relay node src/admin.js registration close
docker exec relay node src/admin.js recipient "$SOURCE_ID" alice
```

Closing registration invalidates all unused source invitations. Existing sources can reconnect. The recipient command prints a random password once. Give it privately to Alice. Open the interaction URL from the source and use Alice's credentials at the browser's HTTP Basic prompt over TLS. Browsers can cache credentials, so use a dedicated browser profile and avoid shared sessions.

Each username belongs to one source. All registered recipients for that source can answer any of its requests if they have the link. Use one recipient per source when individual isolation is needed. Profile-targeted requests are rejected until a routing provider is available. V2 pairing uses a separate registry and is described in the pairing guide.

```sh
docker exec relay node src/admin.js remove alice
docker exec relay node src/admin.js revoke "$SOURCE_ID"
```

Revocation denies future access checks. Re-enrol with a fresh UUID. SQLite persists registrations and hashed credentials. Requests and tickets live in memory and are lost on restart. Stop the container before taking a consistent volume backup. Protect backups like the live registry.

## V1 trust boundary

The relay sees the request form and serves browser code. Use a trusted operator and source. The browser encrypts responses for the source, but a compromised server could replace browser code. This version does not provide independently verified endpoint pairing. Never treat a request link alone as proof of origin.

The server accepts an injected provider with enrol, authenticate, permits and authorize methods. The local implementation uses SQLite. Challenge and ticket lifetimes are 30 seconds each. Requests last 5–300 seconds. The protocol does not forward arbitrary network connections.

### One link for a paired workspace

For hosted requests the source publishes both the authenticated browser share and the encrypted device request. The verified HTTPS app link uses
`https://activation.jadaptive.com/relay/request#<request>.<capability>`.
Each component is 43 base64url characters. The app selects the first component using the signed recipient poll with optional `request`. The relay only returns an unanswered request on that channel. The landing page uses the second component to open the authenticated share at the fixed relay origin. Treat the whole URL as sensitive. Neither opening a link nor receiving a notification claims a request.

Only the first complete, validated response accepted by the source for the current challenge counts. Device results are polled, so tap order is not guaranteed. Partial inputs are never combined. A device win sends a `claimed` frame with the original share id and challenge to stop browser input pending the usual outcome or retry. A browser win cancels the device request. Closing a tab does nothing. Explicit cancellation and the original deadline apply to both channels. An unpaired workspace uses the browser share directly.
