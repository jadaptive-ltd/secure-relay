# Self-hosted pairing

Use [the standalone TLS deployment](../README.md#docker). Build the Phase 2 checkout, keeping both configured origins. V2 clients use the control origin. They do not need an Activation account. V1 browser credentials and registration commands remain separate. V2 is a developer preview for trusted installations.

## Bootstrap

Both v2 policies start disabled. Run these commands in a private administrative session. The issue command prints a single-use five-minute secret. Never paste keys, QR payloads or invitations into chat.

```sh
docker exec relay node src/admin.js policy source invitation
docker exec relay node src/admin.js policy recipient pairing
docker exec relay node src/admin.js issue source
```

Enrol the source using the Java or Node client. Once registered, lock further source enrolment.

```sh
docker exec relay node src/admin.js policy source disabled
docker exec relay node src/admin.js list
```

This leaves recipient pairing available. To require administrative approval for both roles, use invitation for the recipient and register it before scanning. Pairing can also run in reverse with a registered Node recipient issuing the offer and source policy set to pairing. The Java SDK implements the initiating source role.

To disable a channel or peer, supply its channel ID or complete public signing key from list to `docker exec relay node src/admin.js disable ID`. Revoke the same pin on both clients. Keep state directories private and outside the repository. Use a separate database for each Node identity. Do not use in-memory state in production.

For embedded deployments the server constructor accepts an asynchronous `external(packet)` verifier. Configure the role as external, validate the packet's token through your trusted identity service, bind authorisation to the specific role, keys and origin, and return literal true only on approval. No verifier is configured in the stock image, so external denies registration there. Ongoing external entitlement synchronisation is outside this milestone.

## Node reference flow

Install with npm ci. The following snippets run in trusted source and recipient processes with the same configured control origin. Import from [client.js](../src/v2/client.js). Each process should load its own keys from protected storage, generating once with generateIdentity. Securely store the resulting signing and encryption PEMs before enrolment. All asynchronous snippets assume a surrounding async function.

```js
const {Endpoint,generateIdentity} = require("./src/v2/client");
const source = new Endpoint(origin,"source",sourceKeys,sourceDatabase);
await source.register(invitation); // first enrolment only
const {channel,png} = await source.offerImage("approval");
```

Show png locally. The recipient decodes the QR on its own device. Its consent function must show the peer and grant and return true only on user approval. Display recipient.me.sign locally for comparison on the source.

```js
const recipient = new Endpoint(origin,"recipient",recipientKeys,recipientDatabase);
const channel = await recipient.claim(scannedText,confirmIssuer);
```

After the claim, run `await source.confirm(channel,confirmRecipient)` with an explicit key comparison, then `await recipient.accept(channel)` on the other device. Store the channel ID. Node persists peer pins in SQLite. A native scanner and mobile prompts are planned for Phase 3.

```js
// Source
const request = await source.request(channel,"approval","Restart staging?");
// Recipient
const task = await recipient.poll(channel);
if (task) await recipient.respond(channel,task.id,await askHuman(task));
// Source
const result = await source.result(channel,request);
if (result?.value === true) await performStillPendingOperation();
```

Poll at a conservative interval, stopping on completion, expiry or errors. A null result means no answer yet. A null value means cancellation. Do not log decrypted values. Call close on shutdown. For full test fixtures see [Node tests](../test/v2.test.js) and [Java interoperability](../integration/paired.cjs).

## Java SDK

The [Apache-licensed SDK](../sdk-java/src/main/java/com/jadaptive/relay/RelaySource.java) targets Java 17+. Install locally with `mvn -f sdk-java/pom.xml install`. Use Maven coordinates `com.jadaptive:secure-relay-client:0.2.0-SNAPSHOT`. CI also uploads a snapshot JAR, POM, source and licence as the secure-relay-java-sdk artifact. The JAR needs the POM dependencies. There is no Maven Central release.

Use Identity.generate once per installation. Persist both private JWKs and the Channel record using protected storage. Use register, offer and confirm as demonstrated in [PairSource](../examples/maverick/PairSource.java). Call approval or input, retain the Request in memory and poll result until the Optional is populated or the operation expires. A cancelled answer is distinct from a negative approval. Call cancel on withdrawal. Delete durable pins on revocation, including when the remote revoke call fails.

## Verification

Run `npm test`, `docker build -t secure-relay:phase2 .` and `npm run paired` with Docker, Maven, Node 24, OpenSSL and a JDK on PATH. The disposable Docker test generates a real QR matrix, decodes it and runs both clients using loopback TLS. The older v1 browser suite still requires JDK 25. See [Maverick SSH MCP integration](../examples/maverick/README.md).

## Temporary browser QR display

On an explicitly shared HTTPS origin, a source can add `browser: true` to its signed offer and present a private link of the form `/pair#ticket.secret`. The page clears the fragment, computes the ticket commitment locally and posts only that commitment to `/pair/offer`. It renders the original QR with the signed packet in a local canvas. The server stops returning the packet on claim, expiry or source revocation. Only the source can confirm the device.

Use this mode only if you trust the relay and its gateway to deliver the page code. Keep the whole link private. Anyone with it can attempt to claim the offer. Check the phone key independently before confirming. The local QR option avoids this additional browser trust. Refreshing the page after the fragment is stripped requires opening the private link again before expiry.
