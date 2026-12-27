# Relay providers

The default single-user relay uses SQLite for registration, replay and channel records. Offers and encrypted requests live in bounded process memory. Run one instance per database. Existing installations keep their data and their browser paths.

## Shared storage preview

MongoDB supports v1 browser approvals and v2 paired clients. Browser links work on any replica. A change stream wakes the WebSocket owner and a 1.5 second reconciliation loop handles missed events. A disconnect invalidates outstanding links. After abrupt failure, a 45 second lease bounds detection. Reconnect and issue a fresh request if delivery is uncertain. Forms and links can contain sensitive display data. Exclude transient collections from backups. Existing v2 clients still pin peers per channel. A managed authority can supply authenticated channel bindings as described below.

Use a transaction-capable replica set or sharded deployment with unsharded relay collections. A standalone mongod is unsupported. Use one dedicated database per relay origin, with a database-scoped readWrite account that can initialise collections and indexes. Give every replica and the admin CLI the same settings.

```sh
export RELAY_STORAGE=mongo
export RELAY_MONGO_DATABASE=secure_relay
export CONTROL_ORIGIN=https://relay.example.org
export RELAY_SHARED_HOST=true
# Supply RELAY_MONGO_URI from the deployment secret store.
# Configure TLS or a trusted gateway as described in operations.md.
node src/admin.js list
```

Follow [pairing](pairing.md) for policies and invitations. New databases start closed. Switching stores starts a separate registry. There is no automatic SQLite migration. Keep clocks synchronised across replicas. An unavailable database must fail requests. There is no local fallback.

The relay uses snapshot transactions with majority writes for shared state. Expiry checks apply before TTL cleanup. Exclude transient relay collections from long-lived backups where possible. Pairing packets contain temporary credentials and request records contain encrypted messages. Permanent collections hold policy, peers and channels. Never restore stale revocations without reconciliation.

Rate limits count the transport IP across all replicas. Behind a gateway, clients can share the gateway's allowance of 60 API requests per minute. Address this before high-volume deployment. Replay capacity is partitioned into 100 buckets of 500 entries. A full partition can reject requests early.

## Embedding

```js
const {shared} = require("./src/storage");
const {server} = require("./src/server");
const provider = await shared(mongoose.connection.db, control);
const app = server({control, browser:control, sharedHost:true, provider, identity, https});
```

The embedding application owns the connection. A standalone process opens its own pool. Call app.close() before provider.close().

The optional identity object supplies two asynchronous decisions. Only literal true allows an operation. Without an override, all locally registered peers belong to one operator. Invitation policy, key checks, channel grants and revocation still apply.

- authorize(packet, operation) checks each verified v2 packet and browser offer lookup (operation "browser"). Treat client fields as untrusted assertions. Resolve permissions using authoritative key associations. A claim can involve a new peer. Browser checks may repeat during transaction retries.
- register(packet) validates external enrolment under the external policy. Bind the approval to the specific keys, role and origin. The registry checks the policy epoch again on commit. The legacy external callback is supported by the default identity provider.

Use the same identity rules on every replica. The hosted Activation adapter is tracked in [#16](https://github.com/jadaptive-ltd/secure-relay/issues/16).

## Regression test

Set RELAY_TEST_MONGO to a disposable replica set URI and run npm test. The test creates and drops a randomly named database, so use an isolated test deployment. See [the CI workflow](../.github/workflows/shared.yml) for setup. Two independent listeners use separate client pools behind a simulated HTTPS gateway. The test closes and recreates a listener during an interaction. It does not simulate a database election.

## Optional workspace identity

An injected identity may expose an asynchronous workspace(sourceSigningKey, recipientSigningKey, channelId) method. This mode requires MongoDB and external registration for both roles. Use a separate database for each authority and origin. Never mix local and hosted listeners on one registry. Hosted processes expose only v2. The standalone MongoDB server supports both protocols.

The authority approves both public keys per endpoint before signed registration. The authority must resolve live membership and authorised node allocation on every binding and channel operation. It must reject mismatches and expired grants. Ordinary offers and claims are disabled in workspace mode.

Clients fetch channel entries directly over authenticated HTTPS from their trusted authority. An entry contains origin, channel and peer (role, sign, box). The Node reference Endpoint.bind(entry) checks the origin and previous pin, sends a signed bind operation with channel and peer signing key, then pins both keys locally. Both endpoints must be registered. Revoked channels cannot be restored by binding them again. Never import entries from relay packets or untrusted links.
