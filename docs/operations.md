# Operating a standalone relay

Start with the [Docker setup and registration commands](../README.md). This version runs as a single process. Use one persistent local volume per server. Do not load balance independent replicas or share a database across relay processes. Requests and connections live in memory.

## TLS and proxies

For a shared origin or private gateway listener see [the gateway deployment](../deploy/README.md). The following instructions describe default TLS passthrough.

Point the control and browser names at the relay. Give the process a private key and certificate chain valid for both hostnames, readable by the container's UID 1000. Mount these read-only. Use a dedicated browser origin and keep other applications off both hosts.

For a proxy on the same machine as the loopback-bound Docker example, this NGINX stream configuration passes encrypted TCP through to the relay. It requires the stream module, an unused listener and DNS for both names. Put this at the top level of the NGINX configuration.

```nginx
stream {
    server {
        listen 443;
        proxy_pass 127.0.0.1:8443;
        proxy_timeout 20m;
    }
}
```

For an external listener on port 443, configure both origins without a port or trailing slash. Do not send PROXY protocol headers. The service expects TLS directly and ignores forwarded identity headers. It rate limits the TCP peer, so this example pools client IP limits. Use network-level controls upstream as needed. Avoid logging request paths or credentials. Plan a restart to reload renewed certificates.

## Administration

Keep Docker and volume access restricted to administrators. CLI output for invite and recipient is confidential. A five-minute invitation can be replaced after expiry. Closing registration cancels pending invitations. Reopening permits administrators to issue new ones. It never enables anonymous self-enrolment.

A source UUID is case-sensitive. Preserve the exact value. If a private key is lost, revoke the source, create a new UUID and key pair, then provision recipients again. Remove old recipient names before reusing them. To rotate a browser password, remove and recreate that recipient. Issue distinct names per source. Revocation blocks subsequent authorisation checks. It cannot recover data already delivered.

## Backup and upgrade

1. Drain active interactions and note the running image digest, environment, mounts, TLS paths and network bindings. Stop the container. Do not delete the volume.
2. Snapshot the complete stopped data volume, including SQLite side files. Keep an encrypted backup and record subsequent revocations separately. Back up source private keys independently under the source owner's control.
3. Build a uniquely tagged replacement from a reviewed commit. Run the regression suite and Docker smoke test first. Test the new image against a restored copy of the volume on an isolated network. Verify file ownership and the expected registration policy.
4. Start the replacement with the original volume and origins. Confirm that an enrolled source reconnects, a registered recipient can answer a synthetic request and an unknown source is denied.
5. For rollback, stop the replacement and restore the previous snapshot and image as a pair. Reapply any later revocations and invalidate pending invitations before restoring traffic. Never assume an older snapshot reflects current permissions.

## Migration limits

There is no automatic conversion of hosted accounts, device keys, workspace grants, sessions, push subscriptions or pending interactions. Use fresh standalone enrolment and local recipient credentials. Do not copy hosted databases, licence files or signing keys. The v1 browser path and the separate v2 paired API share a process. See [v2 registration](pairing.md) for independent source and recipient policies. Requests with profile or service routing are rejected. Hosted integration and native applications are later milestones.

## Verification

Use Node.js 24, OpenSSL 3 or later, JDK 25 including keytool and Docker. The CI reference environment is Ubuntu 24.04. On Linux install Playwright system packages with the documented Playwright installer if required.

```sh
npm ci
npm test
npx playwright install --only-shell chromium firefox webkit
npm run integration
docker build -t secure-relay:phase1 .
sh integration/docker.sh
```

The browser harness uses temporary loopback certificates and synthetic input. Java trusts the test certificate through a disposable trust store. The Docker check creates and removes its own volume and container. It checks non-root execution, registration closure, enrolment, reconnection after restart and refusal of an unregistered source. The integration test verifies actual Chromium-to-Java delivery plus independent Chromium, Firefox and WebKit flows. It does not certify native Safari, mobile OS integration or a specific third-party application.
