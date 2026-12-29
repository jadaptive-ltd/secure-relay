# Portainer and Aegis Android preview

This example targets Docker Standalone on Linux amd64 with one trusted Maverick operator. The stack uses local preview tags. Keep automatic image pulling off. It leaves the MCP listener on host loopback and only the relay on the existing gateway network. Choose a private Docker network shared with Aegis. Do not expose the unencrypted relay backend to the Internet.

## Images and stack

1. Import both images on the Docker endpoint. With shell access, run `docker load -i relay-images.tar.gz`. To build from source instead, use `docker build -t secure-relay:gateway-preview .` here and `docker/relay/build.sh` in the [Maverick feature checkout](https://github.com/jadaptive-ltd/maverick-ssh-mcp/tree/feature/secure-relay) with its Java and Maven prerequisites.
2. In Portainer add a stack named `relay`. Paste [portainer.yaml](portainer.yaml). Set `AEGIS_NETWORK` to the existing Docker network name and set `MCP_TOKEN` to a fresh high-entropy secret such as the output of `openssl rand -hex 32`. Restrict access to Portainer and Docker administrators. This token is for MCP access, separate from enrolment. The container also supports a mounted MCP_TOKEN_FILE instead.
3. Deploy. Maverick waits for its first pairing. Preserve both volumes across upgrades. Use one replica of each service. A relay restart clears pending prompts.
4. Configure the Aegis virtual host `relay.jadaptive.io` with a valid public HTTPS certificate. Forward POST `/api/v2/secure-relay` and the `/pair` page and its `/pair/*` assets and lookup route unchanged to `http://jadaptive-secure-relay:8443`. Keep the original Host header. Preserve browser Origin on the pairing lookup. Do not inject Origin into API traffic, rewrite paths, redirect or require interactive gateway login. Exclude headers, request bodies and URLs from request logs. The relay counts requests by proxy peer IP so apply per-client limits at the gateway. Allow DNS resolution and HTTPS access to the public origin from both the Maverick container and phone.
5. Verify an empty JSON POST from a trusted workstation. Expect HTTP 403 with a JSON denial. A 404 suggests Host or routing issues. The root URL has no enrolment page.

```sh
curl -i -H 'Content-Type: application/json' -d '{}' https://relay.jadaptive.io/api/v2/secure-relay
```

## Enrol, pair and test

Use a trusted terminal on the Docker host. Check the actual container names in Portainer. For stack `relay` they will typically be as below. The script opens invitation-only source registration briefly and pipes a one-use invitation straight into Maverick. It closes source registration on exit and leaves recipient pairing enabled. Use it on a dedicated new relay. Changing policies invalidates outstanding invitations.

```sh
sh register.sh relay-relay-1 relay-maverick-1
docker exec -it relay-maverick-1 maverick --secure-relay-pair-browser
```

Open the private link on your computer and scan the browser QR with the [Android preview](https://github.com/jadaptive-ltd/secure-relay/actions/runs/52137029592/artifacts/17986504186). Use `--secure-relay-pair` instead for an entirely local QR. Check the origin, signing key and grant, choose a local name and tap **Allow and pair**. Compare the device signing key and confirm on the terminal. The offer expires after two minutes. A trusted public gateway certificate needs no local certificate option.

Keep the phone app open. To trigger a harmless five-minute approval without making an SSH connection, run

```sh
docker exec relay-maverick-1 maverick --secure-relay-test
```

The expected result is `Test approved.` or `Test declined.` Repeat after restarting the stack to verify persistence. Maverick serves HTTP at `127.0.0.1:7693/mcp` on the Docker host after pairing. Use an SSH tunnel for an external desktop client. Do not publish this listener as a relay path.

## Browser support

The existing v1 browser protocol can run on the same host. In that case also proxy `/s/`, `/secure-relay.js`, `/style.css` and `/api/v1/secure-relay/` with WebSocket upgrade support. Preserve Authorization and Origin headers and use a dedicated hostname with no other apps. Browser recipients need their own v1 credentials. The Android Maverick provider cannot issue v1 links. Never silently reroute a mobile approval to a browser.
