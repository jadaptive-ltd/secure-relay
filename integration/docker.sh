#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
dir=$(mktemp -d)
volume=$(docker volume create)
cid=
cleanup() {
 if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null; fi
 docker volume rm "$volume" >/dev/null
 rm -f "$dir/key" "$dir/cert"
 rmdir "$dir"
}
trap cleanup EXIT
openssl req -x509 -nodes -days 1 -newkey rsa:2048 -keyout "$dir/key" -out "$dir/cert" -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
cid=$(docker create -v "$volume:/data" -e CONTROL_ORIGIN=https://127.0.0.1:8443 -e BROWSER_ORIGIN=https://localhost:8443 -e TLS_KEY=/data/key -e TLS_CERT=/data/cert secure-relay:phase1)
docker run --rm -i -v "$volume:/data" secure-relay:phase1 sh -c 'umask 077; cat >/data/key' <"$dir/key"
docker run --rm -i -v "$volume:/data" secure-relay:phase1 sh -c 'cat >/data/cert' <"$dir/cert"
docker start "$cid"
sleep 1
probe() {
  docker exec -i -e NODE_EXTRA_CA_CERTS=/data/cert "$cid" node --input-type=module - "$1" <integration/container.mjs
}
probe bootstrap
docker restart "$cid"
sleep 1
probe reconnect
docker exec -e NODE_EXTRA_CA_CERTS=/data/cert "$cid" node -e 'fetch("https://127.0.0.1:8443/api/v1/secure-relay/challenge",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({instanceId:"00000000-aaaa-bbbb-cccc-000000000001"})}).then(r=>{console.log(r.status);if(r.status!==403)process.exitCode=1})'
echo SMOKE_OK
