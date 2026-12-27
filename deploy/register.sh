#!/bin/sh
set -eu
relay=${1:?Supply the relay container name}
mcp=${2:?Supply the Maverick container name}
shift 2
admin() { docker exec "$relay" node src/admin.js "$@"; }
admin policy recipient pairing
trap 'admin policy source disabled' EXIT
admin policy source invitation
admin issue source | docker exec -i "$mcp" maverick --secure-relay-register "$@"
docker exec "$mcp" maverick --secure-relay-status
