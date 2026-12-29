#!/usr/bin/env bash
# Run in a reviewed, clean checkout of the commit to sign.
set -euo pipefail
umask 077
repo=jadaptive-ltd/secure-relay
run=${1:?Android workflow run ID required}
[[ "$run" =~ ^[0-9]+$ ]]
sha=$(git rev-parse HEAD)
[[ -z $(git status --porcelain) ]]
api="repos/$repo/actions/runs/$run"
info=$(gh api "$api" --jq '[.head_repository.full_name,.event,.path,.head_sha,.conclusion,.run_number] | @tsv')
IFS=$'\t' read -r source event workflow commit conclusion number <<< "$info"
[[ "$source" == "$repo" && "$event" == push && "$workflow" == .github/workflows/mobile.yml ]]
[[ "$commit" == "$sha" && "$conclusion" == success && "$number" =~ ^[0-9]+$ ]]
keys=${RELAY_UPLOAD_DIR:-$HOME/.config/secure-relay/android}
dest=${RELAY_OUTPUT_DIR:-$HOME/Downloads}/SecureRelay-$((1000+number))
mkdir -p "$(dirname "$dest")"
[[ ! -e "$dest" ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
artifact=$(gh api "$api/artifacts" --jq '.artifacts[] | select(.name=="SecureRelay-Android-unsigned" and .expired==false) | [.id,.digest] | @tsv')
[[ "$artifact" != *$'\n'* ]]
IFS=$'\t' read -r id digest <<< "$artifact"
[[ "$id" =~ ^[0-9]+$ ]]
gh api "repos/$repo/actions/artifacts/$id/zip" > "$tmp/artifact.zip"
[[ "sha256:$(shasum -a 256 "$tmp/artifact.zip" | cut -d' ' -f1)" == "$digest" ]]
unzip -p "$tmp/artifact.zip" app-release.aab > "$tmp/unsigned.aab"
jarsigner -keystore "$keys/upload.p12" -storepass:file "$keys/password" \
  -signedjar "$tmp/SecureRelay.aab" "$tmp/unsigned.aab" upload
jarsigner -verify -strict -keystore "$keys/upload.p12" -storepass:file "$keys/password" "$tmp/SecureRelay.aab" upload
mkdir "$dest"
mv "$tmp/SecureRelay.aab" "$dest/"
cd "$dest"
shasum -a 256 SecureRelay.aab > SHA256SUMS
printf '%s %s %s\n' "$sha" "$run" "$digest" > source.txt
echo "$dest/SecureRelay.aab"
