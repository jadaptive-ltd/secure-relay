#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
tmp=$(mktemp -d)
device=''
cleanup() {
  if [[ -n "$device" ]]; then
    xcrun simctl shutdown "$device" || true
    xcrun simctl delete "$device" || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
cp -R mobile/ios "$tmp/ios"
swift="$tmp/ios/Relay/App.swift"
# In the copy only, replace link handlers and polling with deterministic state.
perl -0777 -i -pe 's/        \.onOpenURL .*?(?=        \.sheet\(isPresented:\$scanning)/        .onAppear { showStoreScene() }\n/s or die "Review Home lifecycle anchors"' "$swift"
sed -i '' 's/"preview":false/"preview":ProcessInfo.processInfo.environment["RELAY_SCENE"] == "04-rule"/' "$swift"
echo >> "$swift"
cat mobile/appstore/Scenes.swift.inc >> "$swift"
id=com.jadaptive.relay.storepreview
xcodebuild -quiet -project "$tmp/ios/SecureRelay.xcodeproj" -scheme SecureRelay \
  -configuration Debug -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$tmp/build" PRODUCT_BUNDLE_IDENTIFIER="$id" CODE_SIGNING_ALLOWED=NO build
app="$tmp/build/Build/Products/Debug-iphonesimulator/SecureRelay.app"
runtime=$(xcrun simctl list runtimes -j | node -e '
const all=JSON.parse(require("fs").readFileSync(0)).runtimes
const ios=all.filter(r=>r.isAvailable && r.identifier.includes(".iOS-") && parseInt(r.version)>=18)
console.log(ios.sort((a,b)=>a.version.localeCompare(b.version,"en",{numeric:true})).at(-1).identifier)')
for model in iPhone iPad; do
  type=iPhone-16-Pro
  if [[ "$model" = iPad ]]; then type=iPad-Pro-13-inch-M4-8GB; fi
  device=$(xcrun simctl create "Relay-$model" "com.apple.CoreSimulator.SimDeviceType.$type" "$runtime")
  xcrun simctl boot "$device"
  xcrun simctl bootstatus "$device" >/dev/null
  xcrun simctl install "$device" "$app"
  xcrun simctl status_bar "$device" override --time 09:41 --batteryLevel 100 --wifiBars 3
  mkdir -p "store/$model/originals"
  for scene in 01-command 02-input 03-host 04-rule 05-workspace 06-connect; do
    echo "$model $scene"
    SIMCTL_CHILD_RELAY_SCENE="$scene" xcrun simctl launch --terminate-running-process "$device" "$id"
    if [[ "$scene" == 01-command ]]; then sleep 14; else sleep 6; fi
    xcrun simctl io "$device" screenshot "store/$model/originals/$scene.png"
  done
  xcrun simctl shutdown "$device"
  xcrun simctl delete "$device"
  device=''
done
