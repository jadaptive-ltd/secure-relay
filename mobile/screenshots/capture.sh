#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
[[ "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ]]
project=$(node mobile/screenshots/prepare.mjs)
gradle -p "$project" --console=plain :app:assembleDebug -PrelayVersionCode="$CODE"
apk="$project/app/build/outputs/apk/debug/app-debug.apk"
aapt=$(find "$ANDROID_HOME/build-tools" -name aapt | sort -V | tail -1)
permissions=$("$aapt" dump permissions "$apk")
[[ "$permissions" != *android.permission.INTERNET* ]]
adb install "$apk"
adb shell wm size 1080x1920
adb shell wm density 344
adb shell settings put system font_scale 1
adb shell settings put global sysui_demo_allowed 1
adb shell am broadcast -a com.android.systemui.demo -e command enter
adb shell am broadcast -a com.android.systemui.demo -e command clock -e hhmm 0941
adb shell am broadcast -a com.android.systemui.demo -e command notifications -e visible false
adb shell am broadcast -a com.android.systemui.demo -e command battery -e level 100 -e plugged false
adb shell am broadcast -a com.android.systemui.demo -e command network -e wifi show -e level 4
mkdir -p store/originals
declare -A expected=(
  [01-command]="Block once" [02-input]="Send securely" [03-host]="Deny"
  [04-rule]="Confirm permanent approval" [05-workspace]="No pending requests"
  [06-connect]="Scan pairing code"
)
for scene in 01-command 02-input 03-host 04-rule 05-workspace 06-connect; do
  adb shell am start -S -W -n com.jadaptive.relay.preview/com.jadaptive.relay.MainActivity --es scene "$scene"
  sleep 4
  adb shell uiautomator dump /sdcard/screen.xml
  adb exec-out cat /sdcard/screen.xml > "$project/ui.xml"
  grep -q 'text="Secure Relay"' "$project/ui.xml" || { adb logcat -d -s AndroidRuntime:E | tail -30; exit 1; }
  grep -Fq "${expected[$scene]}" "$project/ui.xml" || { echo "Missing content for $scene"; cat "$project/ui.xml"; exit 1; }
  adb exec-out screencap -p > "store/originals/$scene.png"
done
