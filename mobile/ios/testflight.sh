#!/bin/bash
# Runs only on a disposable GitHub-hosted macOS runner.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}"
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 1
dir="$RUNNER_TEMP/relay-signing"
kc="$dir/relay.keychain-db"
profiles="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
team=72KEGD2498
bundle=com.jadaptive.relay
archive="$RUNNER_TEMP/SecureRelay.xcarchive"
case "${1:?}" in
archive)
    : "${IOS_P12:?}" "${IOS_P12_PASSWORD:?}" "${IOS_PROFILE:?}"
    mkdir -m 700 "$dir"
    printf '%s' "$IOS_P12" | base64 -D > "$dir/dist.p12"
    printf '%s' "$IOS_PROFILE" | base64 -D > "$dir/relay.mobileprovision"
    security cms -D -i "$dir/relay.mobileprovision" > "$dir/profile.plist"
    python3 mobile/ios/export-options.py "$dir" "$team" "$bundle"
    uuid=$(cat "$dir/uuid")
    profile_name=$(plutil -extract Name raw -o - "$dir/profile.plist")
    mkdir -p "$profiles"
    cp "$dir/relay.mobileprovision" "$profiles/$uuid.mobileprovision"
    pass=$(openssl rand -hex 32)
    security create-keychain -p "$pass" "$kc"
    security set-keychain-settings -lut 3600 "$kc"
    security unlock-keychain -p "$pass" "$kc"
    security import "$dir/dist.p12" -k "$kc" -P "$IOS_P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security
    unset IOS_P12 IOS_P12_PASSWORD IOS_PROFILE
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$kc" >/dev/null
    security list-keychains -d user -s "$kc"
    security find-identity -v -p codesigning "$kc" | grep -F "Apple Distribution:"
    build=$((1000 + GITHUB_RUN_NUMBER * 100 + GITHUB_RUN_ATTEMPT))
    xcodebuild -project "$RUNNER_TEMP/ios/SecureRelay.xcodeproj" -scheme SecureRelay \
        -destination 'generic/platform=iOS' -configuration Release -archivePath "$archive" \
        DEVELOPMENT_TEAM="$team" CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="Apple Distribution" \
        INFOPLIST_FILE="$PWD/mobile/ios/TestFlight-Info.plist" \
        PROVISIONING_PROFILE_SPECIFIER="$profile_name" CURRENT_PROJECT_VERSION="$build" archive
    app="$archive/Products/Applications/SecureRelay.app"
    codesign --verify --strict "$app"
    test -f "$app/GoogleService-Info.plist"
    codesign -d --entitlements - "$app" > "$dir/entitlements.plist"
    test "$(plutil -extract aps-environment raw -o - "$dir/entitlements.plist")" = production
    test "$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.usernotifications.time-sensitive" "$dir/entitlements.plist")" = true
    test "$(plutil -extract ITSAppUsesNonExemptEncryption raw -expect bool -o - "$app/Info.plist")" = false
    ;;
upload)
    : "${ASC_KEY:?}" "${ASC_KEY_ID:?}" "${ASC_ISSUER_ID:?}"
    [[ "$ASC_KEY_ID" =~ ^[A-Z0-9]{10}$ ]]
    key="$dir/AuthKey_$ASC_KEY_ID.p8"
    printf '%s\n' "$ASC_KEY" > "$key"
    unset ASC_KEY
    trap 'rm -f "$key"' EXIT
    xcodebuild -exportArchive -archivePath "$archive" -exportPath "$dir/export" \
        -exportOptionsPlist "$dir/ExportOptions.plist" -authenticationKeyPath "$key" \
        -authenticationKeyID "$ASC_KEY_ID" -authenticationKeyIssuerID "$ASC_ISSUER_ID"
    ;;
clean)
    if [[ -f "$dir/uuid" ]]; then
        uuid=$(cat "$dir/uuid")
        [[ "$uuid" =~ ^[a-fA-F0-9-]{36}$ ]] && rm -f "$profiles/$uuid.mobileprovision"
    fi
    security delete-keychain "$kc" 2>/dev/null || true
    rm -rf "$dir"
    ;;
*) exit 2 ;;
esac
