# Secure Relay internal distribution

Use Actions → TestFlight → Run workflow from `main` in the official repository.
This is an explicit release action. Simulator CI and pull requests do not sign
or upload. The marketing version comes from the Release configuration. The
build number includes the workflow run number and attempt, so a rerun gets
a fresh number. Only run the latest release revision.

## Provisioning

1. Enable Associated Domains, Push Notifications and Time Sensitive Notifications
   on the explicit App ID `com.jadaptive.relay`.
2. Create an Apple Distribution certificate using a CSR generated outside the
   repository. Export the certificate with its matching private key in a
   password-protected PKCS#12 file.
3. Create an App Store Connect profile for that App ID and certificate.
   Regenerate it when capabilities or signing certificates change.
4. Configure the GitHub environment `testflight` with a deployment branch rule
   limited to `main`. Restrict who can approve deployments before adding secrets.
5. Set the following environment secrets through GitHub's secure UI or
   `gh secret set --env testflight` using standard input. Never commit signing
   material or include it in build artifacts.

| Secret | Value |
|---|---|
| IOS_P12 | Base64 of the distribution PKCS#12 file |
| IOS_P12_PASSWORD | Password for the PKCS#12 file |
| IOS_PROFILE | Base64 of the App Store Connect provisioning profile |
| ASC_KEY_ID | App Store Connect team API key ID |
| ASC_ISSUER_ID | Issuer UUID for the team key |
| ASC_KEY | Original PEM contents of the App Store Connect .p8 key |

The repository secret `RELAY_IOS_FIREBASE` contains the iOS Firebase client
plist. Do not use an APNs signing key or service account file. The hosted
project links Firebase Messaging and includes the plist and entitlements.
Configure a production APNs key for this bundle in the matching Firebase project.

## Check push delivery on a physical device

Pair a Jadaptive workspace, enable Request notifications and accept the system
prompt. Confirm that Settings allows Time Sensitive Notifications. Lock the
device and send a Playground request. Check for a generic alert with no
request content. Tap to fetch the live queue. Repeat with a request answered
elsewhere before opening the alert and verify no stale form is shown.
Turn alerts off while online and verify a new request only appears on open.
Standalone builds and QR pairings use foreground polling.

The upload uses Xcode's App Store Connect export destination. Check processing
and export compliance in App Store Connect before assigning the build to an
internal TestFlight group. Uploading does not submit an App Store release.

The hosted archive merges `TestFlight-Info.plist` into the generated Info.plist.
Jadaptive has declared that this version uses no non-exempt encryption.
Reassess this declaration when changing cryptography or bundled dependencies.
The workflow checks the signed archive for the Boolean value before upload.
