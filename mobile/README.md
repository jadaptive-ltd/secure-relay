# Jadaptive Secure Relay for iOS and Android

These GPL-3.0-only apps are v2 recipients. Use a test relay and disposable data until physical-device checks are complete. The apps check for requests while open. For Command Bridge, choose **Connect to relay** and **Jadaptive hosted relay** to open Activation on your phone. For a standalone server, use QR pairing. Android and hosted iOS builds offer optional alerts for Jadaptive hosted workspaces on Firebase-configured builds.

<img src="screenshots/ios-home.png" width="270" alt="iOS first launch"> <img src="screenshots/ios-input.png" width="270" alt="iOS confidential input with a synthetic request">

## Pair a phone

1. Set up the [v2 relay and source](../docs/pairing.md) on an HTTPS control origin trusted by the phone. Register the Java or Node source, then disable further source registrations if desired. Set the recipient policy to `pairing`.
2. On the source, display a fresh v2 QR code. Use `approval` for yes/no requests, `input` for private text, or `both` if necessary. Keep the QR private.
3. Open Secure Relay and choose **Connect to relay**, then **Scan pairing code**. Check the origin, source signing key and requested access against the trusted application. Give it a distinctive local name and select **Allow and pair**.
4. Compare the device signing key shown on the phone with the claim on the source. Confirm there before the offer expires. Repeat for additional sources or relays.
5. Keep the app open. Check the local name, origin, prompt and deadline. Approving or sending prompts for biometrics when available. Without biometric hardware or enrolment, tapping the action sends the response directly. Denying sends false and cancelling private input sends null. The app clears private input on backgrounding. An unanswered request can return while valid. If delivery is uncertain, request a fresh interaction.

### Android on a private LAN

The Java source can sign a self-signed TLS leaf into the pairing offer with `tlsLeaf` (base64url DER). This Android build checks validity, the self-signature and the hostname and uses a separate trust store for that pairing. Verify the displayed SHA-256 fingerprint against the trusted source before allowing pairing. Use a non-CA server certificate with a matching IP or DNS subject alternative name, up to 900 bytes of DER. Re-pair when replacing this certificate. iOS currently requires normal system trust.

See [Maverick SSH MCP setup](https://github.com/jadaptive-ltd/maverick-ssh-mcp/blob/44c5b1f/docs/SECURE-RELAY.md) for the command-line options and Docker Compose configuration.

## Remove or replace a device

**Remove** deletes the local pairing and attempts signed channel revocation. If offline, disable the channel at the relay and remove the source pin. For a lost phone, disable its registered identities at each relay, remove the corresponding pins and pair again. A new installation cannot recover the old keys from the relay.

Each origin and channel gets distinct keys. iOS stores CryptoKit private key material in the unlocked, device-only Keychain. Android uses Android Keystore signing and agreement keys. For a positive response the app uses enrolled biometrics where available. Android prefers strong biometrics and accepts other supported biometric sensors if no strong biometric is set up. There is no device PIN or passcode fallback. Cancelling or failing a prompt, biometric lockout and unexpected verification errors do not authorise a response. This check is local to the app. The source receives a signed response and no biometric attestation.

## Build and test

[Android CI](../.github/workflows/mobile.yml) publishes a debug APK and an unsigned release bundle. [iOS CI](../.github/workflows/ios.yml) publishes a simulator application. These are development builds. For a physical iPhone, open `ios/SecureRelay.xcodeproj` in Xcode, select your development team and run on iOS 17+. Android requires API 31+, compile SDK 35, Java 17 and Gradle 8.11.1.

Run from the repository root with Node 24. The generator writes disposable private keys to a local build directory. Never package or publish the fixture. Regenerate the fixture before each local test run.

```sh
npm ci
mkdir -p mobile/android/build
D=mobile/android/build
node mobile/shared/fixture.cjs "$D/fixture.json"
gradle -p mobile/android :app:assembleDebug :app:testDebugUnitTest --rerun-tasks
node mobile/shared/fixture.cjs check "$D/fixture.json" "$D/reply"
# With an unlocked Android test emulator
gradle -p mobile/android :app:connectedDebugAndroidTest
# On macOS
swiftc mobile/ios/Relay/Wire.swift mobile/shared/main.swift -o "$D/interop"
"$D/interop" "$D/fixture.json" "$D/swift-reply"
node mobile/shared/fixture.cjs check "$D/fixture.json" "$D/swift-reply"
```

The shared tests check QR proof, request decryption, tamper and expiry rejection, then have the reference source verify and decrypt the native reply. Android instrumentation separately exercises signing and key agreement in Android Keystore, isolation, replay state and key removal.

Before release, test both platforms on physical devices with real cameras, both with and without biometrics enrolled. Verify that an explicit approval succeeds without enrolment and cancellation of an authentication prompt sends nothing. Check refusal, cancellation, lock and unlock, process termination, relay revocation, expired requests and two identically named sources on different relays. Test each grant with the Java and Node sources. Never use production credentials for these checks.

## Jadaptive workspace

Choose **Connect to relay**, then **Jadaptive hosted relay**. Tap the
12-character workspace code to copy it. Check or edit the phone name that will be shared with Activation. Choose **Next**, sign in to Activation
if prompted, select the intended workspace, paste the code you copied from your own phone and choose **Connect phone**. If the five-minute request
expires, use **Workspace setup** on the existing entry and tap **Next** again. Confirm only an enrolment you initiated. Return to the app
and keep it open for approvals. These builds poll in the foreground.
The app refreshes the authorised node list from Activation so newly assigned
nodes can use the same registration.

After setup, the home screen shows each workspace or standalone relay and
its connection status. A registered workspace with no assigned nodes has
no sources to poll. Use the menu beside **Secure Relay** to **Connect another relay**.
Use the connection’s **…** menu to remove it from this phone.

To retire a device, remove its registration at /customer/relay in Activation
before deleting it locally. Local deletion alone leaves the server binding in
place. Standalone relays continue to use QR pairing. Keep existing installs
and their keys intact when testing preview builds. If Android reports a
signing conflict, use another device or emulator instead of uninstalling.

## App and notification icons

The full-bleed master is `relay-icon.svg`. Export at 1024 × 1024 in RGB without alpha for the iOS AppIcon catalogue. iOS uses the app icon for notifications. Android uses separate adaptive foreground and background layers, with a monochrome layer on API 33 and above. Use `R.drawable.ic_stat_relay` for the notification small icon. The manifest also declares it as the Firebase Messaging default for future integration. Standalone connections continue polling.

## Hosted Android and iOS alerts

For local Android builds place the matching Firebase client configuration in
`android/app/google-services.json` before Gradle configuration. The official
push workflow uses the RELAY_ANDROID_FIREBASE Actions secret. Never put
sender credentials in the Android project or client configuration.

On the managed Mongo relay set RELAY_FCM_PROJECT and supply Application
Default Credentials with FCM send permission. A mounted service account
file can be referenced by GOOGLE_APPLICATION_CREDENTIALS. Leave
RELAY_FCM_PROJECT unset to disable registration and sending.

For iOS, see [TestFlight setup](ios/TESTFLIGHT.md). Hosted builds use
Firebase Messaging with APNs. Alerts are marked time-sensitive and contain
only a generic prompt. iOS controls delivery and Focus preferences.

After pairing, enable Request notifications and grant notification permission.
The app signs a push operation with the workspace recipient key. The fcm
field is the current token or an empty string to unsubscribe. Registrations
expire after 30 days without renewal. The app checks for changes while open
and renews every 12 hours of elapsed time on the next foreground check.
A token change while closed can delay alerts until the app is reopened.
The sole data field is event=pending. Delivery is best effort. Open the app
to check live requests, including when a notification expires or is missed.
