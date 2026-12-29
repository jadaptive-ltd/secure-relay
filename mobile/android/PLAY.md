# Secure Relay for Google Play

The Android workflow builds com.jadaptive.relay with a version code of
1000 plus the workflow run number. Update versionName in app/build.gradle.kts
when the product version changes. Keep the same workflow and check Play's
highest code before migrating CI. Reruns have the same code. Use a new
push for each new upload.

## Sign a reviewed build

Use a trusted Mac with Bash, the JDK, shasum, unzip, and authenticated gh.
Keep the PKCS12 upload keystore (alias upload) and its one-line password
in a private directory as upload.p12 and password. The default directory is
~/.config/secure-relay/android. Restrict the directory to the owner and back
it up in a company vault. Never put either file in Git or workflow artifacts.

Review the commit and workflow before running scripts with access to keys.
From a clean checkout of that commit, run the following with the numeric
Android run ID from GitHub Actions.

    bash mobile/android/sign-release.sh RUN_ID

Only successful push runs for the checked-out SHA qualify. The script checks
the artifact digest and signed bundle and writes SecureRelay.aab, SHA256SUMS
and source.txt under ~/Downloads/SecureRelay-CODE. It refuses to overwrite
an existing output. RELAY_UPLOAD_DIR and RELAY_OUTPUT_DIR override the
key directory and output parent respectively.

## First Play release

Create an internal test release manually. Use Google Play App Signing with
a Google-generated signing key and upload the signed AAB. Record the Play
app signing SHA-256 fingerprint for activation.jadaptive.com assetlinks.json.
The upload certificate and debug certificate cannot verify Play installs.
Use a separate test phone or retire existing registrations before removing
a debug install. Verify pairing, biometric approvals and HTTPS links on a
Play-installed build before wider distribution.

## Subsequent internal drafts

Release names use only the signed bundle version and Play version code,
for example `0.4.0 (1028)`. Install Google's bundletool JAR at
`~/tools/bundletool-all-1.18.3.jar` or set BUNDLETOOL_JAR to its location.
The script reads versionName directly from the signed manifest.

Enable Android Publisher and IAM Credentials APIs. Grant the operator permission
to mint short-lived tokens on the dedicated service account in play-draft.py.
Grant that account app-specific read and testing release access in Play Console.
No JSON key is needed. With an active gcloud login and a fresh signed bundle run

    python3 mobile/android/play-draft.py ~/Downloads/SecureRelay-CODE/SecureRelay.aab

Avoid concurrent Console edits. The script checks the signature, preserves
completed internal releases, refuses an existing draft, compares the uploaded
digest and validates before committing. Review and roll out manually in Play
Console. Run python3 mobile/android/test_play_draft.py for offline tests.
