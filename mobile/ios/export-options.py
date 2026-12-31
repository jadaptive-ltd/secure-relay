"""Check the decoded App Store profile and configure manual distribution."""
import datetime
import plistlib
import sys
import uuid
from pathlib import Path

directory = Path(sys.argv[1])
team, bundle = sys.argv[2:]
profile = plistlib.loads((directory / "profile.plist").read_bytes())
ent = profile["Entitlements"]
if (team not in profile["TeamIdentifier"]
        or ent.get("application-identifier") != team + "." + bundle
        or ent.get("get-task-allow", True)
        or not ent.get("beta-reports-active")
        or profile.get("ProvisionsAllDevices")
        or "ProvisionedDevices" in profile):
    sys.exit("Expected a Secure Relay App Store Connect profile")
if profile["ExpirationDate"].replace(tzinfo=datetime.timezone.utc) <= datetime.datetime.now(datetime.timezone.utc):
    sys.exit("Expired distribution profile")
if (ent.get("aps-environment") != "production"
        or not ent.get("com.apple.developer.associated-domains")
        or not ent.get("com.apple.developer.usernotifications.time-sensitive")):
    sys.exit("Enable push, associated domains and time-sensitive notifications, then regenerate the profile")
identifier = str(uuid.UUID(profile["UUID"])).upper()
options = {
    "destination": "upload",
    "method": "app-store-connect",
    "signingStyle": "manual",
    "signingCertificate": "Apple Distribution",
    "teamID": team,
    "manageAppVersionAndBuildNumber": False,
    "provisioningProfiles": {bundle: identifier},
}
(directory / "ExportOptions.plist").write_bytes(plistlib.dumps(options))
(directory / "uuid").write_text(identifier)
