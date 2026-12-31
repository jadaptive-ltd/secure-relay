"""Prepare a disposable copy of the Xcode project for the hosted TestFlight build."""
import plistlib
import shutil
import sys
from pathlib import Path

source = Path(__file__).resolve().parent
dest = Path(sys.argv[1])
firebase = plistlib.loads(sys.stdin.buffer.read())
if firebase.get("BUNDLE_ID") != "com.jadaptive.relay" or not all(
    firebase.get(key) for key in ("GOOGLE_APP_ID", "GCM_SENDER_ID", "PROJECT_ID", "API_KEY")
):
    sys.exit("Missing or mismatched Firebase client configuration")
shutil.copytree(source / "SecureRelay.xcodeproj", dest / "SecureRelay.xcodeproj")
shutil.copytree(source / "Relay", dest / "Relay")
(dest / "Relay/GoogleService-Info.plist").write_bytes(plistlib.dumps(firebase))
entitlements = dest / "Relay/SecureRelay.entitlements"
caps = plistlib.loads(entitlements.read_bytes())
caps["aps-environment"] = "production"
caps["com.apple.developer.usernotifications.time-sensitive"] = True
entitlements.write_bytes(plistlib.dumps(caps))

# Add the file only to this release project. Simulator and community builds
# do not need a Firebase configuration.
project = dest / "SecureRelay.xcodeproj/project.pbxproj"
lines = project.read_text().splitlines(keepends=True)
extra = 0
with project.open("w") as out:
    for line in lines:
        out.write(line)
        if "RelayForm.html" in line:
            out.write(line.replace("RelayForm.html", "GoogleService-Info.plist")
                      .replace("text.html", "text.plist.xml")
                      .replace("BB5688A4B78EA9CC2C5C151B", "B824B732084FF8AF050FF26E")
                      .replace("D7BA3DAAF4D596939ED579F1", "DAF82310CB20CA9533E26877"))
            extra += 1
if extra != 4:
    sys.exit("Unexpected Xcode resources layout")
