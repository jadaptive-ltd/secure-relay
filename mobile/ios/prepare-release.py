"""Prepare a disposable copy of the Xcode project for the hosted TestFlight build."""
import plistlib
import re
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
        if "App.swift" in line:
            out.write(line.replace("App.swift", "HostedPush.swift")
                      .replace("A134045B5113EB3E0C1B31C6", "FA1000000000000000000004")
                      .replace("1AE9742D19A96F1F5ABFAFAF", "FA1000000000000000000005"))
        if "RelayForm.html" in line:
            out.write(line.replace("RelayForm.html", "GoogleService-Info.plist")
                      .replace("text.html", "text.plist.xml")
                      .replace("BB5688A4B78EA9CC2C5C151B", "B824B732084FF8AF050FF26E")
                      .replace("D7BA3DAAF4D596939ED579F1", "DAF82310CB20CA9533E26877"))
            extra += 1
if extra != 4:
    sys.exit("Unexpected Xcode resources layout")

# Keep Firebase out of standalone and screenshot builds.
text = project.read_text()
package = "FA1000000000000000000001"
product = "FA1000000000000000000002"
link = "FA1000000000000000000003"
for anchor, addition in [
    ("objects = {", f"""
        {package} = {{isa = XCRemoteSwiftPackageReference; repositoryURL = "https://github.com/firebase/firebase-ios-sdk.git"; requirement = {{kind = exactVersion; version = 12.12.0; }}; }};
        {product} = {{isa = XCSwiftPackageProductDependency; package = {package}; productName = FirebaseMessaging; }};
        {link} = {{isa = PBXBuildFile; productRef = {product}; }};
    """),
    ("isa = PBXProject;", f"\n\t\t\tpackageReferences = ({package},);"),
    ("isa = PBXNativeTarget;", f"\n\t\t\tpackageProductDependencies = ({product},);"),
]:
    if text.count(anchor) != 1:
        sys.exit("Unexpected Xcode project layout")
    text = text.replace(anchor, anchor + addition)
# Scope archive settings to the app. Global provisioning/profile overrides
# also reach Swift package resource bundles, which cannot use app profiles.
anchor = "PRODUCT_BUNDLE_IDENTIFIER = com.jadaptive.relay;"
if text.count(anchor) != 2:
    sys.exit("Unexpected app target settings")
text = text.replace(anchor, anchor + """
                PROVISIONING_PROFILE_SPECIFIER = "$(RELAY_PROFILE)";
                CODE_SIGN_STYLE = "$(RELAY_STYLE)";
                CODE_SIGN_IDENTITY = "$(RELAY_IDENTITY)";
                DEVELOPMENT_TEAM = "$(RELAY_TEAM)";
                INFOPLIST_FILE = "$(RELAY_INFO)";
""")
text, versions = re.subn(r"CURRENT_PROJECT_VERSION = [0-9]+;", 'CURRENT_PROJECT_VERSION = "$(RELAY_BUILD)";', text)
if versions != 2:
    sys.exit("Unexpected version settings")
phase = text.index("isa = PBXFrameworksBuildPhase;")
files = text.index("files = (", phase) + len("files = (")
project.write_text(text[:files] + f"\n\t\t\t\t{link}," + text[files:])
swiftpm = project.parent / "project.xcworkspace/xcshareddata/swiftpm"
swiftpm.mkdir(parents=True, exist_ok=True)
shutil.copyfile(source / "Hosted.resolved", swiftpm / "Package.resolved")
