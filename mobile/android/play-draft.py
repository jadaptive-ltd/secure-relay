"""Stage a signed Secure Relay bundle on Google Play internal testing."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError

HOST = "https://androidpublisher.googleapis.com"
API = "/androidpublisher/v3/applications/com.jadaptive.relay/edits"
ACCOUNT = "relay-play@jadaptive-cloud.iam.gserviceaccount.com"


def version_name(path):
    jar = Path(os.environ.get("BUNDLETOOL_JAR", Path.home()/"tools/bundletool-all-1.18.3.jar"))
    name = subprocess.check_output([
        "java", "-jar", jar, "dump", "manifest", f"--bundle={path}",
        "--xpath=/manifest/@android:versionName"
    ], text=True).strip()
    if not name or not name.isprintable():
        raise ValueError("Missing or invalid bundle version name")
    return name


def stage(bundle, call, version):
    edit = API + "/" + call("POST", API, {})["id"]
    track = edit + "/tracks/internal"
    try:
        current = call("GET", track).get("releases", [])
        if any(r["status"] != "completed" for r in current):
            raise ValueError("Resolve the existing internal release in Play Console first")
        result = call("POST", "/upload" + edit + "/bundles?uploadType=media", bundle)
        if result["sha256"].lower() != hashlib.sha256(bundle).hexdigest():
            raise ValueError("Play bundle digest mismatch")
        code = str(result["versionCode"])
        draft = {"name": f"{version} ({code})", "status": "draft", "versionCodes": [code]}
        call("PUT", track, {"track": "internal", "releases": current + [draft]})
        call("POST", edit + ":validate")
        call("POST", edit + ":commit")
        print("Internal draft saved for", draft["name"])
    except Exception:
        try:
            call("DELETE", edit)
        except Exception:
            print("Check uncommitted edit in Play Console", file=sys.stderr)
        raise


def main(path):
    keys = Path(os.environ.get("RELAY_UPLOAD_DIR", Path.home()/".config/secure-relay/android"))
    subprocess.run(["jarsigner", "-verify", "-strict", "-keystore", keys/"upload.p12",
                    "-storepass:file", keys/"password", path, "upload"], check=True)
    identity = subprocess.check_output(["gcloud", "auth", "print-access-token"], text=True).strip()
    request = Request(
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + ACCOUNT + ":generateAccessToken",
        data=json.dumps({"scope": ["https://www.googleapis.com/auth/androidpublisher"],
                         "lifetime": "600s"}).encode(),
        headers={"Authorization": "Bearer " + identity, "Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        token = json.load(response)["accessToken"]

    def call(method, endpoint, data=None):
        raw = isinstance(data, bytes)
        headers = {"Authorization": "Bearer " + token,
                   "Content-Type": "application/octet-stream" if raw else "application/json"}
        if data is not None and not raw:
            data = json.dumps(data).encode()
        req = Request(HOST + endpoint, data=data, headers=headers, method=method)
        with urlopen(req, timeout=180) as response:
            return json.loads(response.read() or b"{}")

    try:
        stage(path.read_bytes(), call, version_name(path))
    except HTTPError as exc:
        raise SystemExit(exc.read().decode()[:1000]) from None


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
