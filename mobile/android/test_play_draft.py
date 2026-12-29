import hashlib
import runpy
import unittest
from pathlib import Path

stage = runpy.run_path(str(Path(__file__).with_name("play-draft.py")))["stage"]


class DraftTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.current = [{"status": "completed", "versionCodes": ["8"]}]
        self.digest = hashlib.sha256(b"bundle").hexdigest()

    def call(self, method, url, data=None):
        self.calls.append((method, url, data))
        if url.endswith("/edits"):
            return {"id": "123"}
        if method == "GET":
            return {"releases": self.current}
        if "/bundles?" in url:
            return {"versionCode": 9, "sha256": self.digest}
        return {}

    def test_internal_only(self):
        stage(b"bundle", self.call, "0.4.0")
        self.assertEqual([c[0] for c in self.calls], ["POST","GET","POST","PUT","POST","POST"])
        _, url, data = self.calls[3]
        self.assertTrue(url.endswith("/tracks/internal"))
        self.assertEqual(data["releases"], self.current + [{"name":"0.4.0 (9)","status":"draft","versionCodes":["9"]}])
        self.assertTrue(self.calls[-2][1].endswith(":validate"))
        self.assertTrue(self.calls[-1][1].endswith(":commit"))

    def test_preserve_draft(self):
        self.current[0]["status"] = "draft"
        with self.assertRaises(ValueError):
            stage(b"bundle", self.call, "0.4.0")
        self.assertEqual([c[0] for c in self.calls], ["POST","GET","DELETE"])

    def test_wrong_digest(self):
        self.digest = "bad"
        with self.assertRaises(ValueError):
            stage(b"bundle", self.call, "0.4.0")
        self.assertEqual([c[0] for c in self.calls], ["POST","GET","POST","DELETE"])


if __name__ == "__main__":
    unittest.main()
