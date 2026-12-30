import os, sqlite3, unittest
from app import patches as P
from app.analyzer import scan
from app.loader import load

SRC = "import hashlib\ndef f(d):\n    return hashlib.md5(d).hexdigest()\n"

class Patches(unittest.TestCase):
    def setUp(self):
        self.c = sqlite3.connect(":memory:")
        P.init(self.c)
        P.save_sources(self.c, 1, {"a.py": SRC})
        self.f = next(f for f in scan({"a.py": SRC})["findings"] if f["rule"] == "CG006")

    def run_patch(self, replacement=None):
        p = P.create(self.c, 1, 0, self.f, replacement)
        P.decide(self.c, p["id"], "accept")
        P.apply(self.c, p["id"])
        return P.verify(self.c, p["id"])

    def test_pass_and_original_preserved(self):
        out = self.run_patch()
        self.assertEqual(out["status"], "verification_passed")
        self.assertIn("    return hashlib.sha256", out["working"])
        self.assertEqual(P._sources(self.c, 1)["a.py"], SRC)

    def test_unfixed_and_introduced_fail(self):
        self.assertEqual(self.run_patch("return hashlib.sha1(d).hexdigest()")["status"], "verification_failed")

    def test_state_rules(self):
        p = P.create(self.c, 1, 0, self.f)
        with self.assertRaises(P.PatchError): P.apply(self.c, p["id"])
        P.decide(self.c, p["id"], "reject")
        with self.assertRaises(P.PatchError): P.decide(self.c, p["id"], "accept")

    def test_invalid_patches(self):
        for bad in ("return (", "return os.getcwd()", "pass  # nosec"):
            with self.assertRaises(P.PatchError): self.run_patch(bad)
            self.c.execute("DELETE FROM patches")

    def test_changed_source_and_unknown_path(self):
        p = P.create(self.c, 1, 0, self.f)
        P.decide(self.c, p["id"], "accept")
        self.c.execute("UPDATE scan_sources SET content='x = 1'")
        with self.assertRaises(P.PatchError): P.apply(self.c, p["id"])
        with self.assertRaises(P.PatchError): P.create(self.c, 1, 1, {**self.f, "file": "../../etc/passwd"})

    def test_code_never_executed(self):
        self.run_patch("return open('pwned_marker', 'w')")
        self.assertFalse(os.path.exists("pwned_marker"))
