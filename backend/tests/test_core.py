import io, unittest, zipfile
from app.analyzer import analyze, scan
from app.loader import load

BAD = '''import os, pickle
API_KEY = "abc123"
q = "SELECT * FROM u WHERE n='" + name + "'"
cur.execute(q)
os.system("ping " + host)
pickle.loads(blob)
'''
GOOD = '''import os, subprocess
API_KEY = os.environ["API_KEY"]
cur.execute("SELECT * FROM u WHERE n=?", (name,))
subprocess.run(["ping", host])
'''

class Core(unittest.TestCase):
    def test_vulnerable(self):
        self.assertEqual({f["rule"] for f in analyze("a.py", BAD)[0]}, {"CG001", "CG002", "CG003", "CG005"})
        self.assertNotIn("abc123", str(scan({"a.py": BAD})))

    def test_secure(self):
        self.assertEqual(analyze("a.py", GOOD)[0], [])

    def test_zip_traversal(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z: z.writestr("../x.py", "1")
        with self.assertRaises(ValueError):
            load("x.zip", b.getvalue())
