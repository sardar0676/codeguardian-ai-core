import ast, shutil, sqlite3, unittest
from unittest.mock import patch
from app import analyzer, patches as P

HEAD = "def f(cur, name):\n    "
VULN = HEAD + """cur.execute(f"SELECT * FROM users WHERE name = '{name}'")\n"""
SAFE = 'cur.execute("SELECT * FROM users WHERE name = :name", {"name": name})'
FPREFIX = SAFE.replace('("SELECT', '(f"SELECT')
CONSTS = ["""cur.execute("SELECT * FROM users WHERE role = 'admin'")""",
          'cur.execute("SELECT * " + "FROM " + "users")']

def rules(line):
    return [f["rule"] for f in analyzer.scan({"a.py": HEAD + line + "\n"})["findings"]]

def run(replacement):
    c = sqlite3.connect(":memory:")
    P.init(c)
    P.save_sources(c, 1, {"a.py": VULN})
    with patch.object(analyzer, "bandit", return_value=([], None)):
        finding = analyzer.scan({"a.py": VULN})["findings"][0]
    pid = P.create(c, 1, 0, finding, replacement)["id"]
    P.decide(c, pid, "accept"); P.apply(c, pid)
    return P.verify(c, pid)["verification"]

class Normalize(unittest.TestCase):
    def test_only_placeholder_free_fstrings_change(self):
        self.assertEqual(analyzer.plain_fstrings(FPREFIX), SAFE)
        for keep in ('x = f"{a}"', 'x = f"{{a}}"', 'x = f"SELECT {a!r:>3}"'):
            self.assertEqual(analyzer.plain_fstrings(keep), keep)
        src = 'x = rf"a\\d" F\'b\'\ny = f"""c\nd"""'
        out = analyzer.plain_fstrings(src)
        value = lambda s: [ast.literal_eval(n) if isinstance(n, ast.Constant) else "".join(v.value for v in n.values)
                           for n in (a.value for a in ast.parse(s).body)]
        self.assertEqual(value(src), value(out))

class AstRule(unittest.TestCase):
    def test_sql(self):
        self.assertTrue(analyzer.analyze("a.py", VULN)[0])
        for line in [SAFE, FPREFIX, *CONSTS]:
            self.assertEqual(analyzer.analyze("a.py", HEAD + line)[0], [], line)

class Verification(unittest.TestCase):
    def fake(self, rule, cwe):
        def bandit(files):
            if "{name}" in files["a.py"]: return [], None
            return [dict(file="a.py", line=2, rule=rule, title=rule, severity="medium", cwe=cwe,
                         source="bandit", recommendation="", evidence="")], None
        with patch.object(analyzer, "bandit", bandit):
            return run(SAFE)

    def test_same_weakness_is_not_resolved(self):
        v = self.fake("B608", "CWE-89")
        self.assertEqual((v["passed"], v["original_resolved"]), (False, False))

    def test_unrelated_new_finding_still_fails(self):
        v = self.fake("B999", "CWE-1")
        self.assertEqual((v["passed"], v["original_resolved"], len(v["introduced"])), (False, True, 1))

@unittest.skipUnless(shutil.which("bandit"), "Bandit not installed")
class RealBandit(unittest.TestCase):
    def test_parameterized_queries_are_clean(self):
        for line in [SAFE, FPREFIX, *CONSTS[:1]]:
            self.assertNotIn("B608", rules(line), line)

    def test_injection_still_detected(self):
        self.assertTrue({"CG002", "B608"} & set(rules("""cur.execute(f"SELECT * FROM t WHERE n = '{name}'")""")))
        self.assertIn("B608", rules('q = f"SELECT * FROM t WHERE n = {name}"'))

    def test_reported_patch_passes(self):
        v = run(FPREFIX)
        self.assertTrue(v["passed"], v["reason"])
