import os, unittest
from unittest.mock import patch
from app import ai
from app.explain import explain, parameterize

F = dict(rule="CG002", title="SQL", cwe="CWE-89", file="a.py", line=3, recommendation="r",
         evidence="""cur.execute(f"SELECT * FROM u WHERE n = '{name}'")""")
ENV = {"AI_PROVIDER": "ollama", "AI_MODEL": "m"}

class Explain(unittest.TestCase):
    def test_rewrite(self):
        out = explain(F)
        self.assertEqual(out["kind"], "line")
        self.assertIn("n = ?", out["suggestion"])
        self.assertIn("(name,)", out["suggestion"])

    def test_unsafe_rewrite_refused(self):
        self.assertIsNone(parameterize('c.execute(f"SELECT * FROM {table}")'))
        self.assertIsNone(parameterize("not python ("))

    def test_redacted_and_unknown_rule(self):
        out = explain({**F, "rule": "B999", "evidence": "[REDACTED]"})
        self.assertEqual((out["kind"], out["suggestion"]), ("example", ""))

    def test_no_provider(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIn("No AI", ai.enrich(F)[1])

    def test_provider_failures(self):
        for effect in (OSError("sk-secret"), ["not json"], ['{"explanation": 1}']):
            with patch.dict(os.environ, ENV), patch.object(ai, "complete", side_effect=effect):
                result, error = ai.enrich(F)
                self.assertIsNone(result)
                self.assertNotIn("sk-secret", error)
