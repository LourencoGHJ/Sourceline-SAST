import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
LAB_ROOT = PROJECT_ROOT / "examples" / "lab"
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(LAB_ROOT))

spec = importlib.util.spec_from_file_location(
    "run_simulation", LAB_ROOT / "run_simulation.py"
)
run_simulation_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_simulation_module)


class AttackSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_simulation_module.run_simulation()

    def test_lab_is_loopback_only(self):
        self.assertEqual(self.result["host"], "127.0.0.1")
        self.assertGreater(self.result["port"], 0)

        from app import make_server

        with self.assertRaises(ValueError):
            make_server(host="0.0.0.0", port=0)

    def test_controls_behave_normally(self):
        self.assertTrue(self.result["controls"]["wrong_password_denied"])
        self.assertTrue(self.result["controls"]["public_file_served"])

    def test_each_local_attack_correlates_with_a_finding(self):
        expected = {
            "Reflected XSS": ("SL-XSS-001", "CWE-79"),
            "SQL injection login bypass": ("SL-SQL-001", "CWE-89"),
            "Path traversal": ("SL-PATH-001", "CWE-22"),
        }
        self.assertEqual(len(self.result["attacks"]), 3)
        for attack in self.result["attacks"]:
            with self.subTest(attack=attack["name"]):
                rule_id, cwe = expected[attack["name"]]
                self.assertTrue(attack["succeeded"])
                self.assertTrue(attack["correlated"])
                self.assertIsNotNone(attack["finding"])
                self.assertEqual(attack["finding"].rule_id, rule_id)
                self.assertEqual(attack["finding"].cwe, cwe)

    def test_findings_point_at_the_vulnerable_sinks(self):
        lines = (LAB_ROOT / "app.py").read_text(encoding="utf-8").splitlines()
        snippets = {
            finding.rule_id: lines[finding.line - 1].strip()
            for finding in self.result["findings"]
        }
        self.assertEqual(
            set(snippets), {"SL-XSS-001", "SL-SQL-001", "SL-PATH-001"}
        )
        self.assertIn("return f\"<h1>Hello,", snippets["SL-XSS-001"])
        self.assertIn("connection.execute(query)", snippets["SL-SQL-001"])
        self.assertIn("open(PUBLIC_ROOT / filename", snippets["SL-PATH-001"])

    def test_simulation_script_is_reproducible(self):
        completed = subprocess.run(
            [sys.executable, "examples/lab/run_simulation.py"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("127.0.0.1", completed.stdout)
        self.assertIn(
            "Result: 3/3 local attacks correlated", completed.stdout
        )


if __name__ == "__main__":
    unittest.main()
