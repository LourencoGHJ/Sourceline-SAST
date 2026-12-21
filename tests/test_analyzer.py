import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from icebreaker_rebuilt import analyze_paths, analyze_source  # noqa: E402
from icebreaker_rebuilt.cli import main  # noqa: E402


def rules(source: str) -> list[str]:
    return [finding.rule_id for finding in analyze_source(source, "sample.py")]


class AnalyzerTests(unittest.TestCase):
    def test_sql_injection_via_fstring_and_assignment(self):
        source = """
from flask import request
user_id = request.args.get("id")
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)
"""
        findings = analyze_source(source, "sample.py")
        self.assertEqual([f.rule_id for f in findings], ["IB-SQL-001"])
        self.assertEqual(findings[0].line, 5)
        self.assertIn("request.args", findings[0].sources)
        self.assertTrue(any("query" in step for step in findings[0].flow))

    def test_parameterized_sql_is_safe(self):
        source = """
from flask import request
user_id = request.args.get("id")
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""
        self.assertEqual(rules(source), [])

    def test_xss_and_html_escape(self):
        vulnerable = """
from flask import request
from markupsafe import Markup
name = request.form["name"]
page = Markup("<b>" + name + "</b>")
"""
        safe = """
import html
from flask import request
from markupsafe import Markup
name = html.escape(request.form["name"])
page = Markup("<b>" + name + "</b>")
"""
        self.assertEqual(rules(vulnerable), ["IB-XSS-001"])
        self.assertEqual(rules(safe), [])

    def test_command_injection_requires_shell_context(self):
        vulnerable = """
import os
import subprocess
name = input()
os.system("echo " + name)
subprocess.run("echo " + name, shell=True)
"""
        safe = """
import subprocess
name = input()
subprocess.run(["echo", name])
"""
        self.assertEqual(rules(vulnerable), ["IB-CMD-001", "IB-CMD-001"])
        self.assertEqual(rules(safe), [])

    def test_eval_exec_pickle_and_yaml(self):
        source = """
import pickle
import yaml
payload = input()
eval(payload)
exec(payload)
pickle.loads(payload)
yaml.load(payload)
yaml.safe_load(payload)
yaml.load(payload, Loader=yaml.SafeLoader)
"""
        self.assertEqual(
            rules(source),
            ["IB-CODE-001", "IB-CODE-001", "IB-DESER-001", "IB-DESER-002"],
        )

    def test_path_traversal_and_basename(self):
        vulnerable = """
import sys
path = sys.argv[1]
open(path)
"""
        safe = """
import os
import sys
path = os.path.basename(sys.argv[1])
open(path)
"""
        self.assertEqual(rules(vulnerable), ["IB-PATH-001"])
        self.assertEqual(rules(safe), [])

    def test_environment_source_and_call_propagation(self):
        source = """
import os
value = str(os.environ.get("QUERY", "")).strip()
cursor.raw("SELECT " + value)
"""
        self.assertEqual(rules(source), ["IB-SQL-001"])

    def test_local_function_interprocedural_sink(self):
        source = """
def run_query(value):
    cursor.execute("SELECT " + value)

run_query(input())
"""
        self.assertEqual(rules(source), ["IB-SQL-001"])

    def test_sanitizer_is_contextual(self):
        source = """
import html
name = html.escape(input())
cursor.execute("SELECT " + name)
"""
        self.assertEqual(rules(source), ["IB-SQL-001"])

    def test_examples(self):
        vulnerable, errors = analyze_paths([PROJECT_ROOT / "examples" / "vulnerable.py"])
        safe, safe_errors = analyze_paths([PROJECT_ROOT / "examples" / "safe.py"])
        self.assertEqual(errors, [])
        self.assertEqual(safe_errors, [])
        self.assertGreaterEqual(len(vulnerable), 10)
        self.assertEqual(safe, [])

    def test_cli_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vuln.py"
            target.write_text("eval(input())\n", encoding="utf-8")

            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "icebreaker_rebuilt",
                    str(target),
                    "--format",
                    "json",
                ],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 1)
            payload = json.loads(completed.stdout)
            self.assertEqual(payload["summary"]["total"], 1)
            self.assertEqual(payload["findings"][0]["rule_id"], "IB-CODE-001")

            self.assertEqual(main([str(target), "--fail-on", "never"]), 0)
            self.assertEqual(main([str(Path(tmp) / "missing.py")]), 2)


if __name__ == "__main__":
    unittest.main()
