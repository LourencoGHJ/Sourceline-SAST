import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sourceline_sast.cli import main  # noqa: E402


def run_cli(arguments):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(arguments)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.vulnerable = self.root / "vuln.py"
        self.vulnerable.write_text("eval(input())\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_text_output_and_exit_code(self):
        code, output, _ = run_cli([str(self.vulnerable), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("SL-CODE-001", output)
        self.assertIn("Summary: 1 finding(s)", output)

    def test_json_output(self):
        code, output, _ = run_cli(
            [str(self.vulnerable), "--no-config", "--format", "json"]
        )
        payload = json.loads(output)
        self.assertEqual(code, 1)
        self.assertEqual(payload["tool"], "sourceline-sast")
        self.assertEqual(payload["summary"]["total"], 1)
        self.assertEqual(payload["findings"][0]["rule_id"], "SL-CODE-001")
        self.assertIn("fingerprint", payload["findings"][0])

    def test_sarif_output(self):
        code, output, _ = run_cli(
            [str(self.vulnerable), "--no-config", "--format", "sarif"]
        )
        payload = json.loads(output)
        self.assertEqual(code, 1)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Sourceline SAST")
        self.assertEqual(run["results"][0]["ruleId"], "SL-CODE-001")
        location = run["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["region"]["startLine"], 1)

    def test_fail_on_never_and_min_severity(self):
        code, _, _ = run_cli(
            [str(self.vulnerable), "--no-config", "--fail-on", "never"]
        )
        self.assertEqual(code, 0)
        medium = self.root / "medium.py"
        medium.write_text("import random\naccess_token = random.random()\n", encoding="utf-8")
        code, output, _ = run_cli(
            [str(medium), "--no-config", "--min-severity", "high"]
        )
        self.assertEqual(code, 0)
        self.assertIn("No findings", output)

    def test_missing_path_and_syntax_error_exit_two(self):
        code, _, _ = run_cli([str(self.root / "missing.py"), "--no-config"])
        self.assertEqual(code, 2)
        broken = self.root / "broken.py"
        broken.write_text("def broken(:\n", encoding="utf-8")
        code, output, _ = run_cli([str(broken), "--no-config"])
        self.assertEqual(code, 2)
        self.assertIn("syntax error", output)

    def test_exclude_and_disable(self):
        package = self.root / "pkg"
        package.mkdir()
        (package / "skip_me.py").write_text("eval(input())\n", encoding="utf-8")
        code, output, _ = run_cli(
            [str(package), "--no-config", "--exclude", "skip_me.py"]
        )
        self.assertEqual(code, 0)
        self.assertIn("No findings", output)
        code, output, _ = run_cli(
            [str(self.vulnerable), "--no-config", "--disable", "SL-CODE-001"]
        )
        self.assertEqual(code, 0)
        self.assertIn("No findings", output)

    def test_toml_config(self):
        config = self.root / "sourceline.toml"
        config.write_text(
            'format = "json"\nfail_on = "never"\ndisabled_rules = []\n',
            encoding="utf-8",
        )
        code, output, _ = run_cli([str(self.vulnerable), "--config", str(config)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["summary"]["total"], 1)

    def test_json_config_and_invalid_rule(self):
        config = self.root / "config.json"
        config.write_text('{"disabled_rules": ["SL-NOPE-999"]}', encoding="utf-8")
        code, _, error = run_cli([str(self.vulnerable), "--config", str(config)])
        self.assertEqual(code, 2)
        self.assertIn("unknown rule", error)

    def test_baseline_round_trip(self):
        baseline = self.root / "baseline.json"
        code, _, _ = run_cli(
            [
                str(self.vulnerable),
                "--no-config",
                "--write-baseline",
                str(baseline),
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(baseline.is_file())
        code, output, _ = run_cli(
            [str(self.vulnerable), "--no-config", "--baseline", str(baseline)]
        )
        self.assertEqual(code, 0)
        self.assertIn("1 suppressed by baseline", output)

    def test_output_file_and_list_rules(self):
        report = self.root / "report.json"
        code, output, _ = run_cli(
            [
                str(self.vulnerable),
                "--no-config",
                "--format",
                "json",
                "--output",
                str(report),
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(output, "")
        self.assertEqual(json.loads(report.read_text())["summary"]["total"], 1)
        code, output, _ = run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("SL-SSRF-001", output)

    def test_module_entry_point(self):
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "sourceline_sast",
                str(self.vulnerable),
                "--no-config",
                "--format",
                "json",
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(json.loads(completed.stdout)["summary"]["total"], 1)


if __name__ == "__main__":
    unittest.main()
