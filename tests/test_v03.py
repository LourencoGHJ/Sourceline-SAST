"""Tests for the v0.3.0 rules, reports, profiles, history, and autofix."""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sourceline_sast import analyze_source  # noqa: E402
from sourceline_sast.cli import main  # noqa: E402
from sourceline_sast.dependencies import analyze_dependency_file  # noqa: E402
from sourceline_sast.fixes import apply_fixes, plan_fixes  # noqa: E402
from sourceline_sast.history import (  # noqa: E402
    compare_records,
    load_history,
    record_scan,
)
from sourceline_sast.profiles import PROFILES, evaluate_profile  # noqa: E402
from sourceline_sast.reporters import (  # noqa: E402
    owasp_coverage,
    render_csv,
    render_junit,
    render_owasp_coverage,
)
from sourceline_sast.rules import OWASP_TOP_10, RULES  # noqa: E402
from sourceline_sast.scanner import scan  # noqa: E402


def rule_ids(code: str, name: str = "app.py") -> list[str]:
    return [finding.rule_id for finding in analyze_source(code, name)]


class NewRuleTests(unittest.TestCase):
    def test_jwt_none_and_verify_off(self):
        code = (
            "import jwt\n"
            "jwt.decode(token, options={'verify_signature': False})\n"
            "jwt.decode(token, key, algorithms=['none'])\n"
            "jwt.decode(token, key, algorithms=['HS256'])\n"
        )
        self.assertEqual(rule_ids(code).count("SL-JWT-001"), 2)

    def test_cors_wildcard_with_credentials_only(self):
        code = (
            "from flask_cors import CORS\n"
            "CORS(app, origins='*', supports_credentials=True)\n"
            "CORS(app, origins=['https://example.com'], supports_credentials=True)\n"
            "CORS(app, origins='*')\n"
        )
        self.assertEqual(rule_ids(code).count("SL-CORS-001"), 1)

    def test_django_cors_settings_pair(self):
        code = "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n"
        self.assertIn("SL-CORS-001", rule_ids(code, "settings.py"))
        self.assertNotIn(
            "SL-CORS-001", rule_ids("CORS_ALLOW_ALL_ORIGINS = True\n", "settings.py")
        )

    def test_cookie_flags(self):
        code = (
            "resp.set_cookie('session', value)\n"
            "resp.set_cookie('session', value, httponly=True, secure=True, "
            "samesite='Lax')\n"
            "SESSION_COOKIE_SECURE = False\n"
        )
        self.assertEqual(rule_ids(code, "settings.py").count("SL-COOKIE-001"), 2)

    def test_django_debug_and_allowed_hosts(self):
        code = "DEBUG = True\nALLOWED_HOSTS = ['*']\n"
        self.assertEqual(rule_ids(code, "settings.py").count("SL-DJANGO-001"), 2)
        safe = "DEBUG = False\nALLOWED_HOSTS = ['example.com']\n"
        self.assertNotIn("SL-DJANGO-001", rule_ids(safe, "settings.py"))

    def test_weak_flask_secret_key(self):
        code = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n"
            "app.secret_key = 'dev'\n"
            "app.config['SECRET_KEY'] = 'secret'\n"
        )
        findings = analyze_source(code)
        self.assertEqual(
            [f.rule_id for f in findings].count("SL-FLASK-001"), 2
        )
        for finding in findings:
            self.assertNotIn("dev", finding.snippet.replace("redacted", ""))

    def test_entropy_secret_redacted_and_digest_ignored(self):
        code = (
            "blob = 'aB3dF6hJ9kL2mN5pQ8rS1tV4wX7yZ0cE'\n"
            "digest = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'\n"
            "label = 'a perfectly ordinary sentence with spaces in it'\n"
        )
        findings = analyze_source(code)
        entropy = [f for f in findings if f.rule_id == "SL-SECRET-002"]
        self.assertEqual(len(entropy), 1)
        self.assertIn("<redacted>", entropy[0].snippet)
        self.assertNotIn("aB3dF6", entropy[0].snippet)

    def test_known_token_prefix(self):
        code = "value = 'ghp_1234567890abcdefghij1234567890abcd'\n"
        self.assertIn("SL-SECRET-002", rule_ids(code))


class DependencyTests(unittest.TestCase):
    def scan_text(self, name: str, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return analyze_dependency_file(path)

    def test_requirements_pinning_and_insecure_index(self):
        findings = self.scan_text(
            "requirements.txt",
            "requests>=2.0\nflask==3.0.0\ndjango\n"
            "--extra-index-url http://example.invalid/simple\n"
            "pkg @ git+https://github.com/x/y.git@main\n",
        )
        ids = [finding.rule_id for finding in findings]
        self.assertEqual(ids.count("SL-DEP-001"), 3)
        self.assertEqual(ids.count("SL-DEP-002"), 1)

    def test_pyproject_dependencies(self):
        findings = self.scan_text(
            "pyproject.toml",
            '[project]\ndependencies = ["httpx>=0.27", "click==8.1.7"]\n',
        )
        self.assertEqual([f.rule_id for f in findings], ["SL-DEP-001"])
        self.assertEqual(findings[0].line, 2)

    def test_directory_scan_includes_dependency_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / "requirements.txt").write_text("requests\n", encoding="utf-8")
            result = scan([root])
            self.assertIn(
                "SL-DEP-001", [finding.rule_id for finding in result.findings]
            )
            self.assertEqual(result.files_scanned, 2)


class OwaspAndReportTests(unittest.TestCase):
    def test_every_rule_maps_to_owasp(self):
        for rule in RULES.values():
            self.assertIn(rule.owasp, OWASP_TOP_10, rule.rule_id)

    def test_coverage_reports_uncovered_categories(self):
        rows = {row["category"]: row for row in owasp_coverage([])}
        self.assertEqual(len(rows), 10)
        self.assertTrue(rows["A04:2021"]["covered"])  # SL-QUAL-001 since v0.4
        self.assertFalse(rows["A09:2021"]["covered"])
        self.assertTrue(rows["A03:2021"]["covered"])
        self.assertIn("not covered", render_owasp_coverage([]))

    def test_csv_and_junit_reports(self):
        findings = analyze_source("eval(input())\n", "x.py")
        rows = list(csv.DictReader(io.StringIO(render_csv(findings))))
        self.assertEqual(rows[0]["rule_id"], "SL-CODE-001")
        self.assertEqual(rows[0]["owasp"], "A03:2021")
        suite = xml.etree.ElementTree.fromstring(render_junit(findings))
        self.assertEqual(suite.get("failures"), "1")
        clean = xml.etree.ElementTree.fromstring(render_junit([]))
        self.assertEqual(clean.get("failures"), "0")

    def test_finding_fix_is_structured(self):
        finding = analyze_source("import yaml\nyaml.load(input())\n")[0]
        self.assertTrue(finding.fix["autofixable"])
        self.assertIn("safe_load", finding.fix["summary"])
        self.assertEqual(finding.to_dict()["owasp"], "A08:2021")


class ProfileHistoryFixTests(unittest.TestCase):
    def test_profiles(self):
        findings = analyze_source("eval(input())\n")
        self.assertTrue(evaluate_profile(PROFILES["ci"], findings))
        self.assertTrue(evaluate_profile(PROFILES["owasp"], findings))
        self.assertTrue(evaluate_profile(PROFILES["strict"], findings))
        self.assertEqual(evaluate_profile(PROFILES["strict"], []), [])

    def test_history_record_and_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = Path(tmp) / "history.jsonl"
            record_scan(history, ["src"], analyze_source("eval(input())\n"))
            record_scan(history, ["src"], [])
            records = load_history(history)
            self.assertEqual(len(records), 2)
            comparison = compare_records(records[0], records[1])
            self.assertEqual(len(comparison["fixed"]), 1)
            self.assertEqual(comparison["new"], [])
            self.assertEqual(main(["--compare-history", str(history)]), 0)

    def test_autofix_plan_apply_and_unsafe_cases_skipped(self):
        source = (
            "import yaml\n"
            "x = yaml.load(data)\n"
            "y = yaml.load(data, Loader=CustomLoader)\n"
            "requests.get(url, verify=False)\n"
            "resp.set_cookie('s', v)\n"
            "app.run(debug=True)\n"
        )
        fixes = plan_fixes(source, "app.py")
        updated = apply_fixes(source, fixes)
        self.assertIn("yaml.safe_load(data)", updated)
        self.assertIn("yaml.load(data, Loader=CustomLoader)", updated)
        self.assertIn("verify=True", updated)
        self.assertIn("httponly=True", updated)
        self.assertIn("debug=False", updated)

    def test_cli_fix_dry_run_then_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.py"
            original = "import yaml\nx = yaml.load(data)\n"
            path.write_text(original, encoding="utf-8")
            self.assertEqual(main([str(path), "--no-config", "--fix"]), 1)
            self.assertEqual(path.read_text(encoding="utf-8"), original)
            self.assertEqual(
                main([str(path), "--no-config", "--fix", "--write"]), 0
            )
            self.assertIn("safe_load", path.read_text(encoding="utf-8"))

    def test_cli_profile_and_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.py"
            path.write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(
                main([str(path), "--no-config", "--profile", "strict"]), 0
            )
            out = Path(tmp) / "report.xml"
            self.assertEqual(
                main(
                    [str(path), "--no-config", "--format", "junit",
                     "--output", str(out)]
                ),
                0,
            )
            self.assertIn("testsuite", out.read_text(encoding="utf-8"))
            history = Path(tmp) / "h.jsonl"
            main([str(path), "--no-config", "--record-history", str(history)])
            self.assertEqual(len(load_history(history)), 1)
            payload = json.loads(history.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], "0.4.0")


if __name__ == "__main__":
    unittest.main()
