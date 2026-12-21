import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sourceline_sast import analyze_paths, analyze_source  # noqa: E402


def rules(source: str) -> list[str]:
    return [finding.rule_id for finding in analyze_source(source, "sample.py")]


class TaintTests(unittest.TestCase):
    def test_sql_injection_flow(self):
        source = """
from flask import request
user_id = request.args.get("id")
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)
"""
        findings = analyze_source(source, "sample.py")
        self.assertEqual([item.rule_id for item in findings], ["SL-SQL-001"])
        self.assertEqual(findings[0].line, 5)
        self.assertIn("request.args", findings[0].sources)
        self.assertTrue(any("query" in step for step in findings[0].flow))

    def test_parameterised_sql_and_numeric_conversion_are_safe(self):
        source = """
from flask import request
user_id = int(request.args.get("id", "0"))
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""
        self.assertEqual(rules(source), [])

    def test_xss_escape_is_contextual(self):
        vulnerable = """
from flask import request
from markupsafe import Markup
Markup(request.form["name"])
"""
        escaped = """
import html
from flask import request
from markupsafe import Markup
name = html.escape(request.form["name"])
Markup(name)
cursor.execute("SELECT " + name)
"""
        self.assertEqual(rules(vulnerable), ["SL-XSS-001"])
        self.assertEqual(rules(escaped), ["SL-SQL-001"])

    def test_command_injection_requires_shell(self):
        source = """
import os, subprocess
name = input()
os.system("echo " + name)
subprocess.run("echo " + name, shell=True)
subprocess.run(["echo", name])
"""
        self.assertEqual(rules(source), ["SL-CMD-001", "SL-CMD-001"])

    def test_code_execution_and_deserialisation(self):
        source = """
import pickle, yaml
payload = input()
eval(payload)
exec(payload)
compile(payload, "<input>", "exec")
pickle.loads(payload)
yaml.load(payload)
yaml.safe_load(payload)
yaml.load(payload, Loader=yaml.SafeLoader)
"""
        self.assertEqual(
            rules(source),
            [
                "SL-CODE-001",
                "SL-CODE-001",
                "SL-CODE-001",
                "SL-DESER-001",
                "SL-DESER-002",
            ],
        )

    def test_ssrf_and_tls_verification(self):
        source = """
import requests
from flask import request
url = request.args["url"]
requests.get(url)
requests.post(url, verify=False)
requests.get("https://example.com", verify=True)
"""
        self.assertEqual(
            rules(source), ["SL-SSRF-001", "SL-SSRF-001", "SL-TLS-001"]
        )

    def test_path_traversal_and_basename(self):
        vulnerable = "import sys\nopen(sys.argv[1])\n"
        safe = """
import os, sys
open(os.path.basename(sys.argv[1]))
"""
        self.assertEqual(rules(vulnerable), ["SL-PATH-001"])
        self.assertEqual(rules(safe), [])

    def test_xxe_and_defusedxml(self):
        vulnerable = """
import xml.etree.ElementTree as ET
ET.fromstring(input())
"""
        safe = """
from defusedxml import ElementTree
ElementTree.fromstring(input())
"""
        self.assertEqual(rules(vulnerable), ["SL-XXE-001"])
        self.assertEqual(rules(safe), [])

    def test_environment_stdin_and_django_sources(self):
        source = """
import os, sys
cursor.execute(os.getenv("QUERY"))
cursor.execute(sys.stdin.readline())
cursor.execute(request.GET["q"])
cursor.execute(request.POST.get("q"))
"""
        self.assertEqual(rules(source), ["SL-SQL-001"] * 4)

    def test_local_function_sink_and_return_value(self):
        source = """
def run(value):
    cursor.execute("SELECT " + value)

def build(value):
    return "SELECT " + value

run(input())
cursor.execute(build(input()))
"""
        self.assertEqual(rules(source), ["SL-SQL-001", "SL-SQL-001"])

    def test_attribute_and_subscript_storage(self):
        source = """
class View:
    def get(self):
        self.query = "SELECT " + input()
        cursor.execute(self.query)

data = {}
data["query"] = "SELECT " + input()
cursor.execute(data["query"])
"""
        self.assertEqual(rules(source), ["SL-SQL-001", "SL-SQL-001"])

    def test_allowlist_guard(self):
        source = """
import subprocess
action = input()
if action in {"start", "stop"}:
    subprocess.run(action, shell=True)
subprocess.run(action, shell=True)
"""
        self.assertEqual(rules(source), ["SL-CMD-001"])

    def test_reassignment_clears_taint(self):
        source = """
value = input()
value = "fixed"
eval(value)
"""
        self.assertEqual(rules(source), [])

    def test_inline_suppression(self):
        source = """
eval(input())  # sourceline: ignore[SL-CODE-001]
exec(input())  # sourceline: ignore[SL-SQL-001]
"""
        self.assertEqual(rules(source), ["SL-CODE-001"])


class PatternRuleTests(unittest.TestCase):
    def test_weak_crypto_and_random(self):
        source = """
import hashlib, random
hashlib.md5(b"data")
hashlib.sha1(b"data")
hashlib.md5(b"data", usedforsecurity=False)
hashlib.sha256(b"data")
access_token = random.randint(1, 100)
"""
        self.assertEqual(
            rules(source),
            ["SL-CRYPTO-001", "SL-CRYPTO-001", "SL-CRYPTO-002"],
        )

    def test_hardcoded_secret_is_redacted(self):
        source = 'API_TOKEN = "sk-live-1234567890"\npassword = "changeme"\n'
        findings = analyze_source(source, "settings.py")
        self.assertEqual([item.rule_id for item in findings], ["SL-SECRET-001"])
        self.assertNotIn("sk-live", findings[0].snippet)
        self.assertIn("<redacted>", findings[0].snippet)

    def test_secret_from_environment_is_safe(self):
        source = """
import os
API_TOKEN = os.environ["API_TOKEN"]
settings = {"password": os.getenv("DB_PASSWORD")}
"""
        self.assertEqual(rules(source), [])

    def test_flask_debug_and_tls_context(self):
        source = """
import ssl
app.run(debug=True)
app.run(debug=False)
context = ssl._create_unverified_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
"""
        self.assertEqual(
            rules(source),
            ["SL-DEBUG-001", "SL-TLS-001", "SL-TLS-001", "SL-TLS-001"],
        )


class ExampleTests(unittest.TestCase):
    def test_examples(self):
        vulnerable, errors = analyze_paths(
            [PROJECT_ROOT / "examples" / "vulnerable.py"]
        )
        safe, safe_errors = analyze_paths([PROJECT_ROOT / "examples" / "safe.py"])
        self.assertEqual(errors, [])
        self.assertEqual(safe_errors, [])
        self.assertEqual(len(vulnerable), 15)
        self.assertEqual(safe, [])

    def test_package_self_scan_is_clean(self):
        findings, errors = analyze_paths([PROJECT_ROOT / "sourceline_sast"])
        self.assertEqual(errors, [])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
