import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from sourceline_sast import analyze_paths, analyze_source  # noqa: E402
from sourceline_sast.cli import main  # noqa: E402


def rules(source: str) -> list[str]:
    return [finding.rule_id for finding in analyze_source(source, "sample.py")]


class FrameworkFixtureTests(unittest.TestCase):
    def fixture_rules(self, name: str) -> list[str]:
        findings, errors = analyze_paths(
            [PROJECT_ROOT / "tests" / "fixtures" / name]
        )
        self.assertEqual(errors, [])
        return [finding.rule_id for finding in findings]

    def test_flask_fixtures(self):
        self.assertEqual(
            self.fixture_rules("flask_vulnerable.py"),
            [
                "SL-SQL-001",
                "SL-XSS-001",
                "SL-SQL-001",
                "SL-SSRF-001",
                "SL-CMD-001",
            ],
        )
        self.assertEqual(self.fixture_rules("flask_safe.py"), [])

    def test_django_fixtures(self):
        self.assertEqual(
            self.fixture_rules("django_vulnerable.py"),
            [
                "SL-SQL-001",
                "SL-XSS-001",
                "SL-DESER-001",
                "SL-SSRF-001",
            ],
        )
        self.assertEqual(self.fixture_rules("django_safe.py"), [])


class AdversarialTaintTests(unittest.TestCase):
    def test_import_aliases_and_sanitizers(self):
        source = """
import subprocess as sp
import requests as rq
from flask import request as req
from html import escape as esc
from markupsafe import Markup

sp.run(req.args["cmd"], shell=True)
rq.get(req.args["url"])
Markup(esc(req.args["name"]))
"""
        self.assertEqual(rules(source), ["SL-CMD-001", "SL-SSRF-001"])

    def test_methods_route_params_globals_and_closures(self):
        source = """
query = input()

class View:
    def run(self, value):
        cursor.execute(value)

    def get(self, request):
        self.run(request.GET["q"])

@app.route("/users/<name>")
def detail(name):
    cursor.execute(name)
    cursor.execute(query)

def outer():
    value = input()
    def inner():
        cursor.execute(value)
    inner()
"""
        self.assertEqual(rules(source), ["SL-SQL-001"] * 4)

    def test_tuple_unpacking_and_container_mutation(self):
        source = """
safe, dangerous = "fixed", input()
eval(safe)
eval(dangerous)
items = []
items.append(input())
eval(items[0])
"""
        self.assertEqual(rules(source), ["SL-CODE-001", "SL-CODE-001"])

    def test_http_url_argument_and_fixed_host(self):
        source = """
import httpx
import requests

requests.request("GET", input())
httpx.AsyncClient().get(input())
requests.get("https://example.com/search", params={"q": input()})
requests.get("https://example.com/" + input())
"""
        self.assertEqual(rules(source), ["SL-SSRF-001", "SL-SSRF-001"])

    def test_keyword_and_pathlib_sinks(self):
        source = """
import subprocess
from pathlib import Path

subprocess.run(args=input(), shell=True)
open(file=input())
Path(input()).read_text()
"""
        self.assertEqual(
            rules(source),
            ["SL-CMD-001", "SL-PATH-001", "SL-PATH-001"],
        )

    def test_early_exit_allowlists(self):
        source = """
import subprocess
from urllib.parse import urlparse
import requests

action = input()
if action not in {"start", "stop"}:
    raise SystemExit
subprocess.run(action, shell=True)

url = input()
if urlparse(url).hostname not in ALLOWED_HOSTS:
    raise SystemExit
requests.get(url)
"""
        # ALLOWED_HOSTS is intentionally undefined in the snippet; static
        # analysis must still recognise the named constant pattern only when
        # it is defined, so this case is covered by the framework fixtures.
        self.assertEqual(rules(source), ["SL-SSRF-001"])

    def test_route_return_xss(self):
        source = """
from flask import request

@app.route("/")
def view():
    return f"<h1>{request.args['name']}</h1>"
"""
        self.assertEqual(rules(source), ["SL-XSS-001"])

    def test_starlette_json_source(self):
        source = """
async def view(request):
    data = await request.json()
    cursor.execute(data["q"])
"""
        self.assertEqual(rules(source), ["SL-SQL-001"])

    def test_sqlalchemy_text_is_reported_once(self):
        source = """
from sqlalchemy import text as sql_text
conn.execute(sql_text("SELECT " + input()))
"""
        self.assertEqual(rules(source), ["SL-SQL-001"])

    def test_repeated_helper_calls_do_not_explode(self):
        source = "def f0(value):\n    return value\n"
        for index in range(1, 18):
            source += (
                f"def f{index}(value):\n"
                f"    return f{index - 1}(value) + f{index - 1}(value)\n"
            )
        source += "eval(f17(input()))\n"
        started = time.monotonic()
        self.assertEqual(rules(source), ["SL-CODE-001"])
        self.assertLess(time.monotonic() - started, 2.0)


class PatternRegressionTests(unittest.TestCase):
    def test_secret_placeholders_and_metadata_names(self):
        source = """
API_KEY = "your_api_key_here"
TOKEN = "test-token-123456"
token_type = "quoted-string"
password_hint = "mother-maiden-name"
"""
        self.assertEqual(rules(source), [])

    def test_secret_keyword_and_environment_fallback(self):
        source = """
import os
connect(password="real-looking-password-123")
API_TOKEN = os.getenv("API_TOKEN", "fallback-token-123456")
HOME = os.getenv("HOME", "/home/example-user")
"""
        self.assertEqual(rules(source), ["SL-SECRET-001", "SL-SECRET-001"])

    def test_random_only_in_security_context(self):
        source = """
import random
colour = random.choice(["red", "blue"])
boundary_token = random.randrange(1000000)
access_token = random.randint(100000, 999999)
"""
        self.assertEqual(rules(source), ["SL-CRYPTO-002"])

    def test_hashlib_new_and_assignment_patterns(self):
        source = """
import hashlib
import requests

hashlib.new("md5", b"data")
app.debug = True
session = requests.Session()
session.verify = False
"""
        self.assertEqual(
            rules(source),
            ["SL-CRYPTO-001", "SL-DEBUG-001", "SL-TLS-001"],
        )


class CliRegressionTests(unittest.TestCase):
    def test_duplicate_paths_are_scanned_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vuln.py"
            target.write_text("eval(input())\n", encoding="utf-8")
            findings, errors = analyze_paths(
                [target, Path(tmp) / "./vuln.py", tmp]
            )
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 1)

    def test_bom_and_declared_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            bom = Path(tmp) / "bom.py"
            bom.write_bytes(b"\xef\xbb\xbfeval(input())\n")
            latin = Path(tmp) / "latin.py"
            latin.write_bytes(
                "# -*- coding: latin-1 -*-\n# café\neval(input())\n".encode(
                    "latin-1"
                )
            )
            findings, errors = analyze_paths([bom, latin])
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 2)

    def test_invalid_config_root_is_exit_two_not_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vuln.py"
            target.write_text("eval(input())\n", encoding="utf-8")
            config = Path(tmp) / "config.json"
            config.write_text("[]", encoding="utf-8")
            self.assertEqual(
                main([str(target), "--config", str(config)]),
                2,
            )

    def test_config_discovery_continues_past_plain_pyproject(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            child = parent / "child"
            child.mkdir()
            (parent / "sourceline.toml").write_text(
                'fail_on = "never"\n', encoding="utf-8"
            )
            (child / "pyproject.toml").write_text(
                '[project]\nname = "example"\n', encoding="utf-8"
            )
            target = child / "vuln.py"
            target.write_text("eval(input())\n", encoding="utf-8")
            self.assertEqual(main([str(target)]), 0)


if __name__ == "__main__":
    unittest.main()
