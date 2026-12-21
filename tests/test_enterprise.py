"""Cross-file, incremental, custom-rule, and reporting behaviour."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sourceline_sast import CustomRules, CustomSink, analyze_paths, scan  # noqa: E402
from sourceline_sast.cli import main  # noqa: E402
from sourceline_sast.reporters import render_html, render_sarif  # noqa: E402
from sourceline_sast.scanner import changed_files, git_root  # noqa: E402


def write(root: Path, relative: str, source: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return path


class CrossFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root, "app/__init__.py", "")
        write(
            self.root,
            "app/helpers.py",
            "import html\n"
            "from flask import request\n\n"
            "GREETING = input()\n\n"
            "def run_query(cursor, name):\n"
            "    cursor.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n\n"
            "def current_name():\n"
            "    return request.args['name']\n\n"
            "def clean(value):\n"
            "    return html.escape(value)\n\n"
            "class Repository:\n"
            "    def find(self, cursor, name):\n"
            "        cursor.execute('SELECT ' + name)\n",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def rules(self, findings):
        return sorted(finding.rule_id for finding in findings)

    def test_sink_in_imported_helper(self):
        write(
            self.root,
            "app/views.py",
            "from flask import request\n"
            "from app.helpers import run_query\n\n"
            "def view(cursor):\n"
            "    run_query(cursor, request.args['name'])\n",
        )
        findings, errors = analyze_paths([self.root / "app"])
        self.assertEqual(errors, [])
        sql = [f for f in findings if f.rule_id == "SL-SQL-001"]
        self.assertEqual(len(sql), 1)
        self.assertTrue(sql[0].file.endswith("helpers.py"))
        self.assertTrue(any("run_query" in step for step in sql[0].flow))

    def test_source_returned_from_imported_helper(self):
        write(
            self.root,
            "app/views.py",
            "from markupsafe import Markup\n"
            "from app.helpers import current_name\n\n"
            "def view():\n"
            "    return Markup(current_name())\n",
        )
        findings, _ = analyze_paths([self.root / "app" / "views.py"])
        self.assertEqual(self.rules(findings), ["SL-XSS-001"])

    def test_sanitizer_in_imported_helper(self):
        write(
            self.root,
            "app/views.py",
            "from flask import request\n"
            "from markupsafe import Markup\n"
            "from app.helpers import clean\n\n"
            "def view():\n"
            "    return Markup(clean(request.args['name']))\n",
        )
        findings, _ = analyze_paths([self.root / "app" / "views.py"])
        self.assertEqual(findings, [])

    def test_method_of_imported_class(self):
        write(
            self.root,
            "app/views.py",
            "from flask import request\n"
            "from app.helpers import Repository\n\n"
            "def view(cursor):\n"
            "    repo = Repository()\n"
            "    repo.find(cursor, request.args['name'])\n",
        )
        findings, _ = analyze_paths([self.root / "app" / "views.py"])
        self.assertEqual(self.rules(findings), ["SL-SQL-001"])

    def test_relative_import_and_module_global(self):
        write(
            self.root,
            "app/views.py",
            "from .helpers import GREETING\n\n"
            "def view():\n"
            "    return eval(GREETING)\n",
        )
        findings, _ = analyze_paths([self.root / "app" / "views.py"])
        self.assertEqual(self.rules(findings), ["SL-CODE-001"])

    def test_module_attribute_call(self):
        write(
            self.root,
            "app/views.py",
            "from flask import request\n"
            "from app import helpers\n\n"
            "def view(cursor):\n"
            "    helpers.run_query(cursor, request.args['name'])\n",
        )
        findings, _ = analyze_paths([self.root / "app" / "views.py"])
        self.assertEqual(self.rules(findings), ["SL-SQL-001"])


class CustomRuleTests(unittest.TestCase):
    def test_custom_source_sink_and_sanitizer(self):
        custom = CustomRules(
            sources=frozenset({"myapp.current_input"}),
            sinks=(
                CustomSink(
                    call="myapp.dispatch",
                    rule_id="SL-CUSTOM-042",
                    category="dispatch",
                ),
            ),
            sanitizers={"myapp.validate": frozenset({"dispatch"})},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(
                root,
                "views.py",
                "from myapp import current_input, dispatch, validate\n\n"
                "def view():\n"
                "    dispatch(current_input())\n"
                "    dispatch(validate(current_input()))\n",
            )
            findings, errors = analyze_paths([root], custom=custom)
        self.assertEqual(errors, [])
        self.assertEqual([f.rule_id for f in findings], ["SL-CUSTOM-042"])
        sarif = json.loads(render_sarif(findings, extra_rules=custom.rule_map()))
        rule_ids = [
            rule["id"]
            for rule in sarif["runs"][0]["tool"]["driver"]["rules"]
        ]
        self.assertEqual(rule_ids, ["SL-CUSTOM-042"])

    def test_custom_rules_from_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(
                root,
                "sourceline.toml",
                "[custom]\n"
                'sources = ["myapp.current_input"]\n'
                "[[custom.sinks]]\n"
                'call = "myapp.dispatch"\n'
                'rule_id = "SL-CUSTOM-007"\n',
            )
            write(
                root,
                "views.py",
                "from myapp import current_input, dispatch\n\n"
                "def view():\n"
                "    dispatch(current_input())\n",
            )
            output = root / "report.json"
            code = main(
                [str(root), "--format", "json", "--output", str(output)]
            )
            payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertEqual(
            [f["rule_id"] for f in payload["findings"]], ["SL-CUSTOM-007"]
        )


class IncrementalTests(unittest.TestCase):
    def test_ignore_file_with_negation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, ".sourcelineignore", "generated/\n*.gen.py\n!keep.gen.py\n")
            write(root, "generated/bad.py", "eval(input())\n")
            write(root, "skip.gen.py", "eval(input())\n")
            write(root, "keep.gen.py", "eval(input())\n")
            write(root, "good.py", "eval(input())\n")
            result = scan(
                [root],
                ignore_patterns=("generated/", "*.gen.py", "!keep.gen.py"),
                ignore_root=root,
            )
            files = sorted(Path(f.file).name for f in result.findings)
        self.assertEqual(files, ["good.py", "keep.gen.py"])

    def test_cache_hit_and_invalidation_on_dependency_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "helpers.py", "def run(cursor, name):\n    cursor.execute(name)\n")
            write(
                root,
                "views.py",
                "from flask import request\n"
                "from helpers import run\n\n"
                "def view(cursor):\n"
                "    run(cursor, request.args['name'])\n",
            )
            cache = root / "cache"
            first = scan([root], cache_dir=cache)
            second = scan([root], cache_dir=cache)
            self.assertEqual(first.cache_misses, 2)
            self.assertEqual(second.cache_hits, 2)
            self.assertEqual(
                [f.fingerprint for f in first.findings],
                [f.fingerprint for f in second.findings],
            )
            # Changing the imported helper must invalidate the caller too.
            write(
                root,
                "helpers.py",
                "def run(cursor, name):\n"
                "    cursor.execute('SELECT ?', (name,))\n",
            )
            third = scan([root], cache_dir=cache)
            self.assertEqual(third.cache_misses, 2)
            self.assertEqual(third.findings, [])

    def test_parallel_matches_sequential(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(6):
                write(root, f"mod{index}.py", "eval(input())\n")
            sequential = scan([root], jobs=1)
            parallel = scan([root], jobs=3)
        self.assertEqual(
            [(f.rule_id, f.file, f.line) for f in sequential.findings],
            [(f.rule_id, f.file, f.line) for f in parallel.findings],
        )
        self.assertEqual(len(parallel.findings), 6)

    def test_git_changed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-q"], cwd=root, env=env, check=True)
            write(root, "clean.py", "value = 1\n")
            subprocess.run(["git", "add", "."], cwd=root, env=env, check=True)
            subprocess.run(
                ["git", "commit", "-qm", "init"], cwd=root, env=env, check=True
            )
            write(root, "clean.py", "eval(input())\n")
            write(root, "new.py", "eval(input())\n")
            write(root, "notes.txt", "eval(input())\n")
            self.assertEqual(git_root(root), root.resolve())
            files, errors = changed_files(root)
            self.assertEqual(errors, [])
            self.assertEqual(
                sorted(path.name for path in files), ["clean.py", "new.py"]
            )
            output = root / "report.json"
            code = main(
                [
                    str(root),
                    "--changed",
                    "--no-config",
                    "--format",
                    "json",
                    "--output",
                    str(output),
                ]
            )
            payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertEqual(payload["summary"]["total"], 2)

    def test_files_from_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "bad.py", "eval(input())\n")
            write(root, "also_bad.py", "eval(input())\n")
            listing = write(root, "files.txt", "bad.py\n")
            output = root / "report.json"
            code = main(
                [
                    str(root),
                    "--files-from",
                    str(listing),
                    "--no-config",
                    "--format",
                    "json",
                    "--output",
                    str(output),
                ]
            )
            payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertEqual(payload["summary"]["total"], 1)


class ReportTests(unittest.TestCase):
    def test_html_report_is_self_contained_and_escaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(
                root,
                "bad.py",
                "from markupsafe import Markup\n"
                "from flask import request\n\n"
                "def view():\n"
                "    return Markup('<script>' + request.args['x'])\n",
            )
            findings, _ = analyze_paths([root])
        report = render_html(findings)
        self.assertIn("<!DOCTYPE html>", report)
        self.assertIn("SL-XSS-001", report)
        self.assertNotIn("<script>' +", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn("http://", report)
        self.assertNotIn("https://", report)


if __name__ == "__main__":
    unittest.main()
