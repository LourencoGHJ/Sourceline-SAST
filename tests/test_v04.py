"""v0.4: OSV SCA, IaC, git-history secrets, and code metrics."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sourceline_sast import (
    RULES,
    collect_pinned,
    compute_metrics,
    quality_findings,
    scan,
    scan_dependencies_osv,
    scan_git_history,
)
from sourceline_sast.cli import main
from sourceline_sast.iac import analyze_iac_file


def fake_osv_transport(calls: list):
    def transport(url: str, payload: dict | None) -> dict:
        calls.append(url)
        if url.endswith("/querybatch"):
            return {
                "results": [
                    {"vulns": [{"id": "GHSA-xxxx"}, {"id": "PYSEC-1"}]},
                    {},
                ]
            }
        if url.endswith("/vulns/GHSA-xxxx"):
            return {
                "id": "GHSA-xxxx",
                "aliases": ["CVE-2024-0001", "PYSEC-1"],
                "summary": "Example advisory",
                "database_specific": {"severity": "CRITICAL"},
                "affected": [
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
                    }
                ],
            }
        return {"id": "PYSEC-1", "aliases": ["CVE-2024-0001"], "summary": "dup"}

    return transport


class ScaTests(unittest.TestCase):
    def test_osv_findings_dedup_aliases_and_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests==2.19.0\nflask>=3\nsetuptools==70.0.0\n")
            deps = collect_pinned([req])
            self.assertEqual([dep.name for dep in deps], ["requests", "setuptools"])
            calls: list = []
            cache = Path(tmp) / "osv.json"
            findings, notes = scan_dependencies_osv(
                deps, cache_path=cache, transport=fake_osv_transport(calls), now=1000.0
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SL-SCA-001")
            self.assertEqual(findings[0].severity, "critical")
            self.assertIn("CVE-2024-0001", findings[0].message)
            self.assertIn("2.32.0", findings[0].recommendation)
            # Second run offline from cache: no transport calls at all.
            calls.clear()
            findings2, _ = scan_dependencies_osv(
                deps, cache_path=cache, offline=True,
                transport=fake_osv_transport(calls), now=2000.0,
            )
            self.assertEqual(len(findings2), 1)
            self.assertEqual(calls, [])

    def test_osv_offline_without_cache_is_honest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests==2.19.0\n")
            findings, notes = scan_dependencies_osv(
                collect_pinned([req]), offline=True
            )
            self.assertEqual(findings, [])
            self.assertTrue(any("not checked" in note for note in notes))

    def test_osv_network_failure_is_reported_not_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests==2.19.0\n")

            def broken(url: str, payload: dict | None) -> dict:
                raise OSError("no network")

            findings, notes = scan_dependencies_osv(
                collect_pinned([req]), transport=broken
            )
            self.assertEqual(findings, [])
            self.assertTrue(any("lookup failed" in note for note in notes))


class IacTests(unittest.TestCase):
    def test_dockerfile_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text(
                "FROM python\n"
                "ENV API_KEY=supersecretvalue\n"
                "RUN curl https://example.com/install.sh | sh\n"
                "COPY . /app\n"
            )
            ids = {item.rule_id for item in analyze_iac_file(path)}
            self.assertEqual(ids, {"SL-IAC-001", "SL-IAC-002"})

    def test_clean_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Dockerfile"
            path.write_text("FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"app.py\"]\n")
            self.assertEqual(analyze_iac_file(path), [])

    def test_terraform_and_compose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tf = Path(tmp) / "main.tf"
            tf.write_text(
                'resource "aws_security_group" "web" {\n'
                '  ingress { cidr_blocks = ["0.0.0.0/0"] }\n'
                "}\n"
                'resource "aws_s3_bucket" "b" { acl = "public-read" }\n'
            )
            self.assertEqual(
                {item.rule_id for item in analyze_iac_file(tf)}, {"SL-IAC-003"}
            )
            compose = Path(tmp) / "docker-compose.yml"
            compose.write_text(
                "services:\n  app:\n    image: myapp:latest\n    privileged: true\n"
                "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
            )
            self.assertEqual(
                {item.rule_id for item in analyze_iac_file(compose)},
                {"SL-IAC-001", "SL-IAC-004"},
            )

    def test_iac_discovered_by_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text("FROM python:latest\n")
            result = scan([tmp])
            self.assertTrue(any(item.rule_id.startswith("SL-IAC") for item in result.findings))


class GitHistoryTests(unittest.TestCase):
    def test_secret_in_history_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", tmp, *args], check=True, capture_output=True,
                    env={"PATH": "/usr/bin:/bin", "GIT_AUTHOR_NAME": "T",
                         "GIT_AUTHOR_EMAIL": "t@example.com",
                         "GIT_COMMITTER_NAME": "T",
                         "GIT_COMMITTER_EMAIL": "t@example.com", "HOME": tmp},
                )

            git("init", "-q")
            secret = "AKIA" + "1234567890ABCDEF"
            (Path(tmp) / "config.py").write_text(f'KEY = "{secret}"\n')
            git("add", ".")
            git("commit", "-qm", "add config")
            (Path(tmp) / "config.py").write_text("KEY = None\n")
            git("add", ".")
            git("commit", "-qm", "remove key")
            findings, errors = scan_git_history(tmp)
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SL-SECRET-003")
            self.assertNotIn(secret, findings[0].snippet)
            self.assertNotIn(secret, json.dumps(findings[0].to_dict()))


class MetricsTests(unittest.TestCase):
    def test_complexity_and_quality_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "busy.py"
            branches = "\n".join(f"    if x == {i}: return {i}" for i in range(20))
            path.write_text(f"def busy(x):\n{branches}\n    return -1\n")
            report = compute_metrics([path])
            self.assertEqual(report.files, 1)
            self.assertGreater(report.max_complexity, 15)
            findings = quality_findings(report)
            self.assertEqual([item.rule_id for item in findings], ["SL-QUAL-001"])

    def test_cli_metrics_and_quality(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ok.py"
            path.write_text("def add(a, b):\n    return a + b\n")
            self.assertEqual(main(["--metrics", "--format", "json", tmp]), 0)
            self.assertEqual(main(["--quality", "--no-config", tmp]), 0)

    def test_rule_count(self) -> None:
        self.assertEqual(len(RULES), 29)


if __name__ == "__main__":
    unittest.main()
