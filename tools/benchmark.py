"""Honest local benchmark: real corpora, real timings, no invented metrics.

Scans the Python standard library packages available on this machine and
this repository, reporting wall time, file/line counts, and finding
counts. If Bandit happens to be installed it is run on the same corpora
for a count comparison; the script never installs anything and never
claims precision/recall, which would need labelled ground truth.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import sysconfig
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sourceline_sast import __version__, scan  # noqa: E402


def corpus_stats(root: Path) -> tuple[int, int]:
    files = [path for path in root.rglob("*.py") if "__pycache__" not in path.parts]
    lines = 0
    for path in files:
        try:
            lines += len(path.read_bytes().splitlines())
        except OSError:
            continue
    return len(files), lines


def run_sourceline(root: Path, jobs: int) -> dict:
    started = time.perf_counter()
    result = scan([root], jobs=jobs)
    elapsed = time.perf_counter() - started
    files, lines = corpus_stats(root)
    return {
        "files": files,
        "lines": lines,
        "seconds": round(elapsed, 3),
        "findings": len(result.findings),
        "errors": len(result.errors),
        "by_rule": dict(sorted(Counter(f.rule_id for f in result.findings).items())),
    }


def run_bandit(root: Path) -> dict | None:
    executable = shutil.which("bandit")
    if executable is None:
        return None
    started = time.perf_counter()
    completed = subprocess.run(
        [executable, "-r", "-f", "json", "-q", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.perf_counter() - started
    try:
        payload = json.loads(completed.stdout)
    except ValueError:
        return {"error": "bandit output was not JSON"}
    results = payload.get("results", [])
    return {
        "seconds": round(elapsed, 3),
        "findings": len(results),
        "by_test": dict(
            sorted(Counter(item.get("test_id", "?") for item in results).items())
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()

    stdlib = Path(sysconfig.get_paths()["stdlib"])
    repo = Path(__file__).resolve().parents[1]
    corpora = {
        "stdlib http+email+json+xml": [
            stdlib / "http",
            stdlib / "email",
            stdlib / "json",
            stdlib / "xml",
        ],
        "sourceline package": [repo / "sourceline_sast"],
        "test fixtures": [repo / "tests" / "fixtures"],
    }
    report: dict = {
        "sourceline_version": __version__,
        "python": sys.version.split()[0],
        "jobs": args.jobs,
        "corpora": {},
        "bandit_available": shutil.which("bandit") is not None,
    }
    for name, roots in corpora.items():
        combined = {"files": 0, "lines": 0, "seconds": 0.0, "findings": 0,
                    "errors": 0, "by_rule": Counter()}
        for root in roots:
            if not root.exists():
                continue
            part = run_sourceline(root, args.jobs)
            combined["files"] += part["files"]
            combined["lines"] += part["lines"]
            combined["seconds"] += part["seconds"]
            combined["findings"] += part["findings"]
            combined["errors"] += part["errors"]
            combined["by_rule"].update(part["by_rule"])
        combined["seconds"] = round(combined["seconds"], 3)
        combined["by_rule"] = dict(sorted(combined["by_rule"].items()))
        if report["bandit_available"]:
            combined["bandit"] = [
                run_bandit(root) for root in roots if root.exists()
            ]
        report["corpora"][name] = combined

    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Sourceline {__version__} on Python {report['python']}, jobs={args.jobs}")
    for name, data in report["corpora"].items():
        print(
            f"{name}: {data['files']} files, {data['lines']} lines, "
            f"{data['seconds']}s, {data['findings']} findings, "
            f"{data['errors']} errors"
        )
        if data["by_rule"]:
            print(f"  by rule: {data['by_rule']}")
    if not report["bandit_available"]:
        print("Bandit not installed on this machine; no comparison run.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
