"""Generate terminal-style SVG captures from real Sourceline runs."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"


def run(arguments: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        arguments,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def render_svg(title: str, lines: list[str]) -> str:
    wrapped: list[str] = []
    for line in lines:
        wrapped.extend(
            textwrap.wrap(
                line,
                width=112,
                subsequent_indent="  ",
                break_long_words=False,
                break_on_hyphens=False,
            )
            or [""]
        )

    width = 1180
    line_height = 22
    height = 74 + len(wrapped) * line_height + 24
    text_nodes = []
    for index, line in enumerate(wrapped):
        y = 82 + index * line_height
        colour = "#d6deeb"
        if line.startswith("$ "):
            colour = "#7ee787"
        elif "[CRITICAL]" in line or "[HIGH]" in line:
            colour = "#ff7b72"
        elif line.startswith(("Summary:", "OK", "Result:", "[SUCCESS]")):
            colour = "#79c0ff"
        elif line.startswith("..."):
            colour = "#8b949e"
        text_nodes.append(
            f'<text x="28" y="{y}" fill="{colour}">{escape(line)}</text>'
        )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">
  <rect width="{width}" height="{height}" rx="14" fill="#0d1117"/>
  <rect width="{width}" height="48" rx="14" fill="#161b22"/>
  <circle cx="28" cy="24" r="7" fill="#ff5f57"/>
  <circle cx="52" cy="24" r="7" fill="#febc2e"/>
  <circle cx="76" cy="24" r="7" fill="#28c840"/>
  <text x="104" y="30" fill="#c9d1d9" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="15">{escape(title)}</text>
  <g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="15">
    {chr(10).join(text_nodes)}
  </g>
</svg>
"""


def vulnerable_capture() -> str:
    command = [
        sys.executable,
        "-m",
        "sourceline_sast",
        "examples/vulnerable.py",
        "--no-config",
    ]
    result = run(command)
    output = result.stdout.strip().splitlines()
    lines = [
        "$ sourceline examples/vulnerable.py --no-config",
        *output[:17],
        "... remaining findings omitted from this capture ...",
        output[-1],
        f"exit code: {result.returncode}",
    ]
    return render_svg("Sourceline — vulnerable example", lines)


def safe_and_tests_capture() -> str:
    safe = run(
        [
            sys.executable,
            "-m",
            "sourceline_sast",
            "examples/safe.py",
            "--no-config",
        ]
    )
    tests = run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"])
    test_lines = [
        line
        for line in (tests.stdout + tests.stderr).strip().splitlines()
        if line.startswith(("Ran ", "OK", "FAILED"))
    ]
    lines = [
        "$ sourceline examples/safe.py --no-config",
        *safe.stdout.strip().splitlines(),
        f"exit code: {safe.returncode}",
        "",
        "$ python -m unittest discover -s tests -q",
        *test_lines,
        f"exit code: {tests.returncode}",
    ]
    return render_svg("Sourceline — safe example and tests", lines)


def rules_and_sarif_capture() -> str:
    rules = run([sys.executable, "-m", "sourceline_sast", "--list-rules"])
    sarif = run(
        [
            sys.executable,
            "-m",
            "sourceline_sast",
            "examples/vulnerable.py",
            "--no-config",
            "--format",
            "sarif",
        ]
    )
    payload = json.loads(sarif.stdout)
    run_data = payload["runs"][0]
    lines = [
        "$ sourceline --list-rules",
        *rules.stdout.strip().splitlines(),
        "",
        "$ sourceline examples/vulnerable.py --no-config --format sarif",
        f"SARIF version: {payload['version']}",
        f"tool: {run_data['tool']['driver']['name']}",
        f"rules in report: {len(run_data['tool']['driver']['rules'])}",
        f"results: {len(run_data['results'])}",
        f"exit code: {sarif.returncode}",
    ]
    return render_svg("Sourceline — rules and SARIF", lines)


def attack_simulation_capture() -> str:
    result = run([sys.executable, "examples/lab/run_simulation.py"])
    lines = [
        "$ python examples/lab/run_simulation.py",
        *result.stdout.strip().splitlines(),
        f"exit code: {result.returncode}",
    ]
    return render_svg("Sourceline — local attack simulation", lines)


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    captures = {
        "vulnerable-scan.svg": vulnerable_capture(),
        "safe-and-tests.svg": safe_and_tests_capture(),
        "rules-and-sarif.svg": rules_and_sarif_capture(),
        "attack-simulation.svg": attack_simulation_capture(),
    }
    for name, svg in captures.items():
        (ASSETS / name).write_text(svg, encoding="utf-8")
        print(f"wrote docs/assets/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
