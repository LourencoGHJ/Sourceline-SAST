from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analyzer import analyze_paths
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import ScanConfig, discover_config, load_config
from .models import SEVERITY_ORDER, Finding
from .reporters import render_json, render_sarif, render_text
from .rules import RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sourceline",
        description="Static taint tracking for Python web applications.",
    )
    parser.add_argument("paths", nargs="*", help="Python files or directories to scan")
    parser.add_argument("--config", help="path to a TOML or JSON config file")
    parser.add_argument(
        "--no-config", action="store_true", help="do not discover a config file"
    )
    parser.add_argument("--format", choices=("text", "json", "sarif"))
    parser.add_argument("--min-severity", choices=tuple(SEVERITY_ORDER))
    parser.add_argument("--fail-on", choices=(*SEVERITY_ORDER, "never"))
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="directory name or glob to exclude; repeat as needed",
    )
    parser.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="rule ID to disable; repeat as needed",
    )
    parser.add_argument("--baseline", help="JSON baseline of accepted findings")
    parser.add_argument(
        "--write-baseline",
        metavar="PATH",
        help="write current findings to a baseline file and exit 0",
    )
    parser.add_argument("--output", "-o", help="write the report to this file")
    parser.add_argument(
        "--list-rules", action="store_true", help="list available rules and exit"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _load_effective_config(args) -> ScanConfig:
    if args.config:
        config = load_config(args.config)
    elif args.no_config:
        config = ScanConfig()
    else:
        discovered = discover_config(args.paths[0] if args.paths else ".")
        config = load_config(discovered) if discovered else ScanConfig()

    if args.format:
        config.format = args.format
    if args.min_severity:
        config.min_severity = args.min_severity
    if args.fail_on:
        config.fail_on = args.fail_on
    if args.exclude:
        config.exclude = (*config.exclude, *args.exclude)
    if args.disable:
        config.disabled_rules = config.disabled_rules | frozenset(args.disable)
    config.validate()
    return config


def _visible(findings: list[Finding], min_severity: str) -> list[Finding]:
    threshold = SEVERITY_ORDER[min_severity]
    return [
        finding
        for finding in findings
        if SEVERITY_ORDER[finding.severity] >= threshold
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULES.values():
            print(
                f"{rule.rule_id:<16} {rule.severity:<8} {rule.cwe:<8} {rule.title}"
            )
        return 0
    if not args.paths:
        parser.error("at least one path is required")

    try:
        config = _load_effective_config(args)
        findings, errors = analyze_paths(
            args.paths,
            exclude=config.exclude,
            disabled_rules=config.disabled_rules,
        )
        suppressed: list[Finding] = []
        if args.baseline:
            findings, suppressed = apply_baseline(
                findings, load_baseline(args.baseline)
            )
    except (OSError, ValueError) as exc:
        print(f"sourceline: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, findings)
        except OSError as exc:
            print(f"sourceline: could not write baseline: {exc}", file=sys.stderr)
            return 2
        print(
            f"Wrote {len(findings)} finding(s) to {args.write_baseline}",
            file=sys.stderr,
        )
        return 2 if errors else 0

    visible = _visible(findings, config.min_severity)
    renderers = {
        "text": render_text,
        "json": render_json,
        "sarif": render_sarif,
    }
    report = renderers[config.format](visible, errors, len(suppressed))
    if args.output:
        try:
            Path(args.output).write_text(  # sourceline: ignore[SL-PATH-001]
                report + "\n", encoding="utf-8"
            )
        except OSError as exc:
            print(f"sourceline: could not write report: {exc}", file=sys.stderr)
            return 2
    else:
        print(report)

    if errors:
        return 2
    if config.fail_on != "never":
        threshold = SEVERITY_ORDER[config.fail_on]
        if any(SEVERITY_ORDER[finding.severity] >= threshold for finding in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
