from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import ScanConfig, discover_config, load_config
from .models import SEVERITY_ORDER, Finding
from .reporters import render_html, render_json, render_sarif, render_text
from .rules import RULES
from .scanner import (
    changed_files,
    discover_ignore_file,
    git_root,
    load_ignore_patterns,
    scan,
)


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
    parser.add_argument("--format", choices=("text", "json", "sarif", "html"))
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
        "--jobs",
        type=int,
        metavar="N",
        help="parallel workers (0 = all CPUs); results stay deterministic",
    )
    parser.add_argument(
        "--cache",
        action="store_true",
        help="enable the incremental cache in .sourceline-cache",
    )
    parser.add_argument("--cache-dir", metavar="DIR", help="incremental cache directory")
    parser.add_argument(
        "--changed",
        action="store_true",
        help="scan only Python files changed in the git worktree",
    )
    parser.add_argument(
        "--changed-since",
        metavar="REF",
        help="scan Python files changed since git REF (plus worktree changes)",
    )
    parser.add_argument(
        "--files-from",
        metavar="PATH",
        help="read the list of files to scan from PATH ('-' for stdin)",
    )
    parser.add_argument(
        "--ignore-file",
        metavar="PATH",
        help="ignore-pattern file (default: discover .sourcelineignore)",
    )
    parser.add_argument(
        "--no-ignore", action="store_true", help="ignore .sourcelineignore"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="print scan statistics (files, cache, duration) to stderr",
    )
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
    if args.jobs is not None:
        config.jobs = args.jobs
    if args.cache_dir:
        config.cache_dir = args.cache_dir
    elif args.cache:
        config.cache_dir = ".sourceline-cache"
    config.validate()
    return config


def _resolve_targets(args) -> tuple[list[str], list[Path] | None, Path | None]:
    """Return (scan roots, explicit entry files or None, ignore root)."""
    if args.changed or args.changed_since:
        root = git_root(args.paths[0] if args.paths else ".")
        if root is None:
            raise ValueError("--changed requires a git worktree")
        entries, git_errors = changed_files(root, args.changed_since)
        if git_errors:
            raise ValueError("; ".join(git_errors))
        return [str(root)], entries, root
    if args.files_from:
        if args.files_from == "-":
            text = sys.stdin.read()
        else:
            text = Path(args.files_from).read_text(  # sourceline: ignore[SL-PATH-001]
                encoding="utf-8"
            )
        roots = args.paths or ["."]
        base = Path(roots[0])
        entries = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            candidate = Path(stripped)
            entries.append(candidate if candidate.is_absolute() else base / candidate)
        return roots, entries, Path(roots[0]).resolve()
    return args.paths, None, None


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
    if not args.paths and not (args.changed or args.changed_since or args.files_from):
        parser.error("at least one path is required")

    try:
        config = _load_effective_config(args)
        roots, entry_files, ignore_root = _resolve_targets(args)
        ignore_patterns: tuple[str, ...] = ()
        if not args.no_ignore:
            ignore_file = (
                Path(args.ignore_file)
                if args.ignore_file
                else discover_ignore_file(roots[0] if roots else ".")
            )
            if ignore_file is not None:
                ignore_patterns = load_ignore_patterns(ignore_file)
                if ignore_root is None:
                    ignore_root = ignore_file.resolve().parent
        result = scan(
            roots,
            exclude=config.exclude,
            disabled_rules=config.disabled_rules,
            custom=config.custom,
            ignore_patterns=ignore_patterns,
            ignore_root=ignore_root,
            jobs=config.jobs,
            cache_dir=config.cache_dir,
            entry_files=entry_files,
        )
        findings, errors = result.findings, result.errors
        if args.verbose:
            print(
                f"sourceline: scanned {result.files_scanned} file(s), "
                f"cache {result.cache_hits} hit(s)/{result.cache_misses} miss(es), "
                f"{result.duration_seconds:.2f}s",
                file=sys.stderr,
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
    if config.format == "sarif":
        report = render_sarif(
            visible, errors, len(suppressed), config.custom.rule_map()
        )
    else:
        renderers = {
            "text": render_text,
            "json": render_json,
            "html": render_html,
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
