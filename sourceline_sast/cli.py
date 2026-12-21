from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import ScanConfig, discover_config, load_config
from .dependencies import is_dependency_file
from .fixes import apply_fixes, plan_fixes, render_fix_diff
from .githistory import scan_git_history
from .history import compare_records, load_history, record_scan, render_comparison
from .metrics import compute_metrics, quality_findings, render_metrics
from .models import SEVERITY_ORDER, Finding
from .profiles import PROFILES, evaluate_profile
from .reporters import (
    render_csv,
    render_html,
    render_json,
    render_junit,
    render_owasp_coverage,
    render_sarif,
    render_text,
)
from .rules import RULES
from .sca import collect_pinned, scan_dependencies_osv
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
    parser.add_argument(
        "--format", choices=("text", "json", "sarif", "html", "csv", "junit")
    )
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILES),
        help="quality-gate profile with severity budgets (ci, owasp, strict)",
    )
    parser.add_argument(
        "--owasp-coverage",
        action="store_true",
        help="append the OWASP Top 10 coverage table to the report",
    )
    parser.add_argument(
        "--record-history",
        metavar="PATH",
        help="append this scan to a JSONL history file",
    )
    parser.add_argument(
        "--compare-history",
        metavar="PATH",
        help="compare the last two scans in a JSONL history file and exit",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="plan safe autofixes and print a diff (dry-run; writes nothing)",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="with --fix, apply the planned fixes to the files",
    )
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
    parser.add_argument(
        "--sca",
        action="store_true",
        help="check pinned dependencies against OSV.dev advisories "
        "(sends package names/versions only)",
    )
    parser.add_argument(
        "--sca-cache",
        metavar="PATH",
        help="OSV result cache file (default: .sourceline-osv-cache.json)",
    )
    parser.add_argument(
        "--sca-offline",
        action="store_true",
        help="with --sca, use only the cache and never touch the network",
    )
    parser.add_argument(
        "--scan-git-history",
        action="store_true",
        help="also scan git history for committed secrets (redacted)",
    )
    parser.add_argument(
        "--quality",
        action="store_true",
        help="add code-quality findings for overly complex/long functions",
    )
    parser.add_argument(
        "--metrics",
        action="store_true",
        help="print code metrics (size, complexity) and exit",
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

    if args.profile:
        config.profile = args.profile
    if config.profile:
        profile = PROFILES[config.profile]
        if not args.fail_on:
            config.fail_on = profile.fail_on
        if not args.min_severity:
            config.min_severity = profile.min_severity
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



def _run_fix(args) -> int:
    """Dry-run by default: print diffs; write only with --write."""
    try:
        config = _load_effective_config(args)
    except (OSError, ValueError) as exc:
        print(f"sourceline: {exc}", file=sys.stderr)
        return 2
    files: list[Path] = []
    for raw in args.paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.py")))
        elif path.suffix == ".py" and path.is_file():
            files.append(path)
        else:
            print(f"sourceline: not a Python file: {path}", file=sys.stderr)
            return 2
    planned = 0
    for file_path in files:
        try:
            source = file_path.read_text(  # sourceline: ignore[SL-PATH-001]
                encoding="utf-8"
            )  # operator-supplied path
            fixes = plan_fixes(source, file_path, config.disabled_rules)
        except (OSError, SyntaxError) as exc:
            print(f"sourceline: could not fix {file_path}: {exc}", file=sys.stderr)
            return 2
        if not fixes:
            continue
        planned += len(fixes)
        print(render_fix_diff(file_path, source, fixes), end="")
        if args.write:
            file_path.write_text(  # sourceline: ignore[SL-PATH-001] operator-supplied path
                apply_fixes(source, fixes), encoding="utf-8"
            )
    if planned == 0:
        print("No safe autofixes available.")
        return 0
    verb = "Applied" if args.write else "Planned (dry-run; re-run with --write)"
    print(f"{verb} {planned} fix(es).", file=sys.stderr)
    return 0 if args.write else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULES.values():
            print(
                f"{rule.rule_id:<16} {rule.severity:<8} {rule.cwe:<8} "
                f"{rule.owasp or '-':<10} {rule.title}"
            )
        return 0
    if args.compare_history:
        try:
            records = load_history(args.compare_history)
        except (OSError, ValueError) as exc:
            print(f"sourceline: could not read history: {exc}", file=sys.stderr)
            return 2
        if len(records) < 2:
            print(
                "sourceline: history needs at least two recorded scans",
                file=sys.stderr,
            )
            return 2
        print(render_comparison(compare_records(records[-2], records[-1])))
        return 0
    if args.metrics:
        files: list[Path] = []
        for raw in args.paths or ["."]:
            path = Path(raw)
            if path.is_dir():
                files.extend(sorted(path.rglob("*.py")))
            elif path.suffix == ".py" and path.is_file():
                files.append(path)
        print(render_metrics(compute_metrics(files), as_json=args.format == "json"))
        return 0
    if args.write and not args.fix:
        parser.error("--write only makes sense together with --fix")
    if not args.paths and not (args.changed or args.changed_since or args.files_from):
        parser.error("at least one path is required")
    if args.fix:
        return _run_fix(args)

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
        extra: list[Finding] = []
        if args.sca:
            dep_files: list[Path] = []
            for raw in roots:
                root_path = Path(raw)
                if root_path.is_dir():
                    dep_files.extend(
                        candidate
                        for pattern in ("requirements*.txt", "pyproject.toml")
                        for candidate in sorted(root_path.rglob(pattern))
                        if is_dependency_file(candidate)
                    )
                elif is_dependency_file(root_path):
                    dep_files.append(root_path)
            sca_findings, sca_notes = scan_dependencies_osv(
                collect_pinned(dep_files),
                cache_path=args.sca_cache or ".sourceline-osv-cache.json",
                offline=args.sca_offline,
            )
            extra.extend(
                item for item in sca_findings
                if item.rule_id not in config.disabled_rules
            )
            for note in sca_notes:
                print(f"sourceline: {note}", file=sys.stderr)
        if args.scan_git_history:
            history_root = git_root(roots[0] if roots else ".")
            if history_root is None:
                errors = [*errors, "--scan-git-history requires a git worktree"]
            else:
                history_findings, history_errors = scan_git_history(
                    history_root, disabled_rules=config.disabled_rules
                )
                extra.extend(history_findings)
                errors = [*errors, *history_errors]
        if args.quality:
            py_files: list[Path] = []
            for raw in roots:
                root_path = Path(raw)
                if root_path.is_dir():
                    py_files.extend(sorted(root_path.rglob("*.py")))
                elif root_path.suffix == ".py" and root_path.is_file():
                    py_files.append(root_path)
            extra.extend(quality_findings(compute_metrics(py_files), config.disabled_rules))
        if extra:
            merged = {
                (item.rule_id, item.file, item.line, item.sink): item
                for item in [*findings, *extra]
            }
            findings = sorted(
                merged.values(),
                key=lambda item: (item.file, item.line, item.column, item.rule_id),
            )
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
            "csv": render_csv,
            "junit": render_junit,
        }
        report = renderers[config.format](visible, errors, len(suppressed))
    if args.owasp_coverage and config.format == "text":
        report = report + "\n\n" + render_owasp_coverage(visible)
    if args.record_history:
        try:
            record_scan(args.record_history, roots, findings)
        except OSError as exc:
            print(f"sourceline: could not record history: {exc}", file=sys.stderr)
            return 2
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
    if config.profile:
        reasons = evaluate_profile(PROFILES[config.profile], findings)
        if reasons:
            for reason in reasons:
                print(f"sourceline: quality gate failed: {reason}", file=sys.stderr)
            return 1
        print(
            f"sourceline: quality gate '{config.profile}' passed",
            file=sys.stderr,
        )
    if config.fail_on != "never":
        threshold = SEVERITY_ORDER[config.fail_on]
        if any(SEVERITY_ORDER[finding.severity] >= threshold for finding in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
