"""Local scan history (JSONL) and run-to-run comparison.

Each recorded scan appends one JSON object per line: timestamp, tool
version, scanned paths, severity/rule counts, and finding
fingerprints. Comparison is fingerprint-based, so a finding that only
moved lines still counts as persisting when its snippet is unchanged.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .models import Finding


def build_record(paths: Iterable[str], findings: Iterable[Finding]) -> dict:
    findings = list(findings)
    return {
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        "version": __version__,
        "paths": list(paths),
        "total": len(findings),
        "by_severity": dict(Counter(f.severity for f in findings)),
        "by_rule": dict(Counter(f.rule_id for f in findings)),
        "by_owasp": dict(Counter(f.owasp for f in findings if f.owasp)),
        "fingerprints": sorted(f.fingerprint for f in findings),
    }


def record_scan(
    history_file: str | Path, paths: Iterable[str], findings: Iterable[Finding]
) -> dict:
    record = build_record(paths, findings)
    path = Path(history_file)
    if path.parent and str(path.parent) not in {"", "."}:
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:  # sourceline: ignore[SL-PATH-001]
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def load_history(history_file: str | Path) -> list[dict]:
    records = []
    text = Path(history_file).read_text(  # sourceline: ignore[SL-PATH-001]
        encoding="utf-8"
    )
    for line in text.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def compare_records(older: dict, newer: dict) -> dict:
    old_fingerprints = set(older.get("fingerprints", []))
    new_fingerprints = set(newer.get("fingerprints", []))
    severities = ("critical", "high", "medium", "low")
    return {
        "from": older.get("timestamp", ""),
        "to": newer.get("timestamp", ""),
        "total_before": older.get("total", 0),
        "total_after": newer.get("total", 0),
        "new": sorted(new_fingerprints - old_fingerprints),
        "fixed": sorted(old_fingerprints - new_fingerprints),
        "persisting": sorted(old_fingerprints & new_fingerprints),
        "severity_delta": {
            name: newer.get("by_severity", {}).get(name, 0)
            - older.get("by_severity", {}).get(name, 0)
            for name in severities
        },
    }


def render_comparison(comparison: dict) -> str:
    lines = [
        f"Scan comparison {comparison['from']} -> {comparison['to']}",
        f"Total: {comparison['total_before']} -> {comparison['total_after']}",
        f"New findings: {len(comparison['new'])}",
        f"Fixed findings: {len(comparison['fixed'])}",
        f"Persisting findings: {len(comparison['persisting'])}",
        "Severity delta: "
        + ", ".join(
            f"{name} {delta:+d}"
            for name, delta in comparison["severity_delta"].items()
        ),
    ]
    return "\n".join(lines)
