from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from .models import Finding


def load_baseline(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = data.get("findings", data) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise ValueError("baseline must contain a list of findings")
    fingerprints = set()
    for entry in entries:
        if isinstance(entry, str):
            fingerprints.add(entry)
        elif isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str):
            fingerprints.add(entry["fingerprint"])
        else:
            raise ValueError("each baseline entry needs a fingerprint")
    return fingerprints


def write_baseline(path: str | Path, findings: Iterable[Finding]) -> None:
    entries = [
        {
            "fingerprint": finding.fingerprint,
            "rule_id": finding.rule_id,
            "file": finding.file,
            "line": finding.line,
            "sink": finding.sink,
        }
        for finding in findings
    ]
    payload = {"version": 1, "findings": entries}
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def apply_baseline(
    findings: Iterable[Finding], fingerprints: set[str]
) -> tuple[list[Finding], list[Finding]]:
    kept, suppressed = [], []
    for finding in findings:
        target = suppressed if finding.fingerprint in fingerprints else kept
        target.append(finding)
    return kept, suppressed
