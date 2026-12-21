from __future__ import annotations

import json
from collections import Counter
from typing import Iterable

from . import __version__
from .models import Finding
from .rules import RULES

SEVERITIES = ("critical", "high", "medium", "low")
SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _summary(findings: list[Finding], errors: list[str], suppressed: int) -> dict:
    counts = Counter(finding.severity for finding in findings)
    return {
        "total": len(findings),
        "by_severity": {name: counts.get(name, 0) for name in SEVERITIES},
        "suppressed": suppressed,
        "errors": len(errors),
    }


def render_text(
    findings: Iterable[Finding],
    errors: Iterable[str] = (),
    suppressed: int = 0,
) -> str:
    findings = list(findings)
    errors = list(errors)
    lines: list[str] = []
    if not findings:
        lines.append("No findings in the scanned scope.")
    for finding in findings:
        lines.append(
            f"{finding.file}:{finding.line}:{finding.column} "
            f"[{finding.severity.upper()}] {finding.rule_id} "
            f"{finding.title} ({finding.cwe})"
        )
        if finding.snippet:
            lines.append(f"  {finding.snippet}")
        lines.append(f"  Sink: {finding.sink}")
        lines.append(f"  Sources: {', '.join(finding.sources)}")
        lines.append("  Flow:")
        lines.extend(f"    -> {step}" for step in finding.flow)
        lines.append(f"  Problem: {finding.message}")
        lines.append(f"  Fix: {finding.recommendation}")
        lines.append(f"  Fingerprint: {finding.fingerprint}")
        lines.append("")

    summary = _summary(findings, errors, suppressed)
    counts = ", ".join(
        f"{name}={summary['by_severity'][name]}" for name in SEVERITIES
    )
    lines.append(
        f"Summary: {len(findings)} finding(s) ({counts}), "
        f"{suppressed} suppressed by baseline"
    )
    lines.extend(f"Error: {error}" for error in errors)
    return "\n".join(lines)


def render_json(
    findings: Iterable[Finding],
    errors: Iterable[str] = (),
    suppressed: int = 0,
) -> str:
    findings = list(findings)
    errors = list(errors)
    payload = {
        "tool": "sourceline-sast",
        "version": __version__,
        "summary": _summary(findings, errors, suppressed),
        "findings": [finding.to_dict() for finding in findings],
        "errors": errors,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_sarif(
    findings: Iterable[Finding],
    errors: Iterable[str] = (),
    suppressed: int = 0,
) -> str:
    findings = list(findings)
    used_rule_ids = sorted({finding.rule_id for finding in findings})
    rules = []
    for rule_id in used_rule_ids:
        rule = RULES[rule_id]
        rules.append(
            {
                "id": rule.rule_id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.message},
                "help": {"text": rule.recommendation},
                "properties": {"cwe": rule.cwe, "severity": rule.severity},
            }
        )

    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVELS[finding.severity],
                "message": {
                    "text": (
                        f"{finding.message} Sink: {finding.sink}. "
                        f"Sources: {', '.join(finding.sources)}."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "sourcelineFingerprint": finding.fingerprint
                },
                "properties": {
                    "cwe": finding.cwe,
                    "severity": finding.severity,
                    "flow": list(finding.flow),
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sourceline SAST",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "errors": list(errors),
                    "suppressedByBaseline": suppressed,
                },
            }
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
