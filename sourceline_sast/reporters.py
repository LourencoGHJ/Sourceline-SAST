from __future__ import annotations

import html
import json
from collections import Counter
from collections.abc import Iterable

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
    extra_rules: dict | None = None,
) -> str:
    findings = list(findings)
    catalogue = {**RULES, **(extra_rules or {})}
    used_rule_ids = sorted({finding.rule_id for finding in findings})
    rules = []
    for rule_id in used_rule_ids:
        rule = catalogue[rule_id]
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


_SEVERITY_COLOURS = {
    "critical": "#b42318",
    "high": "#dc6803",
    "medium": "#b54708",
    "low": "#175cd3",
}


def render_html(
    findings: Iterable[Finding],
    errors: Iterable[str] = (),
    suppressed: int = 0,
) -> str:
    """Self-contained HTML report: inline CSS, no scripts, no assets.

    Every interpolated value is escaped, so a malicious snippet in the
    scanned code cannot inject markup into the report.
    """
    findings = list(findings)
    errors = list(errors)
    summary = _summary(findings, errors, suppressed)
    esc = html.escape
    cards = "".join(
        f'<div class="card"><span class="count" '
        f'style="color:{_SEVERITY_COLOURS[name]}">'
        f"{summary['by_severity'][name]}</span>"
        f'<span class="label">{name}</span></div>'
        for name in SEVERITIES
    )
    rows = []
    for finding in findings:
        flow = "".join(f"<li>{esc(step)}</li>" for step in finding.flow)
        rows.append(
            "<article class=\"finding\">"
            f'<h3><span class="badge" style="background:'
            f'{_SEVERITY_COLOURS[finding.severity]}">'
            f"{esc(finding.severity.upper())}</span> "
            f"{esc(finding.rule_id)} {esc(finding.title)} "
            f"<small>({esc(finding.cwe)})</small></h3>"
            f'<p class="location">{esc(finding.file)}:{finding.line}:'
            f"{finding.column} &middot; sink {esc(finding.sink)}</p>"
            f"<pre>{esc(finding.snippet)}</pre>"
            f"<p><strong>Sources:</strong> {esc(', '.join(finding.sources))}</p>"
            f"<ol>{flow}</ol>"
            f"<p>{esc(finding.message)}</p>"
            f"<p><strong>Fix:</strong> {esc(finding.recommendation)}</p>"
            f'<p class="fingerprint">Fingerprint {esc(finding.fingerprint)}</p>'
            "</article>"
        )
    error_block = ""
    if errors:
        items = "".join(f"<li>{esc(error)}</li>" for error in errors)
        error_block = f'<section class="errors"><h2>Scan errors</h2><ul>{items}</ul></section>'
    body = "".join(rows) or '<p class="clean">No findings in the scanned scope.</p>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sourceline SAST report</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto;
  max-width: 60rem; padding: 0 1rem; color: #1a1a1a; }}
.cards {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.card {{ border: 1px solid #ddd; border-radius: .5rem; padding: 1rem 1.5rem; text-align: center; }}
.count {{ display: block; font-size: 2rem; font-weight: 700; }}
.label {{ text-transform: uppercase; font-size: .75rem; letter-spacing: .05em; }}
.finding {{ border: 1px solid #ddd; border-radius: .5rem; padding: 1rem 1.5rem; margin: 1rem 0; }}
.badge {{ color: #fff; border-radius: .25rem; padding: .1rem .5rem; font-size: .75rem; }}
.location, .fingerprint {{ color: #555; font-family: monospace; font-size: .85rem; }}
pre {{ background: #f6f6f6; padding: .75rem; overflow-x: auto; border-radius: .25rem; }}
.errors {{ color: #b42318; }}
</style>
</head>
<body>
<h1>Sourceline SAST report</h1>
<p>Version {esc(__version__)} &middot; {summary['total']} finding(s) &middot;
{suppressed} suppressed by baseline &middot; {summary['errors']} scan error(s)</p>
<div class="cards">{cards}</div>
{error_block}
{body}
</body>
</html>"""
