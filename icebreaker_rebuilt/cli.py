"""Interface de linha de comandos."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence

from . import __version__
from .analyzer import SEVERITY_ORDER, Finding, analyze_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="icebreaker-rebuilt",
        description="SAST Python com taint tracking básico (AST, sem dependências externas).",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="ficheiro(s) .py ou diretório(s) a analisar",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="formato de saída (predefinição: text)",
    )
    parser.add_argument(
        "--min-severity",
        choices=tuple(SEVERITY_ORDER),
        default="low",
        help="severidade mínima a mostrar",
    )
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITY_ORDER, "never"),
        default="high",
        help="severidade mínima para exit code 1 em CI (predefinição: high)",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def _filter_findings(findings: list[Finding], min_severity: str) -> list[Finding]:
    threshold = SEVERITY_ORDER[min_severity]
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]


def _render_text(findings: list[Finding], errors: list[str]) -> str:
    lines: list[str] = []
    if not findings:
        lines.append("Sem findings no âmbito analisado.")
    for finding in findings:
        lines.append(
            f"{finding.file}:{finding.line}:{finding.column} "
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} ({finding.cwe})"
        )
        lines.append(f"  Sink: {finding.sink}")
        lines.append(f"  Fontes: {', '.join(finding.sources)}")
        lines.append("  Fluxo:")
        for step in finding.flow:
            lines.append(f"    -> {step}")
        lines.append(f"  Problema: {finding.message}")
        lines.append(f"  Correção: {finding.recommendation}")
        lines.append("")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(
        f"{severity}={counts.get(severity, 0)}"
        for severity in ("critical", "high", "medium", "low")
    )
    lines.append(f"Resumo: {len(findings)} finding(s) ({summary})")
    for error in errors:
        lines.append(f"Erro: {error}")
    return "\n".join(lines)


def _render_json(findings: list[Finding], errors: list[str]) -> str:
    counts = Counter(f.severity for f in findings)
    payload = {
        "tool": "icebreaker-rebuilt",
        "version": __version__,
        "summary": {
            "total": len(findings),
            "by_severity": {
                severity: counts.get(severity, 0)
                for severity in ("critical", "high", "medium", "low")
            },
            "errors": len(errors),
        },
        "findings": [finding.to_dict() for finding in findings],
        "errors": errors,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings, errors = analyze_paths(args.paths)
    visible = _filter_findings(findings, args.min_severity)

    if args.format == "json":
        print(_render_json(visible, errors))
    else:
        print(_render_text(visible, errors))

    if errors:
        return 2
    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
