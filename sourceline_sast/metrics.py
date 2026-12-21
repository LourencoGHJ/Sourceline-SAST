"""Code-quality metrics: size, complexity, and long functions.

Sonar-style platforms pair security with maintainability. This is the
honest small version: per-file lines, function count, cyclomatic-style
branch complexity, and quality findings for functions that are hard to
review safely. Metrics never block a build unless the operator asks for
``--quality`` findings through the normal severity gate.
"""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from pathlib import Path
from tokenize import open as tokenize_open

from .models import Finding
from .rules import RULES

COMPLEXITY_LIMIT = 15
FUNCTION_LINES_LIMIT = 80
_BRANCH_NODES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith,
    ast.comprehension, ast.BoolOp, ast.IfExp, ast.Match, ast.ExceptHandler,
)


@dataclass
class FunctionMetric:
    name: str
    file: str
    line: int
    lines: int
    complexity: int


@dataclass
class MetricsReport:
    files: int = 0
    lines_of_code: int = 0
    functions: list[FunctionMetric] = field(default_factory=list)

    @property
    def average_complexity(self) -> float:
        if not self.functions:
            return 0.0
        return sum(item.complexity for item in self.functions) / len(self.functions)

    @property
    def max_complexity(self) -> int:
        return max((item.complexity for item in self.functions), default=0)

    def to_dict(self) -> dict:
        return {
            "files": self.files,
            "lines_of_code": self.lines_of_code,
            "functions": len(self.functions),
            "average_complexity": round(self.average_complexity, 2),
            "max_complexity": self.max_complexity,
            "complex_functions": [
                vars(item) for item in self.functions
                if item.complexity > COMPLEXITY_LIMIT
            ],
            "long_functions": [
                vars(item) for item in self.functions
                if item.lines > FUNCTION_LINES_LIMIT
            ],
        }


def _complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(child, _BRANCH_NODES):
            score += 1
    return score


def compute_metrics(files: list[Path]) -> MetricsReport:
    report = MetricsReport()
    for path in files:
        try:
            with tokenize_open(path) as handle:
                source = handle.read()
            tree = ast.parse(source)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        report.files += 1
        report.lines_of_code += sum(
            1 for line in source.splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = node.end_lineno or node.lineno
                report.functions.append(
                    FunctionMetric(
                        name=node.name,
                        file=str(path),
                        line=node.lineno,
                        lines=end - node.lineno + 1,
                        complexity=_complexity(node),
                    )
                )
    report.functions.sort(key=lambda item: -item.complexity)
    return report


def quality_findings(
    report: MetricsReport, disabled_rules: frozenset[str] = frozenset()
) -> list[Finding]:
    if "SL-QUAL-001" in disabled_rules:
        return []
    rule = RULES["SL-QUAL-001"]
    findings = []
    for item in report.functions:
        problems = []
        if item.complexity > COMPLEXITY_LIMIT:
            problems.append(f"complexity {item.complexity} > {COMPLEXITY_LIMIT}")
        if item.lines > FUNCTION_LINES_LIMIT:
            problems.append(f"{item.lines} lines > {FUNCTION_LINES_LIMIT}")
        if not problems:
            continue
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                file=item.file,
                line=item.line,
                column=1,
                sink=f"function {item.name}()",
                sources=("code metrics",),
                flow=tuple(problems),
                message=rule.message,
                recommendation=rule.recommendation,
                snippet=f"def {item.name}(...)  # {', '.join(problems)}",
                owasp=rule.owasp,
            )
        )
    return findings


def render_metrics(report: MetricsReport, as_json: bool = False) -> str:
    if as_json:
        return json.dumps(report.to_dict(), indent=2)
    data = report.to_dict()
    lines = [
        "Sourceline code metrics",
        f"Files: {data['files']}  Lines of code: {data['lines_of_code']}  "
        f"Functions: {data['functions']}",
        f"Average complexity: {data['average_complexity']}  "
        f"Max complexity: {data['max_complexity']}",
    ]
    for label, key in (("Complex functions", "complex_functions"),
                       ("Long functions", "long_functions")):
        items = data[key]
        lines.append(f"{label}: {len(items)}")
        for item in items[:10]:
            lines.append(
                f"  {item['file']}:{item['line']} {item['name']}() "
                f"complexity={item['complexity']} lines={item['lines']}"
            )
    return "\n".join(lines)
