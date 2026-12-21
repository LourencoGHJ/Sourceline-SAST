"""Safe, deterministic autofixes for a small set of trivial patterns.

Only rewrites whose result is unambiguous are offered:

- ``yaml.load(x)`` -> ``yaml.safe_load(x)`` when no Loader is passed;
- ``verify=False`` -> ``verify=True`` in HTTP client calls;
- ``app.run(debug=True)`` -> ``debug=False``;
- ``set_cookie(...)`` gains missing ``httponly``/``secure``/``samesite``
  keyword arguments with conservative values.

Everything else needs a human decision (parameterising SQL, choosing
an allowlist, rotating a secret), so it is reported with a structured
fix suggestion instead of being rewritten. Planning never writes;
applying is an explicit separate step.
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Fix:
    rule_id: str
    file: str
    line: int
    description: str
    start: int  # byte offset into the UTF-8 source
    end: int
    replacement: str


def _line_offsets(source: str) -> list[int]:
    offsets = [0]
    total = 0
    for line in source.splitlines(keepends=True):
        total += len(line.encode("utf-8"))
        offsets.append(total)
    return offsets


def _offset(offsets: list[int], lineno: int, col: int) -> int:
    return offsets[lineno - 1] + col


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def plan_fixes(
    source: str, path: str | Path = "<memory>", disabled_rules=frozenset()
) -> list[Fix]:
    tree = ast.parse(source, filename=str(path))
    offsets = _line_offsets(source)
    fixes: list[Fix] = []

    def add(rule_id: str, node: ast.AST, description: str, replacement: str,
            start_node: ast.AST | None = None, end_node: ast.AST | None = None):
        if rule_id in disabled_rules:
            return
        start_node = start_node or node
        end_node = end_node or node
        fixes.append(
            Fix(
                rule_id=rule_id,
                file=str(path),
                line=int(getattr(node, "lineno", 1)),
                description=description,
                start=_offset(
                    offsets,
                    int(getattr(start_node, "lineno", 1)),
                    int(getattr(start_node, "col_offset", 0)),
                ),
                end=_offset(
                    offsets,
                    int(getattr(end_node, "end_lineno", 1)),
                    int(getattr(end_node, "end_col_offset", 0)),
                ),
                replacement=replacement,
            )
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        short = dotted.rsplit(".", 1)[-1] if dotted else ""
        keywords = {kw.arg: kw for kw in node.keywords if kw.arg}

        if dotted in {"yaml.load", "load"} and dotted.startswith("yaml"):
            if len(node.args) <= 1 and "Loader" not in keywords:
                func = node.func
                assert isinstance(func, ast.Attribute)
                add(
                    "SL-DESER-002", node, "yaml.load -> yaml.safe_load",
                    "safe_load", start_node=func, end_node=func,
                )
                # The replacement above spans "yaml.load"; narrow it to
                # just the attribute name by rebuilding the fix.
                fix = fixes.pop()
                attr_start = fix.end - len(b"load")
                fixes.append(
                    Fix(fix.rule_id, fix.file, fix.line, fix.description,
                        attr_start, fix.end, "safe_load")
                )
            continue

        if short == "set_cookie":
            missing = []
            for flag, value in (
                ("httponly", "True"), ("secure", "True"), ("samesite", '"Lax"')
            ):
                # Only absent flags are added; an explicit False/None is
                # a deliberate choice the autofix must not override.
                if keywords.get(flag) is None:
                    missing.append(f"{flag}={value}")
            if missing:
                # Insert before the closing parenthesis.
                insert_at = _offset(
                    offsets,
                    int(getattr(node, "end_lineno", 1)),
                    int(getattr(node, "end_col_offset", 0)),
                ) - 1
                separator = ", " if (node.args or node.keywords) else ""
                fixes.append(
                    Fix(
                        "SL-COOKIE-001", str(path),
                        int(getattr(node, "lineno", 1)),
                        "add cookie flags " + ", ".join(missing),
                        insert_at, insert_at, separator + ", ".join(missing),
                    )
                )
            continue

        verify = keywords.get("verify")
        if (
            verify is not None
            and isinstance(verify.value, ast.Constant)
            and verify.value.value is False
            and short in {"get", "post", "put", "patch", "delete", "head",
                          "request", "urlopen", "Session", "Client"}
        ):
            add("SL-TLS-001", node, "verify=False -> verify=True", "True",
                start_node=verify.value, end_node=verify.value)
        debug = keywords.get("debug")
        if (
            short == "run"
            and debug is not None
            and isinstance(debug.value, ast.Constant)
            and debug.value.value is True
        ):
            add("SL-DEBUG-001", node, "debug=True -> debug=False", "False",
                start_node=debug.value, end_node=debug.value)

    return sorted(fixes, key=lambda fix: (fix.start, fix.end))


def apply_fixes(source: str, fixes: list[Fix]) -> str:
    data = source.encode("utf-8")
    for fix in sorted(fixes, key=lambda item: item.start, reverse=True):
        data = data[: fix.start] + fix.replacement.encode("utf-8") + data[fix.end:]
    return data.decode("utf-8")


def render_fix_diff(path: str | Path, source: str, fixes: list[Fix]) -> str:
    if not fixes:
        return ""
    updated = apply_fixes(source, fixes)
    diff = difflib.unified_diff(
        source.splitlines(keepends=True),
        updated.splitlines(keepends=True),
        fromfile=str(path),
        tofile=f"{path} (sourceline --fix)",
    )
    header = "".join(
        f"# {fix.rule_id} line {fix.line}: {fix.description}\n" for fix in fixes
    )
    return header + "".join(diff)
