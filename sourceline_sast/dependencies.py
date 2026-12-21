"""Offline dependency hygiene checks for requirements and pyproject files.

This is a heuristic, not a vulnerability database: it never claims a
package has a CVE. It flags two supply-chain smells that need no network
access to judge — dependencies that are not pinned to an exact version
(SL-DEP-001) and dependencies or indexes fetched over plain HTTP
(SL-DEP-002). Pinning is judged strictly: only ``==``/``===`` (or a
full-length commit hash for VCS URLs) counts as pinned.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from .models import Finding
from .rules import RULES

_REQUIREMENT_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PINNED = re.compile(r"^(?:===?)\s*[A-Za-z0-9][A-Za-z0-9.!+_-]*\s*$")
_COMMIT_HASH = re.compile(r"@[0-9a-fA-F]{40}(?:#|$)")
_INSECURE_URL = re.compile(r"(?:^|[\s=(\"'])http://[^\s\"')]+")
_INDEX_OPTION = re.compile(r"^--(?:extra-)?index-url\s*[= ]\s*(\S+)")


def is_dependency_file(path: Path) -> bool:
    name = path.name.lower()
    return name == "pyproject.toml" or (
        name.startswith("requirements") and name.endswith(".txt")
    )


def _finding(
    rule_id: str, path: Path, line: int, sink: str, snippet: str
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        cwe=rule.cwe,
        file=str(path),
        line=line,
        column=1,
        sink=sink,
        sources=("dependency declaration",),
        flow=(f"pattern: {sink} (line {line})",),
        message=rule.message,
        recommendation=rule.recommendation,
        snippet=snippet.strip()[:160],
        owasp=rule.owasp,
    )


def _check_spec(
    spec: str, path: Path, line: int, snippet: str, findings: list[Finding]
) -> None:
    """Judge one PEP 508-ish requirement string."""
    text = spec.strip().strip(",").strip()
    if not text or text.startswith("#"):
        return
    if _INSECURE_URL.search(text):
        findings.append(
            _finding("SL-DEP-002", path, line, "insecure dependency URL", snippet)
        )
        return
    # Direct references and VCS URLs: name @ url / git+https://...@ref
    url_part = text.split("@", 1)[1].strip() if " @ " in text else ""
    if url_part.startswith(("http://", "https://", "git+", "hg+", "svn+")) or text.startswith(
        ("git+", "hg+", "svn+")
    ):
        if not _COMMIT_HASH.search(text):
            findings.append(
                _finding(
                    "SL-DEP-001", path, line, "unpinned VCS/URL dependency", snippet
                )
            )
        return
    match = _REQUIREMENT_NAME.match(text)
    if not match:
        return
    rest = match.group(3).split(";")[0].strip()  # drop environment marker
    if rest and _PINNED.match(rest):
        return
    findings.append(
        _finding("SL-DEP-001", path, line, f"unpinned dependency {match.group(1)}", snippet)
    )


def analyze_requirements(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    # Join backslash continuations so --hash lines stay with their entry.
    logical: list[tuple[int, str]] = []
    buffer = ""
    start = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = number
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        logical.append((start, buffer + stripped))
        buffer = ""
    if buffer:
        logical.append((start, buffer))

    for number, raw in logical:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        index_match = _INDEX_OPTION.match(line)
        if index_match:
            if index_match.group(1).startswith("http://"):
                findings.append(
                    _finding("SL-DEP-002", path, number, "insecure package index", raw)
                )
            continue
        if line.startswith(("-r ", "--requirement", "-c ", "--constraint")):
            continue  # included files are scanned on their own
        if line.startswith(("-e ", "--editable")):
            line = line.split(None, 1)[1] if " " in line else ""
        elif line.startswith("-"):
            if _INSECURE_URL.search(line):
                findings.append(
                    _finding("SL-DEP-002", path, number, "insecure option URL", raw)
                )
            continue
        # Strip trailing comments and hash options for spec judging.
        spec = re.split(r"\s#", line)[0]
        spec = re.sub(r"--hash=\S+", "", spec).strip()
        _check_spec(spec, path, number, raw, findings)
    return findings


def _line_of(lines: list[str], needle: str) -> int:
    for number, line in enumerate(lines, start=1):
        if needle and needle in line:
            return number
    return 1


def analyze_pyproject(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return findings  # malformed TOML is a build error, not a finding here

    specs: list[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        specs.extend(project.get("dependencies", []) or [])
        optional = project.get("optional-dependencies", {}) or {}
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    specs.extend(group)
    build = data.get("build-system", {})
    if isinstance(build, dict):
        specs.extend(build.get("requires", []) or [])
    poetry = (
        data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(data.get("tool"), dict)
        else {}
    )
    if isinstance(poetry, dict):
        for name, value in poetry.items():
            if name.lower() == "python":
                continue
            if isinstance(value, str):
                specs.append(f"{name}{value if value[0] in '<>=!~' else '==' + value}")
            elif isinstance(value, dict) and isinstance(value.get("version"), str):
                version = value["version"]
                specs.append(f"{name}{version if version[0] in '<>=!~^' else '==' + version}")
            elif isinstance(value, dict) and isinstance(value.get("git"), str):
                specs.append(f"{name} @ git+{value['git']}")

    for spec in specs:
        if isinstance(spec, str):
            line = _line_of(lines, spec)
            _check_spec(spec, path, line, lines[line - 1] if lines else spec, findings)

    for number, raw_line in enumerate(lines, start=1):
        lowered = raw_line.lower()
        if "http://" in lowered and any(
            word in lowered for word in ("index", "url", "source", "repository")
        ):
            findings.append(
                _finding("SL-DEP-002", path, number, "insecure package index", raw_line)
            )
    return findings


def analyze_dependency_file(
    path: str | Path, disabled_rules=frozenset()
) -> list[Finding]:
    file_path = Path(path)
    text = file_path.read_text(  # sourceline: ignore[SL-PATH-001] scanned project file
        encoding="utf-8", errors="replace"
    )
    if file_path.name.lower() == "pyproject.toml":
        findings = analyze_pyproject(file_path, text)
    else:
        findings = analyze_requirements(file_path, text)
    return [finding for finding in findings if finding.rule_id not in disabled_rules]
