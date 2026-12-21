"""Software composition analysis against the OSV.dev vulnerability database.

Opt-in and network-aware by design: nothing here runs unless the operator
asks for ``--sca``. Only pinned ``name==version`` dependencies are queried
(OSV needs exact versions); unpinned declarations are already reported by
SL-DEP-001. Results are cached on disk with a TTL so CI can run offline
against a warm cache, and a network failure with no cache is reported as
an error note, never silently treated as "no vulnerabilities".

The OSV API is public and keyless: ``POST https://api.osv.dev/v1/querybatch``
returns advisory IDs per package, ``GET /v1/vulns/{id}`` the full record.
Only package names and versions leave the machine — never source code.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .models import Finding
from .rules import RULES

OSV_API = "https://api.osv.dev/v1"
CACHE_TTL_SECONDS = 24 * 60 * 60
_PINNED = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*$"
)

Transport = Callable[[str, dict | None], dict]


@dataclass(frozen=True)
class PinnedDependency:
    name: str
    version: str
    file: str
    line: int


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned_from_requirements(path: Path, text: str) -> list[PinnedDependency]:
    found = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0].strip().rstrip("\\").strip()
        line = re.sub(r"--hash=\S+", "", line).strip()
        match = _PINNED.match(line)
        if match:
            found.append(
                PinnedDependency(match.group(1), match.group(2), str(path), number)
            )
    return found


def pinned_from_pyproject(path: Path, text: str) -> list[PinnedDependency]:
    import tomllib

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    specs: list[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        specs.extend(project.get("dependencies", []) or [])
        optional = project.get("optional-dependencies", {}) or {}
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    specs.extend(group)
    lines = text.splitlines()
    found = []
    for spec in specs:
        if not isinstance(spec, str):
            continue
        match = _PINNED.match(spec.split(";")[0].strip())
        if match:
            line = next(
                (i for i, raw in enumerate(lines, 1) if spec in raw), 1
            )
            found.append(
                PinnedDependency(match.group(1), match.group(2), str(path), line)
            )
    return found


def collect_pinned(paths: list[Path]) -> list[PinnedDependency]:
    """Pinned dependencies declared in the given dependency files."""
    seen: dict[tuple[str, str], PinnedDependency] = {}
    for path in paths:
        try:
            text = path.read_text(  # sourceline: ignore[SL-PATH-001] operator file
                encoding="utf-8", errors="replace"
            )
        except OSError:
            continue
        if path.name.lower() == "pyproject.toml":
            deps = pinned_from_pyproject(path, text)
        else:
            deps = pinned_from_requirements(path, text)
        for dep in deps:
            seen.setdefault((_normalise(dep.name), dep.version), dep)
    return sorted(seen.values(), key=lambda dep: (_normalise(dep.name), dep.version))


def _default_transport(url: str, payload: dict | None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "sourceline-sast"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:  # noqa: S310 - fixed OSV host
        decoded: dict = json.loads(response.read().decode("utf-8"))
        return decoded


class OsvCache:
    """JSON file cache keyed by ``name@version`` with a TTL."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._data: dict = {}
        try:
            self._data = json.loads(
                self.path.read_text(encoding="utf-8")  # sourceline: ignore[SL-PATH-001]
            )
        except (OSError, ValueError):
            self._data = {}

    def get(self, key: str, now: float) -> list[dict] | None:
        entry = self._data.get(key)
        if not isinstance(entry, dict):
            return None
        if now - float(entry.get("fetched_at", 0)) > CACHE_TTL_SECONDS:
            return None
        vulns = entry.get("vulns")
        return vulns if isinstance(vulns, list) else None

    def put(self, key: str, vulns: list[dict], now: float) -> None:
        self._data[key] = {"fetched_at": now, "vulns": vulns}

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(  # sourceline: ignore[SL-PATH-001] operator cache path
                json.dumps(self._data), encoding="utf-8"
            )
        except OSError:
            pass  # a cache that cannot be written must not fail the scan


def _severity_of(vuln: dict) -> str:
    label = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if label == "CRITICAL":
        return "critical"
    if label == "HIGH":
        return "high"
    if label in {"MODERATE", "MEDIUM"}:
        return "medium"
    if label == "LOW":
        return "low"
    return "high"


def _fixed_versions(vuln: dict, name: str) -> list[str]:
    fixed = []
    for affected in vuln.get("affected", []):
        package = affected.get("package", {})
        if _normalise(str(package.get("name", ""))) != _normalise(name):
            continue
        for range_ in affected.get("ranges", []):
            for event in range_.get("events", []):
                if event.get("fixed"):
                    fixed.append(str(event["fixed"]))
    return sorted(set(fixed))


def _finding(dep: PinnedDependency, vuln: dict) -> Finding:
    rule = RULES["SL-SCA-001"]
    aliases = [str(alias) for alias in vuln.get("aliases", [])]
    identifiers = ", ".join([str(vuln.get("id", "OSV")), *aliases])
    fixed = _fixed_versions(vuln, dep.name)
    fix_text = f" Upgrade to {', '.join(fixed)} or later." if fixed else ""
    summary = str(vuln.get("summary") or vuln.get("details") or "")[:200]
    return Finding(
        rule_id=rule.rule_id,
        title=f"{rule.title}: {dep.name} {dep.version}",
        severity=_severity_of(vuln),
        cwe=rule.cwe,
        file=dep.file,
        line=dep.line,
        column=1,
        sink=f"{dep.name}=={dep.version}",
        sources=("OSV.dev advisory",),
        flow=(f"advisory: {identifiers}",),
        message=f"{dep.name} {dep.version} is affected by {identifiers}. {summary}".strip(),
        recommendation=rule.recommendation + fix_text,
        snippet=f"{dep.name}=={dep.version}",
        owasp=rule.owasp,
    )


def scan_dependencies_osv(
    dependencies: list[PinnedDependency],
    cache_path: str | Path | None = None,
    offline: bool = False,
    transport: Transport | None = None,
    now: float | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return (findings, notes). Notes explain cache/offline behaviour."""
    notes: list[str] = []
    if not dependencies:
        return [], ["sca: no pinned dependencies to check against OSV"]
    moment = time.time() if now is None else now
    cache = OsvCache(cache_path) if cache_path else None
    send = transport or _default_transport

    vulns_by_key: dict[str, list[dict]] = {}
    to_query: list[PinnedDependency] = []
    for dep in dependencies:
        key = f"{_normalise(dep.name)}@{dep.version}"
        cached = cache.get(key, moment) if cache else None
        if cached is not None:
            vulns_by_key[key] = cached
        else:
            to_query.append(dep)

    if to_query and offline:
        notes.append(
            f"sca: offline and no fresh cache for {len(to_query)} package(s); "
            "those were not checked"
        )
        to_query = []
    if to_query:
        try:
            payload = {
                "queries": [
                    {
                        "package": {"name": dep.name, "ecosystem": "PyPI"},
                        "version": dep.version,
                    }
                    for dep in to_query
                ]
            }
            batch = send(f"{OSV_API}/querybatch", payload)
            results = batch.get("results", [])
            for dep, result in zip(to_query, results, strict=False):
                key = f"{_normalise(dep.name)}@{dep.version}"
                records = []
                seen_aliases: set[str] = set()
                for stub in result.get("vulns", []) or []:
                    record = send(f"{OSV_API}/vulns/{stub['id']}", None)
                    aliases = {str(record.get("id")), *map(str, record.get("aliases", []))}
                    if aliases & seen_aliases:
                        continue  # same CVE via GHSA and PYSEC records
                    seen_aliases |= aliases
                    records.append(record)
                vulns_by_key[key] = records
                if cache:
                    cache.put(key, records, moment)
        except Exception as exc:  # network, HTTP, malformed JSON
            notes.append(
                f"sca: OSV lookup failed ({type(exc).__name__}: {exc}); "
                "dependencies were not checked"
            )
    if cache:
        cache.save()

    findings = []
    for dep in dependencies:
        for vuln in vulns_by_key.get(f"{_normalise(dep.name)}@{dep.version}", []):
            findings.append(_finding(dep, vuln))
    findings.sort(key=lambda item: (item.file, item.line, item.sink, item.message))
    return findings, notes
