"""Project-level orchestration: cross-file analysis, caching, parallelism.

The per-file engine lives in :mod:`sourceline_sast.analyzer`. This module
decides which files are entry points, resolves calls into other
project-local modules, and makes repeated CI scans cheap through an
incremental cache and deterministic parallel execution.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import subprocess
import time
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from tokenize import open as tokenize_open

from . import __version__
from .analyzer import NOT_ROUTED, FileAnalyzer
from .config import DEFAULT_EXCLUDES
from .dependencies import analyze_dependency_file, is_dependency_file
from .iac import analyze_iac_file, is_iac_file
from .models import Finding, Taint
from .rules import CustomRules


@dataclass
class ScanResult:
    findings: list[Finding]
    errors: list[str]
    files_scanned: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    duration_seconds: float = 0.0


# --------------------------------------------------------------------------
# File discovery and ignore rules


def _is_excluded(path: Path, patterns: Iterable[str]) -> bool:
    text = path.as_posix()
    for pattern in patterns:
        if pattern in path.parts:
            return True
        if fnmatch.fnmatch(text, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
    return False


def load_ignore_patterns(path: str | Path) -> tuple[str, ...]:
    patterns: list[str] = []
    # Operator-supplied ignore file.
    text = Path(path).read_text(encoding="utf-8")  # sourceline: ignore[SL-PATH-001]
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            patterns.append(stripped)
    return tuple(patterns)


def discover_ignore_file(start: str | Path = ".") -> Path | None:
    current = Path(start).resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        candidate = directory / ".sourcelineignore"
        if candidate.is_file():
            return candidate
    return None


def _matches_ignore(relative: str, patterns: Iterable[str]) -> bool:
    """Gitignore-flavoured matching: last matching pattern wins, ``!``
    re-includes, a trailing ``/`` matches a directory subtree, and a
    pattern without ``/`` matches any path component."""
    ignored = False
    parts = relative.split("/")
    for pattern in patterns:
        negated = pattern.startswith("!")
        body = pattern[1:] if negated else pattern
        body = body.lstrip("/")
        matched = False
        if body.endswith("/"):
            directory = body.rstrip("/")
            matched = any(
                fnmatch.fnmatch("/".join(parts[: index + 1]), directory)
                or fnmatch.fnmatch(part, directory)
                for index, part in enumerate(parts[:-1])
            )
        elif "/" in body:
            matched = fnmatch.fnmatch(relative, body) or fnmatch.fnmatch(
                relative, body + "/*"
            )
        else:
            matched = any(fnmatch.fnmatch(part, body) for part in parts)
        if matched:
            ignored = not negated
    return ignored


def _package_root(file_path: Path) -> Path:
    current = file_path.resolve().parent
    while (current / "__init__.py").is_file() and current.parent != current:
        current = current.parent
    return current


def collect_files(
    paths: Iterable[str | Path],
    exclude: Iterable[str] = DEFAULT_EXCLUDES,
    ignore_patterns: Iterable[str] = (),
    ignore_root: str | Path | None = None,
) -> tuple[list[Path], list[Path], list[str]]:
    """Return (entry files, index files, errors).

    Index files are every Python file under the scanned roots; they exist
    so imports can be resolved even when only a subset is an entry point
    (diff mode). Entry files additionally honour exclusions and
    ``.sourcelineignore`` patterns.
    """
    patterns = tuple(exclude)
    ignore = tuple(ignore_patterns)
    root = Path(ignore_root).resolve() if ignore_root else Path.cwd()
    entries: list[Path] = []
    index: list[Path] = []
    errors: list[str] = []

    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            errors.append(f"path not found: {path}")
        elif path.is_dir():
            candidates = sorted(path.rglob("*.py"))
            index.extend(
                candidate
                for candidate in candidates
                if not _is_excluded(candidate, patterns)
            )
            dependency_files = sorted(
                candidate
                for pattern in (
                    "requirements*.txt", "pyproject.toml", "Dockerfile",
                    "Dockerfile.*", "*.dockerfile", "*.tf",
                    "docker-compose.yml", "docker-compose.yaml",
                    "compose.yml", "compose.yaml",
                )
                for candidate in path.rglob(pattern)
            )
            entries.extend(
                candidate
                for candidate in candidates + dependency_files
                if not _is_excluded(candidate, patterns)
                and not _ignored(candidate, ignore, root)
            )
        elif path.suffix == ".py":
            package = _package_root(path)
            index.extend(
                candidate
                for candidate in sorted(package.rglob("*.py"))
                if not _is_excluded(candidate, patterns)
            )
            if not _is_excluded(path, patterns) and not _ignored(path, ignore, root):
                entries.append(path)
        elif is_dependency_file(path) or is_iac_file(path):
            if not _is_excluded(path, patterns) and not _ignored(path, ignore, root):
                entries.append(path)
        else:
            errors.append(f"not a scannable file: {path}")

    def unique(files: list[Path]) -> list[Path]:
        seen: dict[Path, Path] = {}
        for file_path in files:
            seen.setdefault(file_path.resolve(), file_path)
        return list(seen.values())

    return unique(entries), unique(index), errors


def _ignored(path: Path, patterns: tuple[str, ...], root: Path) -> bool:
    if not patterns:
        return False
    try:
        relative = path.resolve().relative_to(root).as_posix()
    except ValueError:
        relative = path.as_posix()
    return _matches_ignore(relative, patterns)


# --------------------------------------------------------------------------
# Module index and cross-file resolution


class ModuleIndex:
    """Maps dotted module names to files by path suffix.

    ``app/helpers.py`` is indexed as both ``helpers`` and ``app.helpers``
    so absolute, relative, and ``src``-layout imports resolve without
    executing or configuring ``sys.path``.
    """

    def __init__(self, files: Iterable[Path]) -> None:
        self._modules: dict[str, Path] = {}
        for file_path in files:
            for name in self._names_for(file_path):
                existing = self._modules.get(name)
                if existing is None or len(str(file_path)) < len(str(existing)):
                    self._modules[name] = file_path

    @staticmethod
    def _names_for(file_path: Path) -> list[str]:
        parts = list(file_path.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        parts = [part for part in parts if part not in {"/", ".", ".."}]
        names = []
        for depth in range(1, min(len(parts), 6) + 1):
            names.append(".".join(parts[-depth:]))
        return names

    def resolve(self, dotted: str) -> tuple[Path, tuple[str, ...]] | None:
        """Resolve ``module.attr[.attr]`` to (file, attribute chain)."""
        parts = [part for part in dotted.split(".") if part]
        best: tuple[int, Path, tuple[str, ...]] | None = None
        for start in range(len(parts)):
            candidate = parts[start:]
            for split in range(len(candidate) - 1, 0, -1):
                module = ".".join(candidate[:split])
                file_path = self._modules.get(module)
                if file_path is not None:
                    score = split - start  # prefer longer, earlier matches
                    if best is None or score > best[0]:
                        best = (score, file_path, tuple(candidate[split:]))
        if best is None:
            return None
        return best[1], best[2]

    def resolve_module(self, dotted: str) -> Path | None:
        parts = [part for part in dotted.split(".") if part]
        for start in range(len(parts)):
            file_path = self._modules.get(".".join(parts[start:]))
            if file_path is not None:
                return file_path
        return None


class ProjectScanner:
    """Analyses entry files with taint flowing across local modules."""

    def __init__(
        self,
        index: ModuleIndex,
        disabled_rules: frozenset[str] = frozenset(),
        custom: CustomRules | None = None,
    ) -> None:
        self.index = index
        self.disabled_rules = disabled_rules
        self.custom = custom or CustomRules()
        self._analyzers: dict[Path, FileAnalyzer] = {}
        self._call_stack: set[tuple] = set()
        self._call_cache: dict[tuple, Taint | None] = {}

    def analyzer_for(self, path: Path) -> FileAnalyzer:
        resolved = path.resolve()
        analyzer = self._analyzers.get(resolved)
        if analyzer is None:
            with tokenize_open(resolved) as handle:
                source = handle.read()
            analyzer = FileAnalyzer(
                path,
                source,
                self.disabled_rules,
                self.custom,
                resolver=self.resolve_call,
                value_resolver=self.resolve_value,
            )
            self._analyzers[resolved] = analyzer
        return analyzer

    def resolve_call(
        self,
        caller: FileAnalyzer,
        target: str,
        node: ast.Call,
        arg_taints: list[Taint | None],
        keyword_taints: list[Taint | None],
    ) -> Taint | object:
        resolved = self.index.resolve(target)
        if resolved is None:
            return NOT_ROUTED
        file_path, chain = resolved
        if file_path.resolve() == caller.path.resolve():
            return NOT_ROUTED  # same-file calls are handled by the caller
        try:
            analyzer = self.analyzer_for(file_path)
        except (OSError, SyntaxError, UnicodeDecodeError):
            return None

        signature = (
            file_path.resolve(),
            chain,
            tuple(
                (taint.sources, taint.sanitized_for) if taint else None
                for taint in (*arg_taints, *keyword_taints)
            ),
        )
        if signature in self._call_cache:
            return self._call_cache[signature]
        if signature in self._call_stack:
            return None

        result: Taint | None = None
        self._call_stack.add(signature)
        try:
            result = self._dispatch(analyzer, chain, node, arg_taints, keyword_taints)
        finally:
            self._call_stack.discard(signature)
        if result is not None:
            result = result.with_step(
                f"propagation: {target}() in {file_path.name} (line {node.lineno})"
            )
        self._call_cache[signature] = result
        return result

    def resolve_value(
        self, caller: FileAnalyzer, target: str, node: ast.AST
    ) -> Taint | object:
        """Taint of an imported module-level value, if it has one."""
        resolved = self.index.resolve(target)
        if resolved is None:
            return NOT_ROUTED
        file_path, chain = resolved
        if file_path.resolve() == caller.path.resolve() or len(chain) != 1:
            return NOT_ROUTED
        try:
            analyzer = self.analyzer_for(file_path)
        except (OSError, SyntaxError, UnicodeDecodeError):
            return NOT_ROUTED
        name = chain[0]
        if name in analyzer.functions or name in analyzer.classes:
            return NOT_ROUTED
        return analyzer.module_env().get(name)

    def _dispatch(
        self,
        analyzer: FileAnalyzer,
        chain: tuple[str, ...],
        node: ast.Call,
        arg_taints: list[Taint | None],
        keyword_taints: list[Taint | None],
    ) -> Taint | None:
        if len(chain) == 1:
            name = chain[0]
            if name in analyzer.functions:
                info = analyzer.functions[name][0]
                return analyzer.analyze_call(
                    info, name, node, arg_taints, keyword_taints
                )
            if name in analyzer.classes:
                methods = analyzer.classes[name]
                if "__init__" in methods:
                    analyzer.analyze_call(
                        methods["__init__"],
                        "__init__",
                        node,
                        arg_taints,
                        keyword_taints,
                        is_method_call=True,
                    )
                return None
            # Imported module-level value, e.g. ``from helpers import NAME``.
            return analyzer.module_env().get(name)
        if len(chain) == 2:
            class_name, method = chain
            methods = analyzer.classes.get(class_name, {})
            if method in methods:
                return analyzer.analyze_call(
                    methods[method],
                    method,
                    node,
                    arg_taints,
                    keyword_taints,
                    is_method_call=True,
                )
        return None

    def analyze_entry(self, path: Path) -> list[Finding]:
        analyzer = self.analyzer_for(path)
        analyzer.analyze()
        findings: dict[tuple, Finding] = {}
        for other in self._analyzers.values():
            for finding in other.findings:
                key = (
                    finding.rule_id,
                    finding.file,
                    finding.line,
                    finding.column,
                    finding.sink,
                )
                findings.setdefault(key, finding)
        return sorted(
            findings.values(),
            key=lambda item: (item.file, item.line, item.column, item.rule_id),
        )


# --------------------------------------------------------------------------
# Incremental cache


def _file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _dependency_closure(entry: Path, index: ModuleIndex) -> set[Path]:
    """Entry file plus every project-local module it transitively imports."""
    seen: set[Path] = set()
    queue = [entry]
    while queue:
        current = queue.pop()
        resolved = current.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            tree = ast.parse(current.read_bytes().decode("utf-8", "replace"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    modules = [node.module]
                    modules += [
                        f"{node.module}.{alias.name}" for alias in node.names
                    ]
                else:
                    modules = [alias.name for alias in node.names]
            for module in modules:
                target = index.resolve_module(module)
                if target is not None and target.resolve() not in seen:
                    queue.append(target)
    return seen


class ScanCache:
    """Content-addressed per-entry cache.

    A cache entry is valid only while the entry file, every project-local
    module it imports, the rule configuration, and the Sourceline version
    are unchanged, so cross-file findings cannot go stale silently.
    """

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def _key(
        self,
        entry: Path,
        index: ModuleIndex,
        disabled_rules: frozenset[str],
        custom: CustomRules,
    ) -> str:
        digest = hashlib.sha256()
        digest.update(__version__.encode())
        digest.update(json.dumps(sorted(disabled_rules)).encode())
        digest.update(json.dumps(custom.fingerprint_data(), sort_keys=True).encode())
        digest.update(str(entry.resolve()).encode())
        for dependency in sorted(_dependency_closure(entry, index)):
            digest.update(str(dependency).encode())
            try:
                digest.update(_file_digest(dependency).encode())
            except OSError:
                digest.update(b"<unreadable>")
        return digest.hexdigest()

    def load(
        self,
        entry: Path,
        index: ModuleIndex,
        disabled_rules: frozenset[str],
        custom: CustomRules,
    ) -> list[Finding] | None:
        key = self._key(entry, index, disabled_rules, custom)
        cache_file = self.directory / f"{key}.json"
        try:
            payload = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        findings = []
        for item in payload.get("findings", []):
            item = dict(item)
            item.pop("fingerprint", None)
            item.pop("fix", None)
            item["sources"] = tuple(item.get("sources", ()))
            item["flow"] = tuple(item.get("flow", ()))
            findings.append(Finding(**item))
        return findings

    def store(
        self,
        entry: Path,
        index: ModuleIndex,
        disabled_rules: frozenset[str],
        custom: CustomRules,
        findings: list[Finding],
    ) -> None:
        key = self._key(entry, index, disabled_rules, custom)
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            payload = {"findings": [finding.to_dict() for finding in findings]}
            (self.directory / f"{key}.json").write_text(
                json.dumps(payload), encoding="utf-8"
            )
        except OSError:
            pass  # a cache that cannot be written must not fail the scan


# --------------------------------------------------------------------------
# Git diff mode


def git_root(start: str | Path = ".") -> Path | None:
    result = subprocess.run(
        ["git", "-C", str(start), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return Path(result.stdout.strip())


def changed_files(
    root: str | Path, since: str | None = None
) -> tuple[list[Path], list[str]]:
    """Python files changed in a git worktree.

    With ``since``: ``git diff --name-only <since>...HEAD`` plus worktree
    changes. Without: staged, unstaged, and untracked files versus HEAD.
    """
    root_path = Path(root)
    commands: list[list[str]] = []
    if since:
        commands.append(["diff", "--name-only", f"{since}...HEAD"])
        commands.append(["diff", "--name-only", "HEAD"])
    else:
        commands.append(["diff", "--name-only", "HEAD"])
        commands.append(["diff", "--cached", "--name-only"])
    commands.append(["ls-files", "--others", "--exclude-standard"])

    names: list[str] = []
    errors: list[str] = []
    for command in commands:
        result = subprocess.run(
            ["git", "-C", str(root_path), *command],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            if since and "diff" in command and since in " ".join(command):
                errors.append(
                    f"git diff against {since} failed: {result.stderr.strip()}"
                )
            continue
        names.extend(
            line.strip() for line in result.stdout.splitlines() if line.strip()
        )

    files: list[Path] = []
    seen: set[Path] = set()
    for name in names:
        candidate = root_path / name
        if (
            candidate.suffix == ".py"
            or is_dependency_file(candidate)
            or is_iac_file(candidate)
        ) and candidate.is_file():
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(candidate)
    return sorted(files), errors


# --------------------------------------------------------------------------
# Top-level scan


def _scan_one(job: tuple) -> tuple[list[Finding], list[str]]:
    entry, index_files, disabled_rules, custom = job
    if is_dependency_file(entry) or is_iac_file(entry):
        analyze = analyze_iac_file if is_iac_file(entry) else analyze_dependency_file
        try:
            return analyze(entry, disabled_rules), []
        except OSError as exc:
            return [], [f"could not read {entry}: {exc}"]
    scanner = ProjectScanner(ModuleIndex(index_files), disabled_rules, custom)
    try:
        return scanner.analyze_entry(entry), []
    except RecursionError:
        return [], [f"could not analyse {entry}: expression nesting too deep"]
    except SyntaxError as exc:
        return [], [f"syntax error in {entry}:{exc.lineno}: {exc.msg}"]
    except (OSError, UnicodeDecodeError) as exc:
        return [], [f"could not read {entry}: {exc}"]


def scan(
    paths: Iterable[str | Path],
    exclude: Iterable[str] = DEFAULT_EXCLUDES,
    disabled_rules: Iterable[str] = (),
    custom: CustomRules | None = None,
    ignore_patterns: Iterable[str] = (),
    ignore_root: str | Path | None = None,
    jobs: int = 1,
    cache_dir: str | Path | None = None,
    entry_files: list[Path] | None = None,
) -> ScanResult:
    """Scan files or directories, following taint across local modules.

    ``entry_files`` overrides discovery (diff mode): those files are the
    entry points while ``paths`` still defines the resolution index.
    ``jobs=0`` uses every CPU; results are sorted, so parallel and
    sequential runs produce identical reports.
    """
    started = time.perf_counter()
    custom = custom or CustomRules()
    disabled = frozenset(disabled_rules)
    entries, index_files, errors = collect_files(
        paths, exclude, ignore_patterns, ignore_root
    )
    if entry_files is not None:
        wanted = {path.resolve() for path in entry_files}
        entries = [path for path in entries if path.resolve() in wanted]
        known = {path.resolve() for path in index_files}
        index_files = index_files + [
            path for path in entry_files if path.resolve() not in known
        ]
    index = ModuleIndex(index_files)
    cache = ScanCache(cache_dir) if cache_dir else None

    findings: list[Finding] = []
    pending: list[Path] = []
    hits = 0
    for entry in entries:
        cached = cache.load(entry, index, disabled, custom) if cache else None
        if cached is None:
            pending.append(entry)
        else:
            hits += 1
            findings.extend(cached)

    jobs_list = [
        (entry, index_files, disabled, custom) for entry in pending
    ]
    workers = (os.cpu_count() or 1) if jobs == 0 else max(1, jobs)
    results: list[tuple[list[Finding], list[str]]] = []
    if workers > 1 and len(jobs_list) > 1:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_scan_one, jobs_list))
    else:
        results = [_scan_one(job) for job in jobs_list]

    for entry, (entry_findings, entry_errors) in zip(pending, results, strict=False):
        findings.extend(entry_findings)
        errors.extend(entry_errors)
        if cache and not entry_errors:
            cache.store(entry, index, disabled, custom, entry_findings)

    deduped: dict[tuple, Finding] = {}
    for finding in findings:
        key = (
            finding.rule_id,
            finding.file,
            finding.line,
            finding.column,
            finding.sink,
        )
        deduped.setdefault(key, finding)
    ordered = sorted(
        deduped.values(),
        key=lambda item: (item.file, item.line, item.column, item.rule_id),
    )
    return ScanResult(
        findings=ordered,
        errors=errors,
        files_scanned=len(entries),
        cache_hits=hits,
        cache_misses=len(pending),
        duration_seconds=time.perf_counter() - started,
    )


def analyze_paths(
    paths: Iterable[str | Path],
    exclude: Iterable[str] = DEFAULT_EXCLUDES,
    disabled_rules: Iterable[str] = (),
    **kwargs,
) -> tuple[list[Finding], list[str]]:
    """Backward-compatible wrapper returning ``(findings, errors)``."""
    result = scan(paths, exclude, disabled_rules, **kwargs)
    return result.findings, result.errors
