"""Secret scanning across git history.

Deleting a secret from the working tree does not remove it from history;
competitors sell this as "historical scanning". This walks added lines in
``git log -p`` output and matches well-known credential shapes. Snippets
are redacted before they reach any report — the finding proves a secret
was committed without re-publishing it.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .models import Finding
from .rules import RULES

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "assigned credential",
        re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\b"
            r"\s*[:=]\s*[\"'](?P<value>[^\"'\s]{12,})[\"']"
        ),
    ),
)

_PLACEHOLDERS = ("example", "placeholder", "changeme", "your-", "xxxx", "test", "dummy")


def _redact(line: str) -> str:
    redacted = line
    for _, pattern in _PATTERNS:
        redacted = pattern.sub("<redacted>", redacted)
    return redacted.strip()[:160]


def scan_git_history(
    root: str | Path,
    max_commits: int = 500,
    disabled_rules: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[str]]:
    """Scan added lines in recent history. Returns (findings, errors)."""
    if "SL-SECRET-003" in disabled_rules:
        return [], []
    result = subprocess.run(
        [
            "git", "-C", str(root), "log", f"-n{max_commits}",
            "-p", "-U0", "--no-color", "--format=commit %H",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return [], [f"git history scan failed: {result.stderr.strip()[:200]}"]

    rule = RULES["SL-SECRET-003"]
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    commit = ""
    current_file = ""
    for raw in result.stdout.splitlines():
        if raw.startswith("commit "):
            commit = raw.split()[1][:12]
            continue
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
            continue
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        line = raw[1:]
        for label, pattern in _PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            value = match.groupdict().get("value", match.group(0))
            if any(marker in value.lower() for marker in _PLACEHOLDERS):
                continue
            key = (label, current_file, value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    file=current_file or "<history>",
                    line=1,
                    column=1,
                    sink=f"{label} in commit {commit}",
                    sources=("git history",),
                    flow=(f"commit: {commit}",),
                    message=rule.message,
                    recommendation=rule.recommendation,
                    snippet=_redact(line),
                    owasp=rule.owasp,
                )
            )
            break
    findings.sort(key=lambda item: (item.file, item.sink))
    return findings, []
