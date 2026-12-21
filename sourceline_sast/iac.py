"""Basic infrastructure-as-code checks: Dockerfile, Terraform, Compose.

Line-oriented heuristics in the spirit of the dependency checks: they
catch the misconfigurations that show up in every IaC benchmark (root
containers, unpinned base images, world-open security groups, privileged
containers) without pretending to be a full IaC policy engine.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding
from .rules import RULES


def is_iac_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
        or name.endswith(".tf")
        or name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
    )


def _finding(rule_id: str, path: Path, line: int, sink: str, snippet: str) -> Finding:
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
        sources=("infrastructure declaration",),
        flow=(f"pattern: {sink} (line {line})",),
        message=rule.message,
        recommendation=rule.recommendation,
        snippet=snippet.strip()[:160],
        owasp=rule.owasp,
    )


_SECRET_ENV = re.compile(
    r"^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API[_-]?KEY)\w*\s*=\s*\S+",
    re.IGNORECASE,
)
_CURL_PIPE_SHELL = re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b")


def analyze_dockerfile(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    has_user = False
    last_from_line = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM "):
            last_from_line = number
            image = line.split()[1] if len(line.split()) > 1 else ""
            name = image.split("@")[0]
            tag = name.rsplit(":", 1)[1] if ":" in name.rsplit("/", 1)[-1] else ""
            if "@sha256:" not in image and tag in {"", "latest"}:
                findings.append(
                    _finding("SL-IAC-001", path, number, "unpinned base image", raw)
                )
        elif upper.startswith("USER "):
            has_user = True
            user = line.split()[1].split(":")[0] if len(line.split()) > 1 else ""
            if user in {"root", "0"}:
                findings.append(
                    _finding("SL-IAC-002", path, number, "container runs as root", raw)
                )
        elif upper.startswith("ADD ") and ("http://" in line or "https://" in line):
            findings.append(
                _finding("SL-IAC-001", path, number, "remote ADD without checksum", raw)
            )
        if _CURL_PIPE_SHELL.search(line):
            findings.append(
                _finding("SL-IAC-001", path, number, "curl piped to shell", raw)
            )
        if _SECRET_ENV.match(line) and "$" not in line.split("=", 1)[1]:
            findings.append(
                _finding("SL-IAC-002", path, number, "secret baked into image", raw)
            )
    if not has_user:
        findings.append(
            _finding(
                "SL-IAC-002",
                path,
                last_from_line,
                "no USER instruction (runs as root)",
                "Dockerfile has no USER instruction",
            )
        )
    return findings


def analyze_terraform(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if "0.0.0.0/0" in line and any(
            word in line for word in ("cidr", "ingress", "allow")
        ) or ('"0.0.0.0/0"' in line and "cidr_blocks" in line):
            findings.append(
                _finding("SL-IAC-003", path, number, "world-open ingress", raw)
            )
        if re.search(r'acl\s*=\s*"public-read', line):
            findings.append(
                _finding("SL-IAC-003", path, number, "public storage ACL", raw)
            )
        if re.search(r"encrypted\s*=\s*false", line) or re.search(
            r"storage_encrypted\s*=\s*false", line
        ):
            findings.append(
                _finding("SL-IAC-003", path, number, "encryption disabled", raw)
            )
        if re.search(r"publicly_accessible\s*=\s*true", line):
            findings.append(
                _finding("SL-IAC-003", path, number, "publicly accessible resource", raw)
            )
    return findings


def analyze_compose(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if re.match(r"privileged:\s*true", line):
            findings.append(
                _finding("SL-IAC-004", path, number, "privileged container", raw)
            )
        if "docker.sock" in line:
            findings.append(
                _finding("SL-IAC-004", path, number, "docker socket mounted", raw)
            )
        if re.match(r"network_mode:\s*[\"']?host", line):
            findings.append(
                _finding("SL-IAC-004", path, number, "host network mode", raw)
            )
        if re.search(r"image:\s*\S+:latest\s*$", line) or re.match(
            r"image:\s*[A-Za-z0-9._/-]+\s*$", line
        ):
            findings.append(
                _finding("SL-IAC-001", path, number, "unpinned container image", raw)
            )
    return findings


def analyze_iac_file(
    path: str | Path, disabled_rules: frozenset[str] = frozenset()
) -> list[Finding]:
    file_path = Path(path)
    text = file_path.read_text(  # sourceline: ignore[SL-PATH-001] scanned project file
        encoding="utf-8", errors="replace"
    )
    name = file_path.name.lower()
    if name.endswith(".tf"):
        findings = analyze_terraform(file_path, text)
    elif name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        findings = analyze_compose(file_path, text)
    else:
        findings = analyze_dockerfile(file_path, text)
    return [finding for finding in findings if finding.rule_id not in disabled_rules]
