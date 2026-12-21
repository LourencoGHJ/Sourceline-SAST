from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Rules with a safe, deterministic, local autofix (see fixes.py).
AUTOFIXABLE_RULES = frozenset(
    {"SL-DESER-002", "SL-TLS-001", "SL-DEBUG-001", "SL-COOKIE-001"}
)
ALL_CATEGORIES = frozenset(
    {
        "sql",
        "xss",
        "command",
        "code",
        "ssrf",
        "path",
        "deserialization",
        "xxe",
    }
)


@dataclass(frozen=True)
class Taint:
    """Where a value came from and the contexts it has been cleaned for."""

    sources: tuple[str, ...]
    flow: tuple[str, ...]
    sanitized_for: frozenset[str] = frozenset()

    def merged(self, other: Taint) -> Taint:
        sources = tuple(dict.fromkeys((*self.sources, *other.sources)))
        flow = tuple(dict.fromkeys((*self.flow, *other.flow)))[-16:]
        # A combined value is only as clean as its dirtiest part.
        return Taint(sources, flow, self.sanitized_for & other.sanitized_for)

    def with_step(self, step: str) -> Taint:
        if step in self.flow:
            return self
        return Taint(self.sources, (*self.flow, step)[-16:], self.sanitized_for)

    def sanitized(self, categories: Iterable[str]) -> Taint:
        return Taint(
            self.sources,
            self.flow,
            self.sanitized_for | frozenset(categories),
        )

    def is_unsafe_for(self, category: str) -> bool:
        return category not in self.sanitized_for


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    file: str
    line: int
    column: int
    sink: str
    sources: tuple[str, ...]
    flow: tuple[str, ...]
    message: str
    recommendation: str
    snippet: str = ""
    owasp: str = ""

    @property
    def fix(self) -> dict:
        """Structured remediation guidance for tooling consumers."""
        return {
            "summary": self.recommendation,
            "autofixable": self.rule_id in AUTOFIXABLE_RULES,
        }

    @property
    def fingerprint(self) -> str:
        identity = "|".join(
            (self.rule_id, self.file, self.sink, self.snippet.strip())
        )
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["sources"] = list(self.sources)
        data["flow"] = list(self.flow)
        data["fingerprint"] = self.fingerprint
        data["fix"] = self.fix
        return data
