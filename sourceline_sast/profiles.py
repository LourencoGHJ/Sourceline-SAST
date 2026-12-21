"""Quality-gate profiles: named pass/fail thresholds for CI.

A profile bundles a fail-on severity with per-severity budgets. The
gate is evaluated on findings after baseline suppression, so adopting
a profile on a legacy codebase still works with a baseline.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import Finding


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    fail_on: str
    min_severity: str = "low"
    # Maximum tolerated findings per severity; missing means unlimited.
    max_by_severity: dict[str, int] = field(default_factory=dict)
    max_total: int | None = None
    owasp_only: bool = False


PROFILES: dict[str, Profile] = {
    profile.name: profile
    for profile in (
        Profile(
            name="ci",
            description="Default pipeline gate: no high or critical findings.",
            fail_on="high",
            max_by_severity={"critical": 0, "high": 0},
        ),
        Profile(
            name="owasp",
            description=(
                "OWASP Top 10 gate: no critical/high mapped findings and "
                "at most 10 medium mapped findings."
            ),
            fail_on="high",
            max_by_severity={"critical": 0, "high": 0, "medium": 10},
            owasp_only=True,
        ),
        Profile(
            name="strict",
            description="Zero-findings gate for new or sensitive services.",
            fail_on="low",
            max_total=0,
        ),
    )
}


def evaluate_profile(profile: Profile, findings: Iterable[Finding]) -> list[str]:
    """Return gate failure reasons; an empty list means the gate passes."""
    scoped = [
        finding
        for finding in findings
        if not profile.owasp_only or finding.owasp
    ]
    counts = Counter(finding.severity for finding in scoped)
    reasons = []
    for severity, maximum in sorted(profile.max_by_severity.items()):
        if counts.get(severity, 0) > maximum:
            reasons.append(
                f"{counts[severity]} {severity} finding(s) exceed "
                f"profile '{profile.name}' budget of {maximum}"
            )
    if profile.max_total is not None and len(scoped) > profile.max_total:
        reasons.append(
            f"{len(scoped)} finding(s) exceed profile '{profile.name}' "
            f"budget of {profile.max_total}"
        )
    return reasons
