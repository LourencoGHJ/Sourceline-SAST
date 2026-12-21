"""Sourceline SAST: taint tracking for Python web code.

Programmatic use::

    from sourceline_sast import scan

    result = scan(["src"], jobs=0, cache_dir=".sourceline-cache")
    for finding in result.findings:
        print(finding.rule_id, finding.file, finding.line)

See ``docs/api.md`` for the full library surface.
"""

__version__ = "0.4.0"

from .analyzer import analyze_file, analyze_source
from .config import ScanConfig, discover_config, load_config
from .dependencies import analyze_dependency_file
from .fixes import Fix, apply_fixes, plan_fixes
from .githistory import scan_git_history
from .history import compare_records, load_history, record_scan
from .iac import analyze_iac_file, is_iac_file
from .metrics import MetricsReport, compute_metrics, quality_findings
from .models import Finding, Taint
from .profiles import PROFILES, Profile, evaluate_profile
from .reporters import owasp_coverage
from .rules import OWASP_TOP_10, RULES, CustomRules, CustomSink, Rule
from .sca import PinnedDependency, collect_pinned, scan_dependencies_osv
from .scanner import ScanResult, analyze_paths, scan

__all__ = [
    "OWASP_TOP_10",
    "PROFILES",
    "RULES",
    "CustomRules",
    "CustomSink",
    "Finding",
    "Fix",
    "MetricsReport",
    "PinnedDependency",
    "Profile",
    "Rule",
    "ScanConfig",
    "ScanResult",
    "Taint",
    "__version__",
    "analyze_file",
    "analyze_dependency_file",
    "analyze_iac_file",
    "analyze_paths",
    "analyze_source",
    "apply_fixes",
    "collect_pinned",
    "compare_records",
    "compute_metrics",
    "evaluate_profile",
    "is_iac_file",
    "load_history",
    "owasp_coverage",
    "plan_fixes",
    "quality_findings",
    "record_scan",
    "scan_dependencies_osv",
    "scan_git_history",
    "discover_config",
    "load_config",
    "scan",
]
