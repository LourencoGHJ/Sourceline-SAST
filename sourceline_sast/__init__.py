"""Sourceline SAST: taint tracking for Python web code.

Programmatic use::

    from sourceline_sast import scan

    result = scan(["src"], jobs=0, cache_dir=".sourceline-cache")
    for finding in result.findings:
        print(finding.rule_id, finding.file, finding.line)

See ``docs/api.md`` for the full library surface.
"""

__version__ = "0.2.0"

from .analyzer import analyze_file, analyze_source
from .config import ScanConfig, discover_config, load_config
from .models import Finding, Taint
from .rules import RULES, CustomRules, CustomSink, Rule
from .scanner import ScanResult, analyze_paths, scan

__all__ = [
    "RULES",
    "CustomRules",
    "CustomSink",
    "Finding",
    "Rule",
    "ScanConfig",
    "ScanResult",
    "Taint",
    "__version__",
    "analyze_file",
    "analyze_paths",
    "analyze_source",
    "discover_config",
    "load_config",
    "scan",
]
