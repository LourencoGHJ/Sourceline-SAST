"""IceBreaker Rebuilt — SAST Python original com taint tracking."""

from .analyzer import Finding, analyze_file, analyze_paths, analyze_source

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "__version__",
    "analyze_file",
    "analyze_paths",
    "analyze_source",
]
