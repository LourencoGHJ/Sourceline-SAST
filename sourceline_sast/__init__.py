"""Sourceline SAST: taint tracking for Python web code."""

from .analyzer import analyze_file, analyze_paths, analyze_source
from .models import Finding

__version__ = "0.1.1"
__all__ = ["Finding", "analyze_file", "analyze_paths", "analyze_source", "__version__"]
