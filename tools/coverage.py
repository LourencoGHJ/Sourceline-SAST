"""Measure test coverage of the sourceline_sast package, stdlib only.

Uses ``sys.monitoring`` (PEP 669, Python 3.12+) LINE events while the
unittest suite runs; on older interpreters it falls back to the
``trace`` module. Executable lines come from bytecode line starts.
The number is line coverage of the package only; it says nothing
about assertion quality, and code executed in worker subprocesses
(parallel scans) is not counted.

Usage: python tools/coverage.py [--min-percent N]
"""

from __future__ import annotations

import argparse
import dis
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "sourceline_sast"


def _executable_lines(module_file: Path) -> set[int]:
    """Line numbers with bytecode, from the compiled module."""
    code = compile(module_file.read_text(encoding="utf-8"), str(module_file), "exec")
    lines: set[int] = set()
    stack = [code]
    while stack:
        current = stack.pop()
        lines.update(line for _, line in dis.findlinestarts(current) if line)
        stack.extend(
            const for const in current.co_consts if isinstance(const, types.CodeType)
        )
    return lines


def _run_suite() -> bool:
    # Discovery imports the package, so it must run under the tracer or
    # module-level lines would count as uncovered.
    suite = unittest.TestLoader().discover(str(ROOT / "tests"))
    result = unittest.TextTestRunner(verbosity=0).run(suite)
    return result.wasSuccessful()


def _measure_monitoring() -> tuple[set[tuple[str, int]], bool]:
    monitoring = sys.monitoring
    tool_id = monitoring.PROFILER_ID
    executed: set[tuple[str, int]] = set()
    package_prefix = str(PACKAGE)

    def on_line(code, line_number):  # noqa: ANN001, ANN202 - monitoring callback
        filename = code.co_filename
        if filename.startswith(package_prefix):
            executed.add((filename, line_number))
        return None

    monitoring.use_tool_id(tool_id, "sourceline-coverage")
    try:
        monitoring.register_callback(tool_id, monitoring.events.LINE, on_line)
        monitoring.set_events(tool_id, monitoring.events.LINE)
        tests_ok = _run_suite()
    finally:
        monitoring.set_events(tool_id, 0)
        monitoring.register_callback(tool_id, monitoring.events.LINE, None)
        monitoring.free_tool_id(tool_id)
    return executed, tests_ok


def _measure_trace() -> tuple[set[tuple[str, int]], bool]:
    import trace

    tracer = trace.Trace(count=1, trace=0, ignoredirs=[sys.prefix])
    holder: dict[str, bool] = {}
    tracer.runfunc(lambda: holder.update(ok=_run_suite()))
    executed = {
        (filename, line)
        for (filename, line), hits in tracer.results().counts.items()
        if hits
    }
    return executed, holder["ok"]


def measure() -> tuple[dict[Path, tuple[int, int]], bool]:
    sys.path.insert(0, str(ROOT))
    if hasattr(sys, "monitoring"):
        executed, tests_ok = _measure_monitoring()
    else:
        executed, tests_ok = _measure_trace()
    per_file: dict[Path, tuple[int, int]] = {}
    for module_file in sorted(PACKAGE.glob("*.py")):
        executable = _executable_lines(module_file)
        covered = len(
            {
                line
                for filename, line in executed
                if Path(filename).resolve() == module_file.resolve()
            }
            & executable
        )
        per_file[module_file] = (covered, len(executable))
    return per_file, tests_ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--min-percent", type=float, default=0.0)
    args = parser.parse_args()

    per_file, tests_ok = measure()
    total_covered = total_lines = 0
    for module_file, (covered, executable) in per_file.items():
        total_covered += covered
        total_lines += executable
        percent = 100.0 * covered / executable if executable else 100.0
        print(f"{module_file.name:<18} {covered:>5}/{executable:<5} {percent:5.1f}%")
    percent = 100.0 * total_covered / total_lines if total_lines else 100.0
    print(f"{'TOTAL':<18} {total_covered:>5}/{total_lines:<5} {percent:5.1f}%")
    print(f"tests: {'OK' if tests_ok else 'FAILED'}")
    if not tests_ok or percent < args.min_percent:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
