# Testing Sourceline

This document records what is covered by the automated tests and how to
reproduce the checks locally. It is evidence of a local run, not a claim
that GitHub Actions is green: the workflow definition is in
`.github/workflows/ci.yml`, but a green CI badge should only be trusted
after that workflow has actually run in the GitHub repository.

## Environment used for the recorded run

- Date: 2026-12-21
- Python: 3.12.3
- Sourceline: 0.1.1
- Runtime dependencies: none
- Test runner: Python standard-library `unittest`

## Reproduce everything

From a clean checkout:

```bash
python -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/sourceline --version
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/sourceline examples/vulnerable.py --no-config
.venv/bin/sourceline examples/safe.py --no-config
.venv/bin/sourceline sourceline_sast --no-config
.venv/bin/python examples/lab/run_simulation.py
python tools/generate_demo_assets.py
```

Expected exit codes:

- vulnerable example: `1`, with 15 findings;
- safe example: `0`, with no findings;
- self-scan of `sourceline_sast/`: `0`, with no findings;
- local attack simulation: `0`, with 3/3 payloads correlated;
- test suite: `0`.

## Recorded local results

```text
$ python -m unittest discover -s tests -q
Ran 56 tests in 1.510s
OK

$ sourceline examples/vulnerable.py --no-config --format json
summary: total=15, critical=5, high=8, medium=2, low=0, errors=0
exit code: 1

$ sourceline examples/safe.py --no-config
No findings in the scanned scope.
exit code: 0

$ sourceline sourceline_sast --no-config
No findings in the scanned scope.
exit code: 0
```

A clean-copy installation into a fresh virtual environment was also
checked: `sourceline --version` reported `sourceline 0.1.1`, and the
installed console script scanned the safe example with exit code `0`.

As an additional smoke test on real code outside this repository, the
Python 3.12 standard-library `http` and `email` packages were scanned
with no findings and no errors. A wider scan of the local Python 3.12
standard library, excluding its `test` package, completed in about
8.5 seconds with 45 findings and no scan errors. Most of those findings
are command-line tools deliberately opening or executing paths supplied
through `sys.argv` or environment variables; they are reported because
Sourceline treats those as taint sources, not because every one is a
confirmed vulnerability.

## Coverage matrix

| Area | What is exercised |
| --- | --- |
| Flask fixtures | Route parameters, `request.args/form`, method helpers, SQL injection, XSS through `Markup`, SSRF, shell command injection; safe versions use parameterised SQL, `escape`, named host allowlists, and argument-list subprocess calls |
| Django fixtures | `req.GET`, `request.POST`, `request.body`, raw cursor SQL, `mark_safe`, pickle deserialisation, SSRF; safe versions use parameterised SQL, `escape`, JSON, and named host allowlists |
| Taint propagation | Assignments, f-strings, concatenation, containers, container mutation, tuple unpacking, attributes, subscripts, comprehensions, globals, closures, local helpers, methods, async helpers, repeated helper calls |
| Sources | Flask and Django request data, route parameters, Starlette-style `await request.json()`, `input()`, environment variables, `sys.argv`, standard input |
| Sanitizers | Contextual HTML escaping, numeric conversion, `shlex.quote`, `basename`, parameterised SQL, subprocess without a shell, fixed-host URLs, allowlist guards and early-return allowlists |
| Pattern rules | Weak hashes including `hashlib.new`, security-context randomness, hardcoded secrets with redaction, placeholder secrets, Flask debug assignments, disabled TLS verification |
| CLI | Text, JSON and SARIF output, `--list-rules`, `--output`, `--exclude`, `--disable`, `--min-severity`, `--fail-on`, missing paths, syntax errors, duplicate paths, BOM and declared source encodings |
| Configuration | TOML and JSON config, invalid rule IDs, invalid config roots, discovery through parent directories past a plain `pyproject.toml` |
| Baselines | Writing a baseline and suppressing the recorded finding on the next run |
| Examples | The vulnerable example produces exactly 15 findings; the safe example and the package self-scan produce none |
| Local attack simulation | Deliberately vulnerable localhost lab, benign XSS/SQLi/path-traversal payloads, controls, and attack-to-finding correlation; see [attack-simulation.md](attack-simulation.md) |
| Performance regression | A chain of 17 helpers that each call the previous helper twice is analysed without exponential rescanning |

The framework fixtures live in `tests/fixtures/`:

- `flask_vulnerable.py` — 5 expected findings;
- `flask_safe.py` — 0 expected findings;
- `django_vulnerable.py` — 4 expected findings;
- `django_safe.py` — 0 expected findings.

They are analysed statically by the tests; Flask and Django do not need
to be installed to run the suite.

## Demonstration captures

The SVG files in `docs/assets/` are generated by
`tools/generate_demo_assets.py` from real command output:

- `vulnerable-scan.svg` — first findings and the final summary from the
  vulnerable example, with an explicit omission marker;
- `safe-and-tests.svg` — safe example scan and the unittest result;
- `rules-and-sarif.svg` — `--list-rules` output and counts parsed from a
  real SARIF report;
- `attack-simulation.svg` — real output from the localhost attack
  simulation, with all three payloads correlated to findings.

Regenerate them after changing output formats or examples:

```bash
python tools/generate_demo_assets.py
```

## Limitations of this proof

- Passing these tests proves the covered patterns behave as expected; it
  does not prove that arbitrary Flask, Django, FastAPI, or SQLAlchemy
  applications are free of false negatives.
- Analysis is per file. Taint does not cross module boundaries.
- Dynamic Python, custom sanitizers, values stored in databases or
  caches, and framework behaviour hidden behind decorators can still
  hide sources or sinks.
- Pattern rules are heuristics. In particular, `sys.argv` and environment
  variables are treated as taint sources even in command-line tools where
  using them is intentional.
- The recorded run used Python 3.12.3. The package declares support for
  Python 3.11+, and the CI workflow is configured for 3.11, 3.12, and
  3.13, but those other versions were not executed in this local run.
