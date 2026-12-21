# Testing Sourceline

This document records what is covered by the automated tests and how to
reproduce the checks locally. It is evidence of a local run, not a claim
that GitHub Actions is green: the workflow definition is in
`.github/workflows/ci.yml`, but a green CI badge should only be trusted
after that workflow has actually run in the GitHub repository.

## Environment used for the recorded run

- Date: 2026-12-21
- Python: 3.12.3
- Sourceline: 0.4.0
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
Ran 101 tests in 3.255s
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
checked: `sourceline --version` reported `sourceline 0.4.0`, and the
installed console script scanned the safe example with exit code `0`.

As an additional smoke test on real code outside this repository,
`tools/benchmark.py` scanned the Python 3.12 standard-library `http`,
`email`, `json`, and `xml` packages (61 files, 26,142 lines) with no
findings and no errors in 2.80s single-threaded and 1.95s with
`--jobs 4`. See [benchmarks.md](benchmarks.md) for methodology and
caveats. Wider stdlib scans do report findings in command-line tools
that deliberately open or execute paths supplied through `sys.argv` or
environment variables; they are reported because Sourceline treats
those as taint sources, not because every one is a confirmed
vulnerability.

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
| Cross-file analysis | Sink in an imported helper, source returned from an imported helper, sanitizer in another module, method of an imported class, relative imports, imported module-level values, module-attribute calls |
| Custom rules | Config-declared sources/sinks/sanitizers via library API and TOML, custom rule metadata in SARIF |
| Incremental scans | `.sourcelineignore` with negation, cache hits, cache invalidation when an imported helper changes, parallel results identical to sequential, git `--changed` in a real temporary repository, `--files-from` lists |
| HTML report | Self-contained output, finding content escaped, no external references |
| v0.3 rules | JWT alg=none/verify-off, CORS wildcard+credentials (Flask and Django settings), cookie flags, Django DEBUG/ALLOWED_HOSTS, weak Flask SECRET_KEY, entropy secrets with redaction and digest exclusion, requirements/pyproject pinning and insecure indexes |
| OWASP mapping | Every rule maps to an OWASP Top 10 (2021) category; A09 reported as uncovered (9 of 10 covered since v0.4) |
| Reports | CSV rows, JUnit XML failures/errors, OWASP coverage table |
| Profiles/history/fix | Gate budgets for ci/owasp/strict, JSONL record + fingerprint comparison, autofix dry-run leaves files untouched and `--write` applies only trivial rewrites |
| Coverage | `python tools/coverage.py` (stdlib `sys.monitoring`): 90.8% line coverage of `sourceline_sast/` (3658/4029 lines) on the recorded run; worker-subprocess lines are not counted |
| Lint and types | `ruff check sourceline_sast tests tools` clean; `mypy sourceline_sast` clean (10 files), run locally with ruff 0.17.8 / mypy 2.5.0 |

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
- Cross-file analysis follows project-local imports resolved by path
  suffix; installed-package internals and dynamic imports may not
  resolve. Python only — no bytecode or other languages.
- Dynamic Python, undeclared custom sanitizers, values stored in
  databases or caches, and framework behaviour hidden behind decorators
  can still hide sources or sinks.
- Pattern rules are heuristics. In particular, `sys.argv` and environment
  variables are treated as taint sources even in command-line tools where
  using them is intentional.
- The recorded run used Python 3.12.3. The package declares support for
  Python 3.11+, and the CI workflow is configured for 3.11, 3.12, and
  3.13, but those other versions were not executed in this local run.
