# Changelog

## 0.4.0 - 2026-12-21

Competitive-gap release, driven by docs/competitive-analysis.md
(official public sources for Semgrep, Bandit, Snyk Code, CodeQL/GitHub
Advanced Security and SonarQube/SonarCloud, consulted 2026-12-21;
prices only where officially verified). Test suite grew from 90 to 101
tests; measured line coverage of the package is 90.8% (3658/4029,
stdlib `sys.monitoring` via `tools/coverage.py`).

- SCA with real advisory data: `--sca` checks pinned dependencies
  against OSV.dev (public, keyless), with a 24h JSON cache,
  `--sca-cache` and `--sca-offline`. Only package names/versions leave
  the machine; a failed or offline-uncached lookup is reported as
  "not checked", never as clean. New rule SL-SCA-001 with advisory IDs,
  CVE aliases, severity and fixed versions; duplicate GHSA/PYSEC
  records for one CVE are de-duplicated.
- IaC scanning: Dockerfile, Terraform and Docker Compose checks
  (SL-IAC-001..004), discovered automatically in directory scans and
  changed-file mode.
- Git-history secret scanning: `--scan-git-history` (SL-SECRET-003),
  findings redacted so reports never re-publish a credential.
- Code metrics: `--metrics` (text/JSON) and `--quality` findings for
  overly complex/long functions (SL-QUAL-001, OWASP A04). OWASP
  coverage is now 9 of 10 categories; A09 remains uncovered.
- 29 rules total. Zero runtime dependencies unchanged; the only
  network call in the tool is the opt-in OSV lookup.

## 0.3.0 - 2026-12-21

Rule, reporting, and workflow expansion. Test suite grew from 70 to 90
tests; measured line coverage of the package is 92.5% (3076/3326,
stdlib `sys.monitoring` via `tools/coverage.py`).

- Eight new rules (22 total): JWT `alg=none`/verification disabled,
  CORS wildcard origin with credentials (Flask-CORS, Starlette
  middleware, Django settings pair), cookies missing
  HttpOnly/Secure/SameSite, Django `DEBUG=True`/`ALLOWED_HOSTS=['*']`,
  weak Flask `SECRET_KEY`, high-entropy secret literals (redacted,
  digests/UUIDs excluded), and offline dependency hygiene for
  `requirements*.txt`/`pyproject.toml` — unpinned dependencies and
  plain-HTTP indexes/URLs. No CVE database is claimed.
- Every rule maps to an OWASP Top 10 (2021) category; JSON/SARIF/text/
  HTML/CSV carry the mapping and `--owasp-coverage` reports covered
  and uncovered categories (A04/A09 have no rules).
- CSV and JUnit XML reports alongside text/JSON/SARIF/HTML.
- Quality-gate profiles `--profile ci|owasp|strict` with severity
  budgets, also settable in configuration.
- Structured fix suggestions on every finding, plus safe autofixes
  for trivial patterns only (`yaml.load`→`safe_load`, `verify=False`,
  `debug=True`, missing cookie flags). `--fix` is a dry-run diff;
  `--fix --write` applies. Non-trivial fixes stay human decisions.
- JSONL scan history (`--record-history`) and fingerprint-based
  comparison of the last two runs (`--compare-history`).
- Reusable composite GitHub Action (`action.yml`) with SARIF upload
  and problem matcher; VS Code task with the same matcher pattern.

## 0.2.0 - 2026-12-21

Enterprise-hardening release. Test suite grew from 56 to 70 tests.

- Cross-file/interprocedural taint analysis: project-local imports,
  relative imports, imported classes and methods, and module-level
  values, resolved by path suffix without executing scanned code.
- Incremental CI scans: `--changed`, `--changed-since REF`,
  `--files-from`, a content-addressed cache invalidated by imported
  module changes, and deterministic parallel scanning with `--jobs`.
- Custom rules in configuration: project sources, sinks, and
  sanitizers, plus `.sourcelineignore` with negation.
- Self-contained HTML report alongside text, JSON, and SARIF.
- Documented library API (`scan`, `ScanResult`, custom-rule types).
- Packaging: Dockerfile (non-root), pre-commit hook definition,
  Makefile, ruff/mypy configuration with clean local runs, `py.typed`.
- Honest benchmark tool and recorded results; CycloneDX SBOM generator
  using only the standard library.
- Documentation: product brief with honest scope comparison,
  architecture, threat model, CI/Code Scanning guide, custom rules,
  API, benchmarks, and releasing process.
- Localhost-only attack-simulation lab proving that benign XSS, SQL
  injection, and path-traversal payloads correlate with Sourceline
  findings for the same deliberately vulnerable code.

## 0.1.1 - 2026-12-21

Adversarial QA pass with realistic Flask and Django fixtures.

- Fixed method-call taint mapping, route parameters, request aliases,
  globals and closures, tuple unpacking, container mutation, HTTP URL
  argument selection, keyword-argument sinks, and `pathlib` sinks.
- Reduced false positives for fixed-host URLs, named allowlists with early
  returns, placeholder secrets, secret metadata names such as `token_type`,
  and non-security uses of `random`.
- Added secret detection for keyword arguments and environment fallbacks,
  `hashlib.new()` weak algorithms, `app.debug = True`, and
  `session.verify = False`.
- Fixed duplicate path scanning, BOM and declared source encodings, invalid
  config roots, and config discovery past a plain `pyproject.toml`.
- Memoised repeated local helper analysis so deeply reused helpers do not
  cause exponential rescans.
- Added terminal demonstration captures generated from real outputs and a
  reproducible testing matrix in `docs/testing.md`.

## 0.1.0 - 2026-12-21

Initial release.

- AST-based taint tracking for Python 3.11+ with no runtime dependencies.
- Sources for Flask and Django requests, `input()`, environment variables,
  command-line arguments, and standard input.
- Rules for SQL injection, XSS, command injection, code execution, SSRF,
  path traversal, unsafe deserialisation, unsafe YAML, XXE, weak
  cryptography, insecure randomness, hardcoded secrets, Flask debug mode,
  and disabled TLS verification.
- Contextual sanitizers and simple allowlist-guard recognition.
- Text, JSON, and SARIF 2.1.0 reports.
- TOML/JSON configuration, directory exclusions, disabled rules, inline
  suppressions, and baseline files for CI adoption.
- Vulnerable and safe examples, unit and CLI tests, and GitHub Actions CI.
