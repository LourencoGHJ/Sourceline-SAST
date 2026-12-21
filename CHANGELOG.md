# Changelog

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
