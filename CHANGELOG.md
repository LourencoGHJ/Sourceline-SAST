# Changelog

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
