# Sourceline SAST


Sourceline is a static analysis tool that follows user-controlled data
through Python web code and reports where it reaches a dangerous operation:
a SQL query, a shell command, an HTML response, an outbound request, a file
path, a deserialiser, and more.

It is built for small and medium Python teams who want a fast,
understandable security check in CI and pre-commit without adopting a
large platform or auditing another dependency tree. Sourceline itself
has **zero runtime dependencies** and runs on Python 3.11+ using only
the standard library. The product brief — including an honest scope
comparison with large SAST platforms — is in
[docs/product.md](docs/product.md).

## Why taint tracking?

Pattern matching alone cannot tell these two lines apart:

```python
cursor.execute(f"SELECT * FROM users WHERE id = {request.args['id']}")
cursor.execute("SELECT * FROM users WHERE id = ?", (request.args["id"],))
```

Sourceline parses the abstract syntax tree, marks values that come from
request data, `input()`, environment variables, `sys.argv`, and standard
input, then propagates that taint through assignments, string formatting,
containers, attribute storage, comprehensions, helper functions, methods,
and other modules in the same project. Sanitisation is contextual:
`html.escape()` makes a value safe for HTML output, not for a SQL query,
and Sourceline keeps that distinction.

## Features

- **Cross-file taint tracking** through project-local imports, relative
  imports, imported classes and their methods, and module-level values.
- **Incremental CI scans**: `--changed` / `--changed-since REF` for pull
  requests, a content-addressed `--cache`, and deterministic parallel
  scanning with `--jobs`.
- **Custom rules** declared in configuration — project sources, sinks,
  and sanitizers — plus `.sourcelineignore`, baselines, and inline
  suppressions. See [docs/custom-rules.md](docs/custom-rules.md).
- **29 rules mapped to the OWASP Top 10 (2021)**, including JWT
  verification bypass, CORS wildcard-with-credentials, insecure cookies,
  Django/Flask misconfiguration, and high-entropy secrets.
  `--owasp-coverage` shows covered and uncovered categories honestly
  (9 of 10 covered; A09 logging/monitoring has no rule).
- **Dependency analysis (SCA)**: offline hygiene (unpinned or
  HTTP-fetched dependencies) plus opt-in `--sca`, which checks pinned
  versions against the public OSV.dev advisory database — package
  names/versions only, never source — with a 24h on-disk cache and
  `--sca-offline` for cache-only CI runs. A failed lookup is reported,
  never silently treated as clean.
- **IaC scanning**: Dockerfile (unpinned base image, root user,
  curl-pipe-shell, baked-in secrets), Terraform (world-open ingress,
  public storage, disabled encryption) and Docker Compose
  (privileged containers, Docker socket, host networking).
- **Git-history secret scanning** (`--scan-git-history`): credential
  shapes in past commits, always redacted in reports.
- **Code metrics** (`--metrics`, `--quality`): size, branch complexity
  and long/complex-function findings.
- Positioning against Semgrep, Bandit, Snyk Code, CodeQL and
  SonarQube/SonarCloud — including what Sourceline deliberately does
  not attempt — is documented in
  [docs/competitive-analysis.md](docs/competitive-analysis.md).
- **Reports** as text, JSON, SARIF 2.1.0 (GitHub Code Scanning), HTML,
  CSV, and JUnit XML. See [docs/ci.md](docs/ci.md).
- **Quality-gate profiles** (`--profile ci|owasp|strict`) with severity
  budgets, a JSONL scan history with run comparison
  (`--record-history` / `--compare-history`), and safe autofixes for a
  few trivial patterns (`--fix` is a dry-run diff; `--fix --write`
  applies). Everything else gets a structured fix suggestion.
- **Reusable GitHub Action** (`action.yml`) with problem matcher, plus a
  VS Code task definition in `.vscode/tasks.json`.
- **Library API** for embedding in other tooling; see
  [docs/api.md](docs/api.md).
- **Packaging**: pip, Docker image, pre-commit hook, Makefile targets
  for tests/lint/typecheck/benchmark/SBOM.

## Quick start

Install from a checkout:

```bash
git clone https://github.com/LourencoGHJ/Sourceline-SAST.git
cd Sourceline-SAST
pip install .
sourceline path/to/your/app
```

Or run it without installing:

```bash
python -m sourceline_sast path/to/your/app
```

Try it on the bundled examples:

```bash
sourceline examples/vulnerable.py   # 15 findings, exit code 1
sourceline examples/safe.py         # no findings, exit code 0
```

## Example output

```text
examples/vulnerable.py:23:5 [HIGH] SL-SQL-001 Possible SQL injection (CWE-89)
  cursor.execute(query)
  Sink: execute()
  Sources: request.args
  Flow:
    -> source: request.args (line 21)
    -> propagation: user_id (line 21)
    -> propagation: query (line 22)
    -> sink: execute() (line 23)
  Problem: User-controlled data reaches a SQL query without parameterisation.
  Fix: Use placeholders and pass values as separate parameters.
  Fingerprint: a848c14dc85118e4bd10be4c
```

Every finding shows the source, the propagation path, and the sink, so you
can judge the report instead of trusting a bare rule name.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `SL-SQL-001` | high | SQL injection through string-built queries |
| `SL-XSS-001` | high | Unescaped data marked as safe HTML or returned directly |
| `SL-CMD-001` | critical | Shell command injection |
| `SL-CODE-001` | critical | `eval` / `exec` / `compile` on user input |
| `SL-SSRF-001` | high | Server requests to user-controlled URLs |
| `SL-PATH-001` | high | Path traversal through user-controlled paths |
| `SL-DESER-001` | critical | Pickle and similar unsafe deserialisation |
| `SL-DESER-002` | critical | `yaml.load` without `SafeLoader` |
| `SL-XXE-001` | high | XML parsing without a hardened parser |
| `SL-CRYPTO-001` | medium | MD5, SHA-1, DES, ARC2, ARC4 |
| `SL-CRYPTO-002` | medium | Predictable `random` values in security contexts |
| `SL-SECRET-001` | high | Hardcoded credentials (redacted in reports) |
| `SL-DEBUG-001` | high | Flask debug mode |
| `SL-TLS-001` | high | Disabled TLS certificate verification |
| `SL-JWT-001` | high | JWT `alg=none` or signature verification disabled |
| `SL-CORS-001` | high | CORS wildcard origin with credentials |
| `SL-COOKIE-001` | medium | Cookie missing HttpOnly/Secure/SameSite |
| `SL-DJANGO-001` | high | Django `DEBUG=True` or `ALLOWED_HOSTS=['*']` |
| `SL-FLASK-001` | high | Weak Flask `SECRET_KEY` |
| `SL-SECRET-002` | high | High-entropy secret literal (redacted) |
| `SL-DEP-001` | medium | Dependency not pinned to an exact version |
| `SL-DEP-002` | high | Dependency or index fetched over plain HTTP |

Run `sourceline --list-rules` for the same list from the CLI.

## CI usage

Exit codes are designed for pipelines:

- `0` — no finding at or above the `--fail-on` severity;
- `1` — findings at or above the threshold;
- `2` — the scan itself failed (missing path, syntax error, bad config).

```bash
# Fail the build on high or critical findings, emit SARIF for code scanning
sourceline src --format sarif --output sourceline.sarif --fail-on high

# Adopt Sourceline on an existing codebase without fixing everything at once
sourceline src --write-baseline baseline.json
sourceline src --baseline baseline.json
```

Reports are available as text, JSON, SARIF 2.1.0, HTML, CSV, and JUnit XML. Configuration
lives in `sourceline.toml` or `[tool.sourceline]` in `pyproject.toml`; see
[docs/configuration.md](docs/configuration.md) for exclusions, disabled
rules, baselines, and inline suppressions, and [docs/ci.md](docs/ci.md)
for GitHub Actions, Code Scanning, pre-commit, and Docker wiring.

```bash
# Pull-request scan: changed files only, cached, parallel
sourceline --changed-since origin/main --cache --jobs 0 --fail-on high

# HTML report for humans
sourceline src --format html --output report.html

# Quality gate, OWASP coverage, trend history, safe autofixes
sourceline src --profile owasp --owasp-coverage
sourceline src --record-history .sourceline-history.jsonl
sourceline --compare-history .sourceline-history.jsonl
sourceline src --fix            # dry-run diff, writes nothing
sourceline src --fix --write    # apply the trivial fixes
```

## Architecture

```text
sourceline_sast/
├── models.py      Taint values, findings, severity ordering
├── rules.py       Rule metadata, sources, sanitizers, custom-rule types
├── analyzer.py    Per-file AST walker, taint propagation, sink checks
├── scanner.py     Module index, cross-file resolution, cache, parallel
│                  execution, git diff mode, .sourcelineignore
├── config.py      TOML/JSON configuration and discovery
├── baseline.py    Accepted-findings baseline files
├── dependencies.py Offline requirements/pyproject hygiene checks
├── profiles.py    Quality-gate profiles and budgets
├── history.py     JSONL scan history and comparison
├── fixes.py       Safe deterministic autofixes (dry-run first)
├── reporters.py   Text, JSON, SARIF, HTML, CSV, JUnit, OWASP coverage
└── cli.py         Argument parsing and exit-code policy
```

Tainted arguments are followed into callees — local helpers, methods,
and functions in other project modules — and tainted return values flow
back to the caller. The full design, threat model, and measured
benchmarks are documented in [docs/architecture.md](docs/architecture.md),
[docs/threat-model.md](docs/threat-model.md), and
[docs/benchmarks.md](docs/benchmarks.md).

## Limitations

Sourceline is deliberately honest about what it does not do:

- Cross-file analysis follows project-local imports resolved by path
  suffix. Imports through installed packages or dynamic import machinery
  may not resolve, and Python is the only language analysed — no
  bytecode, templates, or other languages.
- Dynamic Python — `getattr`, metaclasses, monkey-patching, values flowing
  through databases or caches — can hide both sources and sinks.
- Sanitizer recognition covers common libraries (`html.escape`,
  `markupsafe`, `bleach`, `shlex.quote`, numeric conversion, allowlist
  guards). Custom validation functions must be declared in configuration
  (see [docs/custom-rules.md](docs/custom-rules.md)) or their findings
  suppressed after review.
- Pattern rules such as insecure randomness, hardcoded/entropy secrets,
  and dependency pinning are heuristics. Dependency checks are offline:
  they judge pinning and transport, never whether a version has a CVE.
- OWASP categories A04 (Insecure Design) and A09 (Logging/Monitoring)
  have no rules; the coverage report says so instead of implying full
  Top 10 coverage.
- A clean Sourceline report is not proof that an application is secure. It
  is one layer, next to dependency scanning, tests, and code review.

## Demonstration

These terminal captures are generated from real local runs; regenerate them
with `python tools/generate_demo_assets.py`. The test matrix and exact
reproduction commands are in [docs/testing.md](docs/testing.md).

![Sourceline scanning the vulnerable example](docs/assets/vulnerable-scan.svg)

![Sourceline scanning the safe example and running the test suite](docs/assets/safe-and-tests.svg)

![Sourceline rules and SARIF summary](docs/assets/rules-and-sarif.svg)

### Local attack simulation

A deliberately vulnerable standard-library lab app runs only on localhost.
Benign proof payloads for reflected XSS, SQL injection, and path traversal
are sent to that local app, then correlated with the Sourceline findings
for the same code. This proves static detection of the exploited lab
vulnerabilities; it is not DAST and no external site is attacked. See
[docs/attack-simulation.md](docs/attack-simulation.md).

```bash
python examples/lab/run_simulation.py
```

![Sourceline local attack simulation](docs/assets/attack-simulation.svg)

## Documentation

- [Product brief](docs/product.md) — audience, honest scope, licensing,
  enterprise roadmap (future items marked as future).
- [Architecture](docs/architecture.md) ·
  [Threat model](docs/threat-model.md) ·
  [Benchmarks](docs/benchmarks.md) · [Testing](docs/testing.md)
- [CI integration](docs/ci.md) · [Configuration](docs/configuration.md) ·
  [Custom rules](docs/custom-rules.md) · [Library API](docs/api.md) ·
  [Releasing](docs/releasing.md)

## Roadmap

Future work, not current features: more framework sources and sinks
(FastAPI, Starlette, SQLAlchemy ORM), rule packs, additional languages,
a hosted dashboard with SSO/RBAC, and signed releases. See
[docs/product.md](docs/product.md) for the full enterprise roadmap.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports with a minimal
reproducing file are especially welcome; false negatives count.

## License

MIT — see [LICENSE](LICENSE).

Built by [Guilherme Lourenço](https://github.com/LourencoGHJ).
