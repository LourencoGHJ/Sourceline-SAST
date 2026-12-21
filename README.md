# Sourceline SAST


Sourceline is a static analysis tool that follows user-controlled data
through Python web code and reports where it reaches a dangerous operation:
a SQL query, a shell command, an HTML response, an outbound request, a file
path, a deserialiser, and more.

It is built for developers who want a fast, understandable security check in
CI without adding another dependency tree to audit. Sourceline itself has
**zero runtime dependencies** and runs on Python 3.11+ using only the
standard library.

## Why taint tracking?

Pattern matching alone cannot tell these two lines apart:

```python
cursor.execute(f"SELECT * FROM users WHERE id = {request.args['id']}")
cursor.execute("SELECT * FROM users WHERE id = ?", (request.args["id"],))
```

Sourceline parses the abstract syntax tree, marks values that come from
request data, `input()`, environment variables, `sys.argv`, and standard
input, then propagates that taint through assignments, string formatting,
containers, attribute storage, comprehensions, and calls to functions defined
in the same file. Sanitisation is contextual: `html.escape()` makes a value
safe for HTML output, not for a SQL query, and Sourceline keeps that
distinction.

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

Reports are available as text, JSON, and SARIF 2.1.0. Configuration lives in
`sourceline.toml` or `[tool.sourceline]` in `pyproject.toml`; see
[docs/configuration.md](docs/configuration.md) for exclusions, disabled
rules, baselines, and inline suppressions.

## Architecture

```text
sourceline_sast/
├── models.py      Taint values, findings, severity ordering
├── rules.py       Rule metadata, sources, contextual sanitizers
├── analyzer.py    AST walker, taint propagation, sink checks
├── config.py      TOML/JSON configuration and discovery
├── baseline.py    Accepted-findings baseline files
├── reporters.py   Text, JSON, and SARIF output
└── cli.py         Argument parsing and exit-code policy
```

The analyser is a single pass over each file's AST with a small amount of
interprocedural analysis for functions defined in the same file: tainted
arguments are followed into the callee, and tainted return values flow back
to the caller.

## Limitations

Sourceline is deliberately honest about what it does not do:

- Analysis is per file. Taint does not cross module boundaries, so a helper
  in another module that returns user input will not be recognised as a
  source.
- Dynamic Python — `getattr`, metaclasses, monkey-patching, values flowing
  through databases or caches — can hide both sources and sinks.
- Sanitizer recognition covers common libraries (`html.escape`,
  `markupsafe`, `bleach`, `shlex.quote`, numeric conversion, allowlist
  guards, including named constant allowlists with an early return).
  Custom validation functions are treated as ordinary calls, so expect to
  suppress or baseline those findings after review.
- Pattern rules such as insecure randomness and hardcoded secrets are
  heuristics. They are tuned to be useful, not infallible.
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

## Roadmap

- Cross-module taint summaries for project-local imports.
- More framework sources and sinks (FastAPI, Starlette, SQLAlchemy ORM).
- Rule packs that can be enabled per project.
- A pre-commit hook definition.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports with a minimal
reproducing file are especially welcome; false negatives count.

## License

MIT — see [LICENSE](LICENSE).

Built by [Guilherme Lourenço](https://github.com/LourencoGHJ).
