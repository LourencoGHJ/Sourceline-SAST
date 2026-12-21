# Library API

Sourceline can be embedded in other tooling. The public surface is
exported from `sourceline_sast` and typed (`py.typed` is shipped).

## Scan a project

```python
from sourceline_sast import scan

result = scan(
    ["src"],
    jobs=0,                              # parallel, deterministic output
    cache_dir=".sourceline-cache",       # incremental cache
    disabled_rules={"SL-CRYPTO-002"},
)
for finding in result.findings:
    print(finding.rule_id, finding.severity, finding.file, finding.line)
print(result.files_scanned, result.cache_hits, result.errors)
```

`scan()` returns a `ScanResult` with `findings`, `errors`,
`files_scanned`, `cache_hits`, `cache_misses`, and `duration_seconds`.
`analyze_paths()` is the older `(findings, errors)` tuple wrapper.

## Scan one file or a string

```python
from sourceline_sast import analyze_file, analyze_source

findings = analyze_file("app/views.py")
findings = analyze_source("eval(input())\n", path="snippet.py")
```

Single-file analysis does not resolve imports into other modules; use
`scan()` for cross-file taint.

## Custom rules in code

```python
from sourceline_sast import CustomRules, CustomSink, scan

custom = CustomRules(
    sources=frozenset({"myapp.current_input"}),
    sinks=(CustomSink(call="myapp.dispatch", rule_id="SL-CUSTOM-001"),),
    sanitizers={"myapp.validate": frozenset({"custom"})},
)
result = scan(["src"], custom=custom)
```

## Configuration

```python
from sourceline_sast import discover_config, load_config

path = discover_config("src")
config = load_config(path) if path else None
```

`ScanConfig` carries exclusions, severity thresholds, format, jobs,
cache directory, disabled rules, and custom rules.

## Findings and reporters

`Finding` is a frozen dataclass: `rule_id`, `title`, `severity`, `cwe`,
`file`, `line`, `column`, `sink`, `sources`, `flow`, `message`,
`recommendation`, `snippet`, plus a stable `fingerprint` property and
`to_dict()`.

```python
from sourceline_sast.reporters import render_html, render_json, render_sarif, render_text

sarif = render_sarif(result.findings, result.errors)
html = render_html(result.findings, result.errors)
```

Pass `extra_rules=config.custom.rule_map()` to `render_sarif` when
custom sinks are in use so their metadata is embedded.
