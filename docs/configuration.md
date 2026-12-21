# Configuration

Sourceline looks for `sourceline.toml`, `.sourceline.toml`, or a
`[tool.sourceline]` table in `pyproject.toml`, starting from the first path
you scan and walking up parent directories. Use `--config PATH` to choose a
file explicitly, or `--no-config` to ignore configuration.

```toml
# sourceline.toml
format = "text"
min_severity = "low"
fail_on = "high"
exclude = ["migrations", "generated_*.py"]
disabled_rules = ["SL-CRYPTO-002"]
```

The same keys work in JSON:

```json
{
  "format": "sarif",
  "fail_on": "medium",
  "exclude": ["migrations"]
}
```

Command-line flags override file values. Exclusions match directory names
and glob patterns against file names and paths.

## Baselines

A baseline records findings you have reviewed and accepted, so CI only fails
on new ones:

```bash
sourceline src --write-baseline baseline.json
sourceline src --baseline baseline.json
```

Fingerprints are built from the rule, file, sink, and source line text, so
moving code up or down does not invalidate an entry. Editing the flagged
line does, which forces a fresh review.

## Inline suppressions

Suppress one finding where it occurs, with a comment explaining why in the
surrounding code:

```python
response = requests.get(url)  # sourceline: ignore[SL-SSRF-001]
```

Omitting the rule list suppresses every rule on that line. Prefer naming the
rule; blanket suppressions hide regressions.
