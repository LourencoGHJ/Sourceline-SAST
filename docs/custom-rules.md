# Custom rules

Projects have their own sources, sinks, and sanitizers. Declare them in
`sourceline.toml` or `[tool.sourceline]` in `pyproject.toml`; no plugin
code runs, so configuration stays reviewable in a pull request.

```toml
[tool.sourceline.custom]
# Calls whose return value is attacker-controlled.
sources = ["myapp.auth.current_input", "myapp.web.raw_body"]

# Calls that clean a value for specific sink categories.
# Categories: sql, xss, command, code, ssrf, path, deserialization,
# xxe, or any custom category used by a custom sink. "all" cleans every
# built-in category.
[tool.sourceline.custom.sanitizers]
"myapp.validation.clean_html" = ["xss"]
"myapp.validation.checked_id" = ["all"]

# Dangerous calls that must not receive tainted data.
[[tool.sourceline.custom.sinks]]
call = "myapp.billing.charge_card"
rule_id = "SL-CUSTOM-101"
title = "Tainted amount reaches billing"
severity = "high"
cwe = "CWE-20"
category = "billing"
argument = 0
message = "User-controlled data reaches the billing API."
recommendation = "Validate the amount against the order total first."
```

The same structure works in JSON under a `"custom"` key.

## Name matching

Names are dotted call names after import-alias resolution:
`from myapp import dispatch` followed by `dispatch(...)` matches a
declared `myapp.dispatch`. A bare declared name (`dispatch`) matches
any call with that final component. Prefer fully dotted names; bare
names are convenient but can over-match unrelated helpers.

## Semantics

- A custom **source** taints its return value like `request.args` does.
- A custom **sanitizer** marks taint clean only for the listed
  categories, exactly like `html.escape` cleans only XSS.
- A custom **sink** reports when the selected argument (default: the
  first) carries taint that is not clean for the sink's category.
  Custom findings appear in every report format, including SARIF rule
  metadata, and can be disabled or suppressed by rule ID like built-ins.

Keep custom rule IDs in the `SL-CUSTOM-*` range so they never collide
with built-in rules.
