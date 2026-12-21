# Contributing

Thanks for taking an interest in Sourceline SAST.

## Development setup

Sourceline has no runtime dependencies. Clone the repository and run the
tests with the Python version you want to check:

```bash
make test        # unittest suite
make lint        # ruff (dev dependency)
make typecheck   # mypy (dev dependency)
make selfscan    # Sourceline scanning itself
```

Dev tools are optional: `pip install -e ".[dev]"`.

Python 3.11 or newer is required.

## Adding a rule

1. Add the rule metadata to `sourceline_sast/rules.py`.
2. Implement detection in `sourceline_sast/analyzer.py`.
3. Add a vulnerable case and at least one safe case to the tests.
4. Document the rule in the README table.
5. Keep false positives in mind: a noisy rule is usually worse than a
   narrower rule that developers trust.

## Pull requests

- Keep changes focused and explain the security issue being detected.
- Include tests for new behaviour and bug fixes.
- Do not add runtime dependencies without discussing it first; the
  zero-dependency design is deliberate.
- Run the full test suite, lint, typecheck, and the self-scan before
  opening the pull request. Update `docs/testing.md` numbers when they
  change; never claim a result that was not observed.
