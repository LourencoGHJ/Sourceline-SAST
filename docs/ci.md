# CI integration

Exit codes are the contract: `0` clean, `1` findings at or above
`--fail-on`, `2` the scan itself failed. Reports: `--format text|json|
sarif|html|csv|junit`, written to stdout or `--output PATH`.

## Reusable GitHub Action

The repository root ships a composite action, so consumers need three
lines instead of the full wiring below:

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  sourceline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: LourencoGHJ/Sourceline-SAST@v0.3.0
        with:
          paths: src
          profile: owasp
          changed-since: origin/main
```

Inputs: `paths`, `profile` (`ci`/`owasp`/`strict`), `fail-on`,
`format`, `output`, `changed-since`, `python-version`, and
`upload-sarif`. The action registers `.github/problem-matcher.json`
so text-format findings become annotations, and uploads SARIF to Code
Scanning when the format is `sarif`. The same matcher pattern is wired
for VS Code in `.vscode/tasks.json` (Terminal → Run Task →
"Sourceline: scan workspace").

Quality gates and trends work in any CI:

```bash
sourceline src --profile strict
sourceline src --record-history .sourceline-history.jsonl
sourceline --compare-history .sourceline-history.jsonl
sourceline src --format junit --output sourceline-junit.xml
```

## GitHub Actions with Code Scanning (SARIF)

```yaml
name: Sourceline
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  sourceline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install Sourceline
        run: pip install .
      - name: Scan
        run: >
          sourceline src --format sarif --output sourceline.sarif
          --fail-on high --jobs 0 --cache
      - name: Upload to Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sourceline.sarif
```

Findings then appear in the repository Security tab and as pull-request
annotations. This repository ships the same wiring in
`.github/workflows/ci.yml`; a green badge should only be trusted after
the workflow has actually run in GitHub.

## Pull-request (incremental) scans

```bash
# Only files changed versus the base branch, plus worktree changes.
sourceline --changed-since origin/main --fail-on high --cache --jobs 0
```

Cross-file resolution still uses the whole tree, so a changed caller is
checked against unchanged helpers. The cache key includes imported
local modules, so helper changes invalidate their callers.

## Adopting on an existing codebase

```bash
sourceline src --write-baseline baseline.json   # accept today's findings
sourceline src --baseline baseline.json         # fail only on new ones
```

## pre-commit

```yaml
repos:
  - repo: https://github.com/LourencoGHJ/Sourceline-SAST
    rev: v0.3.0
    hooks:
      - id: sourceline
```

The hook definition lives in `.pre-commit-hooks.yaml` and passes staged
Python filenames to the CLI.

## Docker

```bash
docker build -t sourceline-sast .
docker run --rm -v "$PWD:/scan" sourceline-sast src --fail-on high
```

The image runs as a non-root user with `/scan` as the working
directory.

## GitLab CI

```yaml
sourceline:
  image: python:3.12-slim
  script:
    - pip install .
    - sourceline src --format json --output sourceline.json --fail-on high
  artifacts:
    when: always
    paths: [sourceline.json]
```
