# Architecture

Sourceline is a single Python package with no runtime dependencies.
The design goal is that a security engineer can read the whole analyser
in an afternoon and predict what it will report.

```text
sourceline_sast/
├── models.py      Taint values, findings, severity ordering
├── rules.py       Rule metadata, sources, sanitizers, custom-rule types
├── analyzer.py    Per-file AST walker: taint propagation and sink checks
├── scanner.py     Project orchestration: module index, cross-file
│                  resolution, incremental cache, parallel execution,
│                  git diff mode, .sourcelineignore handling
├── config.py      TOML/JSON configuration and discovery
├── baseline.py    Accepted-findings baseline files
├── reporters.py   Text, JSON, SARIF 2.1.0, and self-contained HTML
└── cli.py         Argument parsing and exit-code policy
```

## Data flow

1. **Discovery** (`scanner.collect_files`) expands the requested paths
   into entry files, applying exclusions and `.sourcelineignore`
   patterns. Every Python file under the scanned roots also enters the
   module index, even when it is not an entry point — that is what makes
   diff mode able to resolve imports into unchanged files.
2. **Module index** (`scanner.ModuleIndex`) maps dotted module names to
   files by path suffix: `app/helpers.py` answers to both `helpers` and
   `app.helpers`, so absolute, relative, and `src`-layout imports
   resolve without executing code or configuring `sys.path`.
3. **Per-file analysis** (`analyzer.FileAnalyzer`) parses the AST,
   records imports, functions, and classes, then walks statements with
   an environment mapping names to `Taint` values. Sources create
   taint; assignments, string building, containers, attributes, and
   comprehensions propagate it; sanitizers mark a value clean for
   specific sink categories only.
4. **Interprocedural analysis**: a call to a local helper, a method, or
   a project-local import is analysed with the caller's concrete
   argument taint. Findings inside the callee are recorded against the
   callee's file and line; tainted return values flow back. Imported
   module-level values and methods of imported classes are followed the
   same way. Recursion is cut off by a call-stack guard, and repeated
   calls with the same taint signature are memoised.
5. **Sink checks** run on every call expression: built-in rules first,
   then project-defined custom sinks. Pattern rules (weak crypto,
   hardcoded secrets, debug mode, disabled TLS verification) do not
   need taint and are checked separately.
6. **Reporting** sorts findings deterministically by file, line, column,
   and rule, then renders text, JSON, SARIF, or HTML. Exit codes are a
   CI contract: 0 clean, 1 findings at/above `--fail-on`, 2 scan error.

## Incremental and parallel execution

- `--changed` / `--changed-since REF` restrict entry points to Python
  files changed in git, while the index still covers the whole tree.
- The cache (`--cache`) is content-addressed per entry file. The key
  covers the Sourceline version, rule configuration, the entry file,
  and every project-local module it transitively imports, so a change
  in a helper invalidates its callers.
- `--jobs N` (0 = all CPUs) analyses entry files in worker processes.
  Each worker builds its own scanner from the shared index; results are
  merged and sorted, so parallel and sequential reports are identical.

## Deliberate simplifications

- Analysis is flow-sensitive within a function but not path-sensitive
  beyond allowlist guards; both branches of a condition are merged.
- Types are not inferred. Method resolution uses constructor tracking
  (`repo = Repository()`) and import aliases, not a type system.
- Dynamic Python — `getattr`, metaclasses, monkey-patching, values
  round-tripping through databases or caches — can hide sources and
  sinks. See [threat-model.md](threat-model.md).
