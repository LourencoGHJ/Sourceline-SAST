# Threat model and limitations

## What Sourceline defends against

Sourceline looks for one class of defect: attacker-controlled data
reaching a dangerous operation without context-appropriate
sanitisation, in Python web code. Concretely, the built-in rules cover
SQL injection, XSS, command injection, code execution, SSRF, path
traversal, unsafe deserialisation, XXE, weak cryptography, insecure
randomness in security contexts, hardcoded secrets, Flask debug mode,
and disabled TLS verification.

The assumed attacker controls request data (parameters, form fields,
headers, cookies, bodies, uploaded file names) and, for command-line
and worker code, environment variables, `sys.argv`, and standard input.
The assumed defender is a development team running Sourceline in CI or
pre-commit and triaging findings with baselines and suppressions.

## Trust boundaries

- **Scanned code is untrusted input.** Sourceline parses it with the
  standard-library AST and never imports or executes it. A malicious
  file can waste CPU (deeply nested expressions are reported as scan
  errors) but cannot run code through the scanner.
- **Configuration is trusted.** Custom sources/sinks/sanitizers,
  baselines, and ignore files come from the repository owner; a hostile
  config can suppress findings, which is why config changes deserve the
  same review as CI changes.
- **Reports may contain snippets.** Hardcoded-secret snippets are
  redacted, and the HTML report escapes every interpolated value, but
  findings still quote source lines. Treat reports as internal
  artefacts.
- **The cache is trusted local state.** Cache entries are keyed by
  content hashes of the entry file and its local imports; a poisoned
  cache directory could hide findings. Do not share cache directories
  across trust boundaries.

## Known limitations (false negatives)

- Python only. Other languages, templates, and SQL files are not
  analysed; there is no bytecode or binary analysis.
- Cross-file analysis follows project-local imports resolved by path
  suffix. Imports through installed packages, namespace packages with
  unusual layouts, or dynamic import machinery may not resolve.
- Dynamic dispatch (`getattr`, `eval`-built callables, plugin registries,
  monkey-patching) and data stored in databases, caches, or queues
  break taint chains.
- Framework behaviour hidden behind decorators beyond route/request
  recognition, and custom sanitizers that are not declared in
  configuration, are treated as ordinary calls.
- Pattern rules are heuristics: secret and randomness detection will
  both miss and over-report in edge cases.

## Known limitations (false positives)

- `sys.argv` and environment variables are taint sources even in
  operator-facing CLI tools where using them is intentional. Suppress
  with a justification comment, as this repository does for its own
  operator-supplied paths.
- Sanitisation that Sourceline cannot see (a validation service, a
  database constraint, a WAF rule) still produces findings. Baselines
  exist for reviewed-and-accepted cases.

## Non-goals

Sourceline is not a dependency scanner, a secret-scanning service, a
DAST tool, or a proof of security. It is one layer next to dependency
scanning, tests, code review, and runtime controls. No certification
(SOC 2, ISO 27001, FedRAMP) is claimed.
