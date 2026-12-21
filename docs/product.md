# Sourceline SAST — product brief

## What it is

Sourceline is a static application security testing (SAST) tool for
Python web code. It follows user-controlled data — request parameters,
form fields, headers, environment variables, command-line arguments —
through assignments, containers, helper functions, and other modules in
the same project, and reports where that data reaches a dangerous
operation: a SQL query, a shell command, an HTML response, an outbound
request, a file path, a deserialiser, and similar sinks.

Every finding shows the source, the propagation path, and the sink, so a
developer can judge the report instead of trusting a bare rule name.

## Who it is for

The realistic audience today is small and medium Python teams —
Flask, Django, FastAPI, or plain WSGI services — that want a fast,
understandable security check in CI and pre-commit without adopting a
large platform or auditing another dependency tree. Sourceline has zero
runtime dependencies, installs from a checkout or a container image, and
emits text, JSON, HTML, and SARIF 2.1.0 for GitHub Code Scanning.

It fits teams that:

- run Python 3.11+ services and want taint tracking, not just pattern
  matching;
- need incremental scans on pull requests (`--changed`, cache) so the
  check stays fast enough to keep enabled;
- have project-specific sources, sinks, or sanitizers they need to
  declare in configuration;
- prefer a tool they can read end to end over a black box.

## What it is not

Sourceline does not compete today with Snyk, Semgrep, or CodeQL, and
this document will not pretend otherwise. Those platforms offer
multi-language analysis, curated rule ecosystems, dependency and
container scanning, dashboards, and enterprise identity features.
Sourceline analyses Python only, ships 14 built-in rules plus
project-defined custom rules, and has no hosted dashboard, no SSO/RBAC,
and no dependency-vulnerability database.

Honest scope comparison:

| Capability | Sourceline 0.2 | Large SAST platforms |
| --- | --- | --- |
| Languages | Python | Many |
| Taint tracking | Yes, cross-file within the project | Yes, often deeper |
| Custom rules | Config-declared sources/sinks/sanitizers | Rule languages, packs, marketplaces |
| Incremental PR scans | Yes (`--changed`, cache, parallel) | Yes |
| SARIF / Code Scanning | Yes | Yes |
| Dependency scanning | No | Usually yes |
| Dashboard, SSO, RBAC | No | Yes |
| Runtime dependencies | None | Varies |
| Source readability | ~3k lines, stdlib only | Large codebases / closed |

Choose Sourceline when a focused, auditable Python taint checker is the
right size. Choose a platform when you need the rows marked "No".

## Licensing and support model (suggested)

- **Core**: MIT-licensed, free for commercial use. The scanner, rules,
  reporters, and CI integrations stay open; that is the adoption engine
  and the trust story.
- **Support**: paid support is a service, not a licence gate — priority
  bug fixes, rule tuning for a codebase, custom-rule authoring, and CI
  integration help, sold as a retainer or per-engagement.
- **Future paid tier** (only if built): hosted reporting, multi-repo
  dashboards, SSO/RBAC, and audit logs. Nothing in the current release
  is paywalled, and no enterprise feature is claimed before it exists.

No certifications are claimed. Sourceline is not SOC 2, ISO 27001, or
FedRAMP certified, and a clean Sourceline report is not proof that an
application is secure.

## Enterprise roadmap (future, not current)

Marked explicitly as future work, in rough priority order:

1. Additional languages (JavaScript/TypeScript first) behind the same
   finding model and reporters.
2. Hosted dashboard with multi-repository history, trends, and
   assignment workflows.
3. SSO (SAML/OIDC), RBAC, and audit logging for regulated teams.
4. Integrations: GitLab, Bitbucket, Azure DevOps, Jira, Slack/Teams
   notifications, IDE extensions.
5. Dependency and secret-scanning rule packs.
6. Signed releases with Sigstore attestations and a published SBOM per
   release (the SBOM generator already exists; signing is documented in
   [releasing.md](releasing.md)).

Until an item ships with tests, it stays on this list and out of the
feature claims.
