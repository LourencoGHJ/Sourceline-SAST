# Competitive analysis

Consulted on **21 December 2026**, from official public sources. Prices are
only stated where an official page verified them on that date; where they
could not be verified officially, this document says so instead of copying
third-party trackers. No competitor code or proprietary rules were copied:
every Sourceline feature below is an original implementation of a publicly
described capability.

## What the market sells

Commercial SAST is no longer just "find injection bugs". The platforms
bundle five products: SAST (first-party code), SCA (vulnerable
dependencies), secrets scanning (including history), IaC scanning, and
governance (dashboards, RBAC/SSO, ticketing, AI triage/autofix). Sourceline
cannot and should not clone the governance layer; the honest target is a
small Python team that wants the detection core, locally, with zero runtime
dependencies.

### Semgrep

- Positioning: multi-product platform (Code/SAST, Supply Chain/SCA,
  Secrets), 35+ languages, custom rules, cross-function and cross-file
  taint in the paid engine; the community edition is single-file oriented.
- Verified pricing (official pricing page): Free up to 10 contributors and
  10 repositories; Teams Code $30, Supply Chain $30, Secrets
  $15 per contributor/month; Enterprise custom. A contributor is someone
  who committed to a scanned private repository in the past 90 days.
- Sources: <https://semgrep.dev/pricing/>,
  <https://docs.semgrep.dev/semgrep-code/overview>,
  <https://docs.semgrep.dev/semgrep-pro-vs-oss>

### Bandit (PyCQA)

- Positioning: free, open-source Python security linter. AST plugins per
  file, profiles, severity/confidence filters, baseline, `# nosec`
  suppressions, CSV/HTML/JSON/XML/YAML output, pre-commit/CI use.
- It is the closest free Python-only comparator; it does not do cross-file
  taint tracking, SCA, IaC, or history scanning.
- Source: <https://bandit.readthedocs.io/en/latest/man/bandit.html>

### Snyk Code

- Positioning: developer-first SAST with IDE and pull-request feedback,
  semantic/data-flow analysis, context-specific remediation and AI
  auto-fixes, CI/CD gates, broad language/IDE integrations.
- Pricing: **not verified from an official Snyk page during this
  consultation** (search results were third-party trackers), so no price is
  claimed here.
- Sources: <https://snyk.io/product/snyk-code/>,
  <https://snyk.io/code-checker/python/>

### CodeQL / GitHub Advanced Security

- Positioning: GitHub's semantic analysis engine; code scanning for
  C/C++, C#, Go, Java/Kotlin, JavaScript/TypeScript, Python, Ruby, Rust,
  Swift and GitHub Actions, integrated into pull requests and the Security
  tab.
- Pricing: **not verified from an official GitHub pricing page during this
  consultation**, so no price is claimed here.
- Sources:
  <https://codeql.github.com/docs/codeql-overview/supported-languages-and-frameworks/>,
  <https://docs.github.com/en/enterprise-server@3.22/code-security/concepts/code-scanning/codeql/codeql-code-scanning>

### SonarQube / SonarCloud

- Positioning: code quality **and** security platform — SAST with taint
  analysis, secrets detection, IaC scanning (Terraform, CloudFormation,
  Kubernetes, Docker, Helm, Ansible), SCA, maintainability/reliability
  metrics, technical debt, quality gates in PRs/pipelines, RBAC/LDAP/SAML
  and audit logs in commercial editions. Community Build is free.
- Pricing model is lines-of-code based (Cloud free tier for small private
  codebases, then paid tiers by LOC); the current entry price was **not
  fully verified from a current official page during this consultation**
  (the official page found was an old pricing-plan page), so no entry price
  is claimed here.
- Sources: <https://www.sonarsource.com/sem/products/sonarqube/>,
  <https://www.sonarsource.com/why-sonar/>

### OSV.dev (data source, not a competitor)

- Google's public vulnerability database. `POST /v1/querybatch` takes
  package/version pairs and returns advisory IDs; `GET /v1/vulns/{id}`
  returns the full record. No API key required.
- Source: <https://github.com/google/osv.dev/blob/HEAD/docs/api/post-v1-querybatch.md>

## Gaps found in Sourceline v0.3.0, and what v0.4.0 did

| Capability | Semgrep/Snyk/Sonar | Bandit | Sourceline v0.3 | v0.4.0 |
|---|---|---|---|---|
| Cross-file taint (Python) | yes | no | yes | unchanged |
| SCA with real CVE data | yes | no | pinning heuristics only | **OSV-backed `--sca`, cached, offline mode** |
| IaC scanning | yes | no | no | **Dockerfile/Terraform/Compose basics** |
| Secrets in git history | yes | no | working tree only | **`--scan-git-history`, redacted** |
| Code-quality metrics | Sonar yes | no | no | **`--metrics` / `--quality`** |
| Multi-language | 35+ / broad | Python | Python | still Python (declared limit) |
| IDE plugins, dashboards, RBAC/SSO, AI triage | yes | no | no | not attempted (declared limit) |
| Reachability analysis, SBOM, licence compliance | Semgrep/Sonar | no | no | not attempted (declared limit) |
| Price | per-contributor or per-LOC | free | free, zero dependencies | free, zero dependencies |

## Deliberate non-goals

Sourceline does not claim to replace Semgrep, Snyk, CodeQL or Sonar for a
large organisation: no multi-language engine, no hosted dashboard, no
SSO/RBAC, no AI triage, no reachability analysis. Its defensible niche is
narrower and real: a dependency-free Python SAST + SCA + IaC + history
scanner that runs anywhere Python runs, explains every finding with its
taint flow, and is honest about what it cannot see.
