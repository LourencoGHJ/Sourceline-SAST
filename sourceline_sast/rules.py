from __future__ import annotations

from dataclasses import dataclass, field

# OWASP Top 10 (2021) categories. Rules map to the closest category;
# coverage reporting shows which categories have rules and findings.
OWASP_TOP_10 = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    message: str
    recommendation: str
    owasp: str = ""


def _rule(rule_id, title, severity, cwe, message, recommendation, owasp=""):
    return Rule(rule_id, title, severity, cwe, message, recommendation, owasp)


RULES = {
    rule.rule_id: rule
    for rule in (
        _rule(
            "SL-SQL-001",
            "Possible SQL injection",
            "high",
            "CWE-89",
            "User-controlled data reaches a SQL query without parameterisation.",
            "Use placeholders and pass values as separate parameters.",
            "A03:2021",
        ),
        _rule(
            "SL-XSS-001",
            "Possible cross-site scripting",
            "high",
            "CWE-79",
            "User-controlled data is returned as HTML without escaping.",
            "Escape the value or use a template engine with autoescaping enabled.",
            "A03:2021",
        ),
        _rule(
            "SL-CMD-001",
            "Possible command injection",
            "critical",
            "CWE-78",
            "User-controlled data reaches a shell command.",
            "Avoid the shell, pass arguments as a list, and validate against an allowlist.",
            "A03:2021",
        ),
        _rule(
            "SL-CODE-001",
            "User-controlled code execution",
            "critical",
            "CWE-95",
            "User-controlled data is executed as Python code.",
            "Remove eval/exec and use a parser or a restricted expression language.",
            "A03:2021",
        ),
        _rule(
            "SL-SSRF-001",
            "Possible server-side request forgery",
            "high",
            "CWE-918",
            "A user-controlled URL is requested by the server.",
            "Allowlist schemes and hosts, resolve DNS safely, and block private address ranges.",
            "A10:2021",
        ),
        _rule(
            "SL-PATH-001",
            "Possible path traversal",
            "high",
            "CWE-22",
            "A user-controlled path is opened without validation.",
            "Normalise the path and confirm it stays inside the intended directory.",
            "A01:2021",
        ),
        _rule(
            "SL-DESER-001",
            "Unsafe deserialisation",
            "critical",
            "CWE-502",
            "User-controlled data is deserialised with a format that can execute code.",
            "Use a data-only format such as JSON for untrusted input.",
            "A08:2021",
        ),
        _rule(
            "SL-DESER-002",
            "Unsafe YAML loading",
            "critical",
            "CWE-502",
            "User-controlled YAML is loaded without SafeLoader.",
            "Use yaml.safe_load() or Loader=SafeLoader.",
            "A08:2021",
        ),
        _rule(
            "SL-XXE-001",
            "Possible XML external entity attack",
            "high",
            "CWE-611",
            "User-controlled XML is parsed without a hardened parser configuration.",
            "Use defusedxml or disable DTDs and external entities in the parser.",
            "A05:2021",
        ),
        _rule(
            "SL-CRYPTO-001",
            "Weak cryptographic algorithm",
            "medium",
            "CWE-327",
            "A broken or obsolete cryptographic algorithm is used.",
            "Use SHA-256 or stronger for hashing and a modern AEAD cipher for encryption.",
            "A02:2021",
        ),
        _rule(
            "SL-CRYPTO-002",
            "Insecure randomness",
            "medium",
            "CWE-338",
            "The random module is predictable and must not protect security decisions.",
            "Use the secrets module for tokens, passwords, and security-sensitive values.",
            "A02:2021",
        ),
        _rule(
            "SL-SECRET-001",
            "Hardcoded secret",
            "high",
            "CWE-798",
            "A credential appears to be embedded in source code.",
            "Move the secret to environment configuration or a secret manager and rotate it.",
            "A07:2021",
        ),
        _rule(
            "SL-DEBUG-001",
            "Flask debug mode enabled",
            "high",
            "CWE-489",
            "Flask debug mode can expose an interactive debugger and detailed errors.",
            "Disable debug mode outside local development.",
            "A05:2021",
        ),
        _rule(
            "SL-TLS-001",
            "TLS certificate verification disabled",
            "high",
            "CWE-295",
            "Disabling certificate verification allows man-in-the-middle attacks.",
            "Verify certificates against a trusted CA bundle.",
            "A02:2021",
        ),
        _rule(
            "SL-JWT-001",
            "JWT signature verification disabled or alg=none",
            "high",
            "CWE-347",
            "A JWT is decoded without verifying its signature, so tokens can be forged.",
            "Verify the signature with an explicit algorithm allowlist; never accept 'none'.",
            "A07:2021",
        ),
        _rule(
            "SL-CORS-001",
            "CORS wildcard origin with credentials",
            "high",
            "CWE-942",
            "Any origin may make credentialed cross-origin requests, exposing authenticated data.",
            "Allowlist specific trusted origins when credentials are enabled.",
            "A05:2021",
        ),
        _rule(
            "SL-COOKIE-001",
            "Cookie missing security flags",
            "medium",
            "CWE-1004",
            "A cookie is set without HttpOnly, Secure, and/or SameSite protections.",
            "Set httponly=True, secure=True, and samesite='Lax' or 'Strict'.",
            "A05:2021",
        ),
        _rule(
            "SL-DJANGO-001",
            "Insecure Django settings",
            "high",
            "CWE-489",
            "Django DEBUG is enabled or ALLOWED_HOSTS accepts every host.",
            "Set DEBUG=False and list explicit hosts in ALLOWED_HOSTS outside development.",
            "A05:2021",
        ),
        _rule(
            "SL-FLASK-001",
            "Weak Flask SECRET_KEY",
            "high",
            "CWE-521",
            "The Flask SECRET_KEY is short, common, or otherwise guessable, "
            "so sessions can be forged.",
            "Generate a long random key (32+ bytes) and load it from the environment.",
            "A07:2021",
        ),
        _rule(
            "SL-SECRET-002",
            "Possible high-entropy secret in source",
            "high",
            "CWE-798",
            "A high-entropy string that looks like a credential is embedded in source code.",
            "Move it to environment configuration or a secret manager and rotate it if real.",
            "A07:2021",
        ),
        _rule(
            "SL-DEP-001",
            "Dependency not pinned to an exact version",
            "medium",
            "CWE-1104",
            "An unpinned dependency can silently change under the application "
            "(offline heuristic; no CVE lookup).",
            "Pin exact versions (==) and update deliberately, ideally with hashes.",
            "A06:2021",
        ),
        _rule(
            "SL-DEP-002",
            "Dependency fetched over an insecure URL",
            "high",
            "CWE-494",
            "A dependency or package index is fetched over plain HTTP, "
            "allowing tampering in transit.",
            "Use HTTPS indexes and URLs, and verify hashes where possible.",
            "A08:2021",
        ),
        _rule(
            "SL-SCA-001",
            "Known vulnerable dependency",
            "high",
            "CWE-1395",
            "A pinned dependency version has a published advisory in OSV.dev.",
            "Upgrade to a fixed version and re-run the scan.",
            "A06:2021",
        ),
        _rule(
            "SL-IAC-001",
            "Unpinned or unverified container image",
            "medium",
            "CWE-494",
            "A base image, remote ADD, or curl-pipe-shell step is not pinned or verified.",
            "Pin images by version or digest and verify downloaded artifacts.",
            "A08:2021",
        ),
        _rule(
            "SL-IAC-002",
            "Container runs as root or bakes in a secret",
            "high",
            "CWE-250",
            "The image runs as root or embeds a credential in a layer.",
            "Add a non-root USER and inject secrets at runtime, never at build time.",
            "A05:2021",
        ),
        _rule(
            "SL-IAC-003",
            "Insecure cloud resource configuration",
            "high",
            "CWE-284",
            "Terraform declares world-open ingress, public storage, or disabled encryption.",
            "Restrict ingress to known ranges, keep storage private, and enable encryption.",
            "A05:2021",
        ),
        _rule(
            "SL-IAC-004",
            "Over-privileged container configuration",
            "high",
            "CWE-250",
            "Compose grants privileged mode, the Docker socket, or host networking.",
            "Drop privileges and isolate the container network and filesystem.",
            "A05:2021",
        ),
        _rule(
            "SL-SECRET-003",
            "Secret committed in git history",
            "critical",
            "CWE-798",
            "A credential shape appears in git history; deleting it from the tree is not enough.",
            "Rotate the credential first, then purge it from history.",
            "A07:2021",
        ),
        _rule(
            "SL-QUAL-001",
            "Function too complex or too long to review safely",
            "low",
            "CWE-1121",
            "High branch complexity or length makes security review unreliable.",
            "Split the function into smaller units with single responsibilities.",
            "A04:2021",
        ),
    )
}

# Sanitisation is contextual: HTML escaping does not make a value safe in SQL.
SANITIZERS: dict[str, frozenset[str]] = {
    "html.escape": frozenset({"xss"}),
    "markupsafe.escape": frozenset({"xss"}),
    "django.utils.html.escape": frozenset({"xss"}),
    "bleach.clean": frozenset({"xss"}),
    "shlex.quote": frozenset({"command"}),
    "os.path.basename": frozenset({"path"}),
    "urllib.parse.quote": frozenset({"xss", "path", "ssrf"}),
    "urllib.parse.quote_plus": frozenset({"xss", "path", "ssrf"}),
}

# Converting to a number or UUID leaves no room for injected syntax.
FULL_SANITIZERS = {"int", "float", "complex", "decimal.Decimal", "uuid.UUID", "bool"}

REQUEST_SOURCE_ATTRS = {
    "args",
    "form",
    "json",
    "headers",
    "cookies",
    "values",
    "files",
    "data",
    "query_params",
    "GET",
    "POST",
    "FILES",
    "META",
    "body",
}
REQUEST_SOURCE_METHODS = {"get_json", "get_data", "json", "form", "text", "body"}


@dataclass(frozen=True)
class CustomSink:
    """A project-specific dangerous call declared in configuration."""

    call: str
    rule_id: str = "SL-CUSTOM-001"
    title: str = "Custom sink reached by user-controlled data"
    severity: str = "high"
    cwe: str = "CWE-20"
    category: str = "custom"
    owasp: str = ""
    message: str = "User-controlled data reaches a project-defined sink."
    recommendation: str = "Validate or sanitise the value before this call."
    argument: int = 0

    def as_rule(self) -> Rule:
        return Rule(
            self.rule_id,
            self.title,
            self.severity,
            self.cwe,
            self.message,
            self.recommendation,
            self.owasp,
        )


@dataclass(frozen=True)
class CustomRules:
    """Extra sources, sinks, and sanitizers declared by a project.

    Names are dotted call names as written after import-alias resolution,
    for example ``myapp.auth.current_user_input``. A bare name matches the
    final component of a call, which is convenient for helpers imported
    directly into a module.
    """

    sources: frozenset[str] = frozenset()
    sinks: tuple[CustomSink, ...] = ()
    sanitizers: dict[str, frozenset[str]] = field(default_factory=dict)

    def rule_map(self) -> dict[str, Rule]:
        return {sink.rule_id: sink.as_rule() for sink in self.sinks}

    def fingerprint_data(self) -> dict:
        return {
            "sources": sorted(self.sources),
            "sinks": [
                {
                    "call": sink.call,
                    "rule_id": sink.rule_id,
                    "severity": sink.severity,
                    "cwe": sink.cwe,
                    "category": sink.category,
                    "owasp": sink.owasp,
                    "argument": sink.argument,
                }
                for sink in self.sinks
            ],
            "sanitizers": {
                name: sorted(categories)
                for name, categories in sorted(self.sanitizers.items())
            },
        }


def _name_matches(declared: str, dotted: str) -> bool:
    if not dotted:
        return False
    if declared == dotted:
        return True
    # A bare declared name matches any call with that final component; a
    # dotted declared name also matches when the call site used a shorter
    # imported form, e.g. ``run_query`` for ``myapp.db.run_query``.
    return dotted.rsplit(".", 1)[-1] == declared.rsplit(".", 1)[-1] and (
        "." not in declared or "." not in dotted
    )
