from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    message: str
    recommendation: str


def _rule(rule_id, title, severity, cwe, message, recommendation):
    return Rule(rule_id, title, severity, cwe, message, recommendation)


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
        ),
        _rule(
            "SL-XSS-001",
            "Possible cross-site scripting",
            "high",
            "CWE-79",
            "User-controlled data is returned as HTML without escaping.",
            "Escape the value or use a template engine with autoescaping enabled.",
        ),
        _rule(
            "SL-CMD-001",
            "Possible command injection",
            "critical",
            "CWE-78",
            "User-controlled data reaches a shell command.",
            "Avoid the shell, pass arguments as a list, and validate against an allowlist.",
        ),
        _rule(
            "SL-CODE-001",
            "User-controlled code execution",
            "critical",
            "CWE-95",
            "User-controlled data is executed as Python code.",
            "Remove eval/exec and use a parser or a restricted expression language.",
        ),
        _rule(
            "SL-SSRF-001",
            "Possible server-side request forgery",
            "high",
            "CWE-918",
            "A user-controlled URL is requested by the server.",
            "Allowlist schemes and hosts, resolve DNS safely, and block private address ranges.",
        ),
        _rule(
            "SL-PATH-001",
            "Possible path traversal",
            "high",
            "CWE-22",
            "A user-controlled path is opened without validation.",
            "Normalise the path and confirm it stays inside the intended directory.",
        ),
        _rule(
            "SL-DESER-001",
            "Unsafe deserialisation",
            "critical",
            "CWE-502",
            "User-controlled data is deserialised with a format that can execute code.",
            "Use a data-only format such as JSON for untrusted input.",
        ),
        _rule(
            "SL-DESER-002",
            "Unsafe YAML loading",
            "critical",
            "CWE-502",
            "User-controlled YAML is loaded without SafeLoader.",
            "Use yaml.safe_load() or Loader=SafeLoader.",
        ),
        _rule(
            "SL-XXE-001",
            "Possible XML external entity attack",
            "high",
            "CWE-611",
            "User-controlled XML is parsed without a hardened parser configuration.",
            "Use defusedxml or disable DTDs and external entities in the parser.",
        ),
        _rule(
            "SL-CRYPTO-001",
            "Weak cryptographic algorithm",
            "medium",
            "CWE-327",
            "A broken or obsolete cryptographic algorithm is used.",
            "Use SHA-256 or stronger for hashing and a modern AEAD cipher for encryption.",
        ),
        _rule(
            "SL-CRYPTO-002",
            "Insecure randomness",
            "medium",
            "CWE-338",
            "The random module is predictable and must not protect security decisions.",
            "Use the secrets module for tokens, passwords, and security-sensitive values.",
        ),
        _rule(
            "SL-SECRET-001",
            "Hardcoded secret",
            "high",
            "CWE-798",
            "A credential appears to be embedded in source code.",
            "Move the secret to environment configuration or a secret manager and rotate it.",
        ),
        _rule(
            "SL-DEBUG-001",
            "Flask debug mode enabled",
            "high",
            "CWE-489",
            "Flask debug mode can expose an interactive debugger and detailed errors.",
            "Disable debug mode outside local development.",
        ),
        _rule(
            "SL-TLS-001",
            "TLS certificate verification disabled",
            "high",
            "CWE-295",
            "Disabling certificate verification allows man-in-the-middle attacks.",
            "Verify certificates against a trusted CA bundle.",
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
