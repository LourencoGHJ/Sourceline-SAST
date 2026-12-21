from __future__ import annotations

import ast
import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .config import DEFAULT_EXCLUDES
from .models import ALL_CATEGORIES, Finding, Taint
from .rules import (
    FULL_SANITIZERS,
    REQUEST_SOURCE_ATTRS,
    REQUEST_SOURCE_METHODS,
    RULES,
    SANITIZERS,
)

SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)
PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change-me",
    "example",
    "placeholder",
    "your-password",
    "your-secret",
    "xxxxxxxx",
}
SUPPRESSION = re.compile(
    r"#\s*sourceline:\s*ignore(?:\[([A-Z0-9,\- ]+)\])?",
    re.IGNORECASE,
)


@dataclass
class FunctionInfo:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]


@dataclass
class FileAnalyzer:
    path: Path
    source_code: str
    disabled_rules: frozenset[str] = frozenset()
    tree: ast.Module = field(init=False)
    lines: list[str] = field(init=False)
    aliases: dict[str, str] = field(default_factory=dict)
    functions: dict[str, FunctionInfo] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    _finding_keys: set[tuple] = field(default_factory=set)
    _call_stack: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.tree = ast.parse(self.source_code, filename=str(self.path))
        self.lines = self.source_code.splitlines()
        self._collect_imports_and_functions()

    def analyze(self) -> list[Finding]:
        self._process_body(self.tree.body, {})
        self._check_hardcoded_secrets()
        return sorted(
            self.findings,
            key=lambda item: (item.file, item.line, item.column, item.rule_id),
        )

    def _collect_imports_and_functions(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.aliases[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    local = alias.asname or alias.name
                    self.aliases[local] = (
                        f"{module}.{alias.name}" if module else alias.name
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [arg.arg for arg in node.args.posonlyargs]
                params += [arg.arg for arg in node.args.args]
                if node.args.vararg:
                    params.append(node.args.vararg.arg)
                params += [arg.arg for arg in node.args.kwonlyargs]
                if node.args.kwarg:
                    params.append(node.args.kwarg.arg)
                self.functions[node.name] = FunctionInfo(node, params)

    def _dotted_name(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        current = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None
        parts.append(current.id)
        parts.reverse()
        root = self.aliases.get(parts[0], parts[0])
        return ".".join([root, *parts[1:]])

    @staticmethod
    def _source(label: str, line: int) -> Taint:
        return Taint((label,), (f"source: {label} (line {line})",))

    def _source_from_node(self, node: ast.AST) -> Taint | None:
        dotted = self._dotted_name(node)
        if dotted in {"os.environ", "environ"}:
            return self._source("os.environ", node.lineno)
        if dotted in {"sys.argv", "argv"}:
            return self._source("sys.argv", node.lineno)
        if dotted in {"sys.stdin", "stdin"}:
            return self._source("sys.stdin", node.lineno)

        if isinstance(node, ast.Attribute) and node.attr in REQUEST_SOURCE_ATTRS:
            owner = self._dotted_name(node.value)
            if owner and (owner == "request" or owner.endswith(".request")):
                return self._source(f"request.{node.attr}", node.lineno)
        return None

    @staticmethod
    def _merge_many(values: Iterable[Taint | None]) -> Taint | None:
        result: Taint | None = None
        for value in values:
            if value is not None:
                result = value if result is None else result.merged(value)
        return result

    def _storage_key(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        dotted = self._dotted_name(node)
        if dotted:
            return dotted
        if isinstance(node, ast.Subscript):
            owner = self._storage_key(node.value)
            if owner and isinstance(node.slice, ast.Constant):
                return f"{owner}[{node.slice.value!r}]"
        return None

    def _eval(self, node: ast.AST | None, env: dict[str, Taint]) -> Taint | None:
        if node is None or isinstance(node, ast.Constant):
            return None

        direct = self._source_from_node(node)
        if direct is not None:
            return direct

        key = self._storage_key(node)
        if key and key in env:
            return env[key]

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)
        if isinstance(node, ast.Attribute):
            value = self._eval(node.value, env)
            if value and node.attr == "name":
                return value.sanitized({"path"})
            return value
        if isinstance(node, ast.Subscript):
            return self._merge_many(
                [self._eval(node.value, env), self._eval(node.slice, env)]
            )
        if isinstance(node, ast.BinOp):
            return self._merge_many(
                [self._eval(node.left, env), self._eval(node.right, env)]
            )
        if isinstance(node, ast.BoolOp):
            return self._merge_many(self._eval(value, env) for value in node.values)
        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env)
        if isinstance(node, ast.IfExp):
            return self._merge_many(
                [self._eval(node.body, env), self._eval(node.orelse, env)]
            )
        if isinstance(node, ast.JoinedStr):
            return self._merge_many(self._eval(value, env) for value in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._merge_many(
                [self._eval(node.value, env), self._eval(node.format_spec, env)]
            )
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._merge_many(self._eval(value, env) for value in node.elts)
        if isinstance(node, ast.Dict):
            return self._merge_many(
                [self._eval(key_node, env) for key_node in node.keys]
                + [self._eval(value, env) for value in node.values]
            )
        if isinstance(node, (ast.Starred, ast.Await)):
            return self._eval(node.value, env)
        if isinstance(node, ast.NamedExpr):
            value = self._eval(node.value, env)
            self._assign_target(node.target, value, env, node.lineno)
            return value
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            local = dict(env)
            for generator in node.generators:
                self._assign_target(
                    generator.target,
                    self._eval(generator.iter, local),
                    local,
                    node.lineno,
                )
            if isinstance(node, ast.DictComp):
                return self._merge_many(
                    [self._eval(node.key, local), self._eval(node.value, local)]
                )
            return self._eval(node.elt, local)
        if isinstance(node, ast.Lambda):
            return None
        return self._merge_many(
            self._eval(child, env)
            for child in ast.iter_child_nodes(node)
            if isinstance(child, ast.expr)
        )

    def _eval_call(self, node: ast.Call, env: dict[str, Taint]) -> Taint | None:
        dotted = self._dotted_name(node.func) or ""
        short_name = dotted.rsplit(".", 1)[-1] if dotted else ""

        if dotted == "input":
            return self._source("input()", node.lineno)
        if dotted in {"os.getenv", "getenv"}:
            return self._source("os.getenv()", node.lineno)
        if isinstance(node.func, ast.Attribute):
            owner = self._dotted_name(node.func.value) or ""
            if node.func.attr in REQUEST_SOURCE_METHODS and (
                owner == "request" or owner.endswith(".request")
            ):
                return self._source(f"request.{node.func.attr}()", node.lineno)
            if node.func.attr == "get" and owner in {"os.environ", "environ"}:
                return self._source("os.environ.get()", node.lineno)
            if owner in {"sys.stdin", "stdin"} and node.func.attr in {
                "read",
                "readline",
                "readlines",
            }:
                return self._source(f"sys.stdin.{node.func.attr}()", node.lineno)
            owner_source = self._source_from_node(node.func.value)
            if owner_source is not None:
                return owner_source

        arg_taints = [self._eval(arg, env) for arg in node.args]
        keyword_taints = [self._eval(keyword.value, env) for keyword in node.keywords]
        object_taint = (
            self._eval(node.func.value, env)
            if isinstance(node.func, ast.Attribute)
            else None
        )
        combined = self._merge_many([object_taint, *arg_taints, *keyword_taints])
        if combined is None:
            return None
        if dotted in FULL_SANITIZERS or short_name in {"int", "float"}:
            return combined.sanitized(ALL_CATEGORIES)
        if dotted in SANITIZERS:
            return combined.sanitized(SANITIZERS[dotted])
        if short_name == "escape" and dotted.split(".")[0] in {
            "html",
            "markupsafe",
            "django",
        }:
            return combined.sanitized({"xss"})

        if short_name in self.functions and short_name not in self._call_stack:
            returned = self._analyze_local_call(
                short_name, node, arg_taints, keyword_taints
            )
            if returned is not None:
                return returned
        if dotted:
            return combined.with_step(
                f"propagation: {dotted}() (line {node.lineno})"
            )
        return combined

    def _analyze_local_call(
        self,
        name: str,
        node: ast.Call,
        arg_taints: list[Taint | None],
        keyword_taints: list[Taint | None],
    ) -> Taint | None:
        info = self.functions[name]
        env: dict[str, Taint] = {}
        for param, taint in zip(info.params, arg_taints):
            if taint is not None:
                env[param] = taint.with_step(
                    f"propagation: argument {param} of {name}() (line {node.lineno})"
                )
        for keyword, taint in zip(node.keywords, keyword_taints):
            if keyword.arg and taint is not None:
                env[keyword.arg] = taint.with_step(
                    f"propagation: argument {keyword.arg} of {name}() (line {node.lineno})"
                )
        if not env:
            return None

        previous = self._call_stack
        self._call_stack = (*previous, name)
        try:
            self._process_body(info.node.body, env)
            returns = [
                self._eval(child.value, env)
                for child in ast.walk(info.node)
                if isinstance(child, ast.Return) and child.value is not None
            ]
        finally:
            self._call_stack = previous
        return self._merge_many(returns)

    def _assign_target(
        self,
        target: ast.AST,
        value: Taint | None,
        env: dict[str, Taint],
        line: int,
    ) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._assign_target(element, value, env, line)
            return
        if isinstance(target, ast.Starred):
            self._assign_target(target.value, value, env, line)
            return
        key = self._storage_key(target)
        if not key:
            return
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value.with_step(f"propagation: {key} (line {line})")

    @staticmethod
    def _merge_envs(*envs: dict[str, Taint]) -> dict[str, Taint]:
        merged: dict[str, Taint] = {}
        for env in envs:
            for name, taint in env.items():
                merged[name] = (
                    taint if name not in merged else merged[name].merged(taint)
                )
        return merged

    def _process_body(self, body: Iterable[ast.stmt], env: dict[str, Taint]) -> None:
        for statement in body:
            self._process_statement(statement, env)

    def _allowlisted_names(self, test: ast.AST) -> set[str]:
        names: set[str] = set()
        comparisons = (
            test.values
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)
            else [test]
        )
        for comparison in comparisons:
            if not isinstance(comparison, ast.Compare):
                continue
            if len(comparison.ops) != 1 or not isinstance(comparison.ops[0], ast.In):
                continue
            if not isinstance(comparison.left, ast.Name):
                continue
            container = comparison.comparators[0]
            if isinstance(container, (ast.Set, ast.List, ast.Tuple)) and all(
                isinstance(item, ast.Constant) for item in container.elts
            ):
                names.add(comparison.left.id)
        return names

    def _process_statement(self, node: ast.stmt, env: dict[str, Taint]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                self._check_expression(decorator, env)
            for default in (*node.args.defaults, *node.args.kw_defaults):
                if default is not None:
                    self._check_expression(default, env)
            self._process_body(node.body, {})
            return
        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._check_expression(decorator, env)
            self._process_body(node.body, dict(env))
            return
        if isinstance(node, ast.Assign):
            self._check_expression(node.value, env)
            value = self._eval(node.value, env)
            for target in node.targets:
                self._assign_target(target, value, env, node.lineno)
            self._check_tls_assignment(node)
            return
        if isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._check_expression(node.value, env)
                self._assign_target(
                    node.target, self._eval(node.value, env), env, node.lineno
                )
            return
        if isinstance(node, ast.AugAssign):
            self._check_expression(node.value, env)
            current = self._eval(node.target, env)
            value = self._merge_many([current, self._eval(node.value, env)])
            self._assign_target(node.target, value, env, node.lineno)
            return
        if isinstance(node, (ast.Expr, ast.Return)):
            if node.value is not None:
                self._check_expression(node.value, env)
                self._eval(node.value, env)
            return
        if isinstance(node, ast.If):
            self._check_expression(node.test, env)
            branch_a, branch_b = dict(env), dict(env)
            for name in self._allowlisted_names(node.test):
                if name in branch_a:
                    branch_a[name] = branch_a[name].sanitized(ALL_CATEGORIES)
            self._process_body(node.body, branch_a)
            self._process_body(node.orelse, branch_b)
            env.clear()
            env.update(self._merge_envs(branch_a, branch_b))
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._check_expression(node.iter, env)
            iterable_taint = self._eval(node.iter, env)
            for _ in range(2):
                self._assign_target(node.target, iterable_taint, env, node.lineno)
                self._process_body(node.body, env)
            self._process_body(node.orelse, env)
            return
        if isinstance(node, ast.While):
            self._check_expression(node.test, env)
            for _ in range(2):
                self._process_body(node.body, env)
            self._process_body(node.orelse, env)
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._check_expression(item.context_expr, env)
                if item.optional_vars is not None:
                    self._assign_target(
                        item.optional_vars,
                        self._eval(item.context_expr, env),
                        env,
                        node.lineno,
                    )
            self._process_body(node.body, env)
            return
        if isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            self._process_body(node.body, env)
            for handler in node.handlers:
                handler_env = dict(env)
                self._process_body(handler.body, handler_env)
                merged = self._merge_envs(env, handler_env)
                env.clear()
                env.update(merged)
            self._process_body(node.orelse, env)
            self._process_body(node.finalbody, env)
            return
        if isinstance(node, ast.Match):
            self._check_expression(node.subject, env)
            merged = dict(env)
            for case in node.cases:
                case_env = dict(env)
                self._process_body(case.body, case_env)
                merged = self._merge_envs(merged, case_env)
            env.clear()
            env.update(merged)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._check_expression(child, env)
                self._eval(child, env)
            elif isinstance(child, ast.stmt):
                self._process_statement(child, env)

    def _suppressed(self, rule_id: str, line: int) -> bool:
        for candidate in (line, line - 1):
            if not 1 <= candidate <= len(self.lines):
                continue
            text = self.lines[candidate - 1]
            match = SUPPRESSION.search(text)
            if not match:
                continue
            # A trailing comment suppresses its own line only; a comment on
            # its own line suppresses the following line.
            if candidate < line and text[: match.start()].strip():
                continue
            listed = match.group(1)
            if listed is None:
                return True
            rules = {item.strip().upper() for item in listed.split(",")}
            if rule_id in rules:
                return True
        return False

    def _add_finding(
        self,
        node: ast.AST,
        rule_id: str,
        sink: str,
        taint: Taint | None = None,
        source_label: str = "configuration",
    ) -> None:
        if rule_id in self.disabled_rules or self._suppressed(rule_id, node.lineno):
            return
        rule = RULES[rule_id]
        sources = taint.sources if taint else (source_label,)
        flow = (
            (*taint.flow, f"sink: {sink} (line {node.lineno})")
            if taint
            else (f"pattern: {sink} (line {node.lineno})",)
        )
        snippet = (
            self.lines[node.lineno - 1].strip()
            if 1 <= node.lineno <= len(self.lines)
            else ""
        )
        if rule_id == "SL-SECRET-001":
            snippet = re.sub(r"(['\"]).*?\1", r"\1<redacted>\1", snippet)
        key = (rule_id, str(self.path), node.lineno, node.col_offset, sink, sources)
        if key in self._finding_keys:
            return
        self._finding_keys.add(key)
        self.findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                file=str(self.path),
                line=node.lineno,
                column=node.col_offset + 1,
                sink=sink,
                sources=sources,
                flow=flow,
                message=rule.message,
                recommendation=rule.recommendation,
                snippet=snippet,
            )
        )

    def _check_expression(self, node: ast.AST, env: dict[str, Taint]) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                self._check_call(child, env)

    @staticmethod
    def _keyword(node: ast.Call, name: str) -> ast.expr | None:
        for keyword in node.keywords:
            if keyword.arg == name:
                return keyword.value
        return None

    @classmethod
    def _keyword_is(cls, node: ast.Call, name: str, expected) -> bool:
        value = cls._keyword(node, name)
        return isinstance(value, ast.Constant) and value.value is expected

    def _check_tls_assignment(self, node: ast.Assign) -> None:
        for target in node.targets:
            dotted = self._dotted_name(target) or ""
            if dotted.endswith("check_hostname") and isinstance(
                node.value, ast.Constant
            ) and node.value.value is False:
                self._add_finding(node, "SL-TLS-001", "check_hostname = False")
            if dotted.endswith("verify_mode"):
                value_name = self._dotted_name(node.value) or ""
                if value_name.endswith("CERT_NONE"):
                    self._add_finding(node, "SL-TLS-001", "verify_mode = CERT_NONE")

    def _check_hardcoded_secrets(self) -> None:
        for node in ast.walk(self.tree):
            pairs: list[tuple[str, ast.AST]] = []
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    key = self._storage_key(target)
                    if key:
                        pairs.append((key, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                key = self._storage_key(node.target)
                if key:
                    pairs.append((key, node.value))
            elif isinstance(node, ast.Dict):
                for key_node, value_node in zip(node.keys, node.values):
                    if isinstance(key_node, ast.Constant) and isinstance(
                        key_node.value, str
                    ):
                        pairs.append((key_node.value, value_node))
            for name, value in pairs:
                if not SECRET_NAME.search(name):
                    continue
                if not isinstance(value, ast.Constant) or not isinstance(
                    value.value, str
                ):
                    continue
                secret = value.value.strip()
                if len(secret) < 8 or secret.lower() in PLACEHOLDER_VALUES:
                    continue
                if secret.startswith(("${", "{{", "os.environ")):
                    continue
                self._add_finding(
                    value,
                    "SL-SECRET-001",
                    f"assignment to {name}",
                    source_label="source code",
                )

    def _check_call(self, node: ast.Call, env: dict[str, Taint]) -> None:
        dotted = self._dotted_name(node.func) or ""
        short_name = dotted.rsplit(".", 1)[-1] if dotted else ""
        first = self._eval(node.args[0], env) if node.args else None
        all_args = self._merge_many(
            [self._eval(arg, env) for arg in node.args]
            + [self._eval(keyword.value, env) for keyword in node.keywords]
        )

        def report(rule_id: str, category: str, taint: Taint | None, sink=None):
            if taint is not None and taint.is_unsafe_for(category):
                self._add_finding(node, rule_id, sink or f"{dotted or short_name}()", taint)
                return True
            return False

        if short_name in {"execute", "executemany", "raw", "execute_sql"}:
            report("SL-SQL-001", "sql", first, f"{short_name}()")
            return
        if dotted in {"sqlalchemy.text", "text"} and first is not None:
            report("SL-SQL-001", "sql", first, "text()")
            return
        if short_name in {"mark_safe", "Markup"} or dotted in {
            "flask.Response",
            "Response",
            "django.http.HttpResponse",
            "HttpResponse",
            "flask.render_template_string",
            "render_template_string",
        }:
            report("SL-XSS-001", "xss", all_args, f"{short_name}()")
            return

        shell_true = self._keyword_is(node, "shell", True)
        subprocess_calls = {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
        }
        if dotted in {"os.system", "os.popen", "commands.getoutput"} or (
            dotted in subprocess_calls and shell_true
        ):
            report("SL-CMD-001", "command", first)
            return
        if dotted in {"eval", "exec", "compile"}:
            report("SL-CODE-001", "code", first)
            return

        http_calls = {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.patch",
            "requests.delete",
            "requests.head",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.patch",
            "httpx.delete",
            "httpx.head",
            "httpx.request",
            "urllib.request.urlopen",
            "urlopen",
        }
        session_methods = {"get", "post", "put", "patch", "delete", "head", "request"}
        owner = ""
        if isinstance(node.func, ast.Attribute):
            owner = (self._dotted_name(node.func.value) or "").lower()
        is_session_call = (
            short_name in session_methods
            and any(part in owner for part in ("session", "client"))
        )
        if dotted in http_calls or is_session_call:
            report("SL-SSRF-001", "ssrf", first)
            if self._keyword_is(node, "verify", False):
                self._add_finding(node, "SL-TLS-001", f"{dotted}()")
            return
        if self._keyword_is(node, "verify", False) and short_name in session_methods:
            self._add_finding(node, "SL-TLS-001", f"{dotted}()")

        if dotted in {
            "pickle.loads",
            "pickle.load",
            "_pickle.loads",
            "dill.loads",
            "dill.load",
            "marshal.loads",
            "shelve.open",
        }:
            report("SL-DESER-001", "deserialization", first)
            return
        if dotted in {"yaml.load", "yaml.unsafe_load"}:
            loader = node.args[1] if len(node.args) > 1 else self._keyword(node, "Loader")
            loader_name = self._dotted_name(loader) if loader else ""
            safe_loader = bool(loader_name) and loader_name.endswith(
                ("SafeLoader", "CSafeLoader")
            )
            if dotted == "yaml.unsafe_load" or not safe_loader:
                report("SL-DESER-002", "deserialization", first)
            return

        xml_calls = {
            "xml.etree.ElementTree.fromstring",
            "xml.etree.ElementTree.parse",
            "ElementTree.fromstring",
            "ElementTree.parse",
            "lxml.etree.fromstring",
            "lxml.etree.parse",
            "etree.fromstring",
            "etree.parse",
            "xml.dom.minidom.parseString",
            "minidom.parseString",
        }
        if dotted in xml_calls:
            parser = self._keyword(node, "parser")
            parser_name = self._dotted_name(parser) if parser else ""
            if not parser_name.startswith("defusedxml"):
                report("SL-XXE-001", "xxe", first)
            return

        if dotted in {"open", "io.open", "os.open", "os.remove", "os.unlink"} or short_name in {
            "send_file",
            "send_from_directory",
        }:
            report("SL-PATH-001", "path", first, f"{short_name}()")
            return

        if dotted in {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}:
            if not self._keyword_is(node, "usedforsecurity", False):
                self._add_finding(node, "SL-CRYPTO-001", f"{dotted}()")
            return
        if dotted in {
            "Crypto.Cipher.DES.new",
            "DES.new",
            "Crypto.Cipher.ARC2.new",
            "ARC2.new",
            "Crypto.Cipher.ARC4.new",
            "ARC4.new",
        }:
            self._add_finding(node, "SL-CRYPTO-001", f"{dotted}()")
            return
        if dotted.startswith("random.") and short_name in {
            "random",
            "randint",
            "randrange",
            "choice",
            "choices",
            "getrandbits",
            "uniform",
            "shuffle",
        }:
            self._add_finding(node, "SL-CRYPTO-002", f"{dotted}()")
            return
        if short_name == "run" and self._keyword_is(node, "debug", True):
            owner_name = ""
            if isinstance(node.func, ast.Attribute):
                owner_name = self._dotted_name(node.func.value) or ""
            if owner_name in {"app", "flask_app", "application"} or "flask" in owner_name:
                self._add_finding(node, "SL-DEBUG-001", "app.run(debug=True)")
            return
        if dotted in {"ssl._create_unverified_context", "_create_unverified_context"}:
            self._add_finding(node, "SL-TLS-001", f"{dotted}()")


def analyze_source(
    source_code: str,
    path: str | Path = "<memory>",
    disabled_rules: Iterable[str] = (),
) -> list[Finding]:
    return FileAnalyzer(
        Path(path), source_code, frozenset(disabled_rules)
    ).analyze()


def analyze_file(
    path: str | Path, disabled_rules: Iterable[str] = ()
) -> list[Finding]:
    file_path = Path(path)
    return analyze_source(
        file_path.read_text(encoding="utf-8"), file_path, disabled_rules
    )


def _is_excluded(path: Path, patterns: Iterable[str]) -> bool:
    text = path.as_posix()
    for pattern in patterns:
        if pattern in path.parts:
            return True
        if fnmatch.fnmatch(text, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
    return False


def analyze_paths(
    paths: Iterable[str | Path],
    exclude: Iterable[str] = DEFAULT_EXCLUDES,
    disabled_rules: Iterable[str] = (),
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    files: list[Path] = []
    patterns = tuple(exclude)

    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            errors.append(f"path not found: {path}")
        elif path.is_dir():
            files.extend(
                candidate
                for candidate in sorted(path.rglob("*.py"))
                if not _is_excluded(candidate, patterns)
            )
        elif path.suffix == ".py":
            if not _is_excluded(path, patterns):
                files.append(path)
        else:
            errors.append(f"not a Python file: {path}")

    for file_path in dict.fromkeys(files):
        try:
            findings.extend(analyze_file(file_path, disabled_rules))
        except SyntaxError as exc:
            errors.append(
                f"syntax error in {file_path}:{exc.lineno}: {exc.msg}"
            )
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"could not read {file_path}: {exc}")

    findings.sort(
        key=lambda item: (item.file, item.line, item.column, item.rule_id)
    )
    return findings, errors
