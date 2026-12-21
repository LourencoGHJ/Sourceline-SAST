"""Motor de análise SAST para Python.

Implementação original, apenas com a biblioteca padrão. A análise usa a AST
do módulo ``ast`` e um modelo de taint tracking intraprocedural, com uma
forma simples de análise interprocedural para funções definidas no mesmo
ficheiro.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Categorias usadas para sanitização contextual. Um valor escapado para HTML
# continua a ser perigoso numa query SQL, por exemplo.
ALL_CATEGORIES = frozenset(
    {"sql", "xss", "command", "code", "deserialization", "path"}
)

SANITIZERS: dict[str, frozenset[str]] = {
    "html.escape": frozenset({"xss"}),
    "markupsafe.escape": frozenset({"xss"}),
    "django.utils.html.escape": frozenset({"xss"}),
    "bleach.clean": frozenset({"xss"}),
    "shlex.quote": frozenset({"command"}),
    "os.path.basename": frozenset({"path"}),
    "pathlib.PurePath.name": frozenset({"path"}),
    "urllib.parse.quote": frozenset({"xss", "path"}),
    "urllib.parse.quote_plus": frozenset({"xss", "path"}),
}

NUMERIC_SANITIZERS = {"int", "float", "complex", "decimal.Decimal"}

REQUEST_SOURCE_ATTRS = {
    "args",
    "form",
    "json",
    "headers",
    "cookies",
    "values",
    "files",
    "data",
}
REQUEST_SOURCE_METHODS = {"get_json", "get_data"}


@dataclass(frozen=True)
class Taint:
    """Informação de contaminação associada a um valor."""

    sources: tuple[str, ...]
    flow: tuple[str, ...]
    sanitized_for: frozenset[str] = frozenset()

    def merged(self, other: "Taint") -> "Taint":
        sources = tuple(dict.fromkeys((*self.sources, *other.sources)))
        flow = tuple(dict.fromkeys((*self.flow, *other.flow)))[-12:]
        # Se uma parte não está sanitizada para uma categoria, o resultado
        # também não está.
        return Taint(sources, flow, self.sanitized_for & other.sanitized_for)

    def with_step(self, step: str) -> "Taint":
        if step in self.flow:
            return self
        return Taint(self.sources, (*self.flow, step)[-12:], self.sanitized_for)

    def sanitized(self, categories: Iterable[str]) -> "Taint":
        return Taint(
            self.sources,
            self.flow,
            self.sanitized_for | frozenset(categories),
        )


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    file: str
    line: int
    column: int
    sink: str
    sources: list[str]
    flow: list[str]
    message: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FunctionInfo:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]


@dataclass
class FileAnalyzer:
    path: Path
    source_code: str
    tree: ast.Module = field(init=False)
    aliases: dict[str, str] = field(default_factory=dict)
    functions: dict[str, FunctionInfo] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    _finding_keys: set[tuple] = field(default_factory=set)
    _call_stack: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.tree = ast.parse(self.source_code, filename=str(self.path))
        self._collect_imports_and_functions(self.tree)

    # ------------------------------------------------------------------
    # Recolha inicial
    # ------------------------------------------------------------------
    def _collect_imports_and_functions(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.aliases[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    local = alias.asname or alias.name
                    canonical = f"{module}.{alias.name}" if module else alias.name
                    self.aliases[local] = canonical
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [arg.arg for arg in node.args.posonlyargs]
                params += [arg.arg for arg in node.args.args]
                if node.args.vararg:
                    params.append(node.args.vararg.arg)
                params += [arg.arg for arg in node.args.kwonlyargs]
                if node.args.kwarg:
                    params.append(node.args.kwarg.arg)
                self.functions[node.name] = FunctionInfo(node, params)

    def analyze(self) -> list[Finding]:
        env: dict[str, Taint] = {}
        self._process_body(self.tree.body, env)
        return sorted(self.findings, key=lambda f: (f.file, f.line, f.column, f.rule_id))

    # ------------------------------------------------------------------
    # Utilitários de nomes e fontes
    # ------------------------------------------------------------------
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
        if len(parts) == 1:
            return root
        # Se o alias já é um caminho completo importado (from x import y),
        # acrescentar apenas os atributos seguintes.
        return ".".join([root, *parts[1:]])

    @staticmethod
    def _source_taint(label: str, line: int) -> Taint:
        return Taint((label,), (f"fonte: {label} (linha {line})",))

    def _source_from_node(self, node: ast.AST) -> Taint | None:
        """Reconhece acessos diretos a fontes controladas pelo utilizador."""
        dotted = self._dotted_name(node)
        if dotted in {"os.environ", "environ"}:
            return self._source_taint("os.environ", node.lineno)
        if dotted in {"sys.argv", "argv"}:
            return self._source_taint("sys.argv", node.lineno)

        if isinstance(node, ast.Attribute):
            # request.args, request.form, request.json, etc. Também aceita
            # self.request.args e objetos terminados em .request.
            if node.attr in REQUEST_SOURCE_ATTRS:
                owner = self._dotted_name(node.value)
                if owner and (owner == "request" or owner.endswith(".request")):
                    return self._source_taint(
                        f"request.{node.attr}", node.lineno
                    )
            # Path(tainted).name é tratado como sanitizador de path.
            if node.attr == "name":
                inner = self._eval(node.value, {})
                if inner:
                    return inner.sanitized({"path"})
        return None

    # ------------------------------------------------------------------
    # Avaliação de expressões com taint
    # ------------------------------------------------------------------
    def _merge_many(self, values: Iterable[Taint | None]) -> Taint | None:
        result: Taint | None = None
        for value in values:
            if value is None:
                continue
            result = value if result is None else result.merged(value)
        return result

    def _eval(self, node: ast.AST | None, env: dict[str, Taint]) -> Taint | None:
        if node is None or isinstance(node, ast.Constant):
            return None

        direct_source = self._source_from_node(node)
        if direct_source is not None:
            return direct_source

        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            dotted = self._dotted_name(node)
            if dotted in {"os.environ", "environ"}:
                return self._source_taint("os.environ", node.lineno)
            if dotted in {"sys.argv", "argv"}:
                return self._source_taint("sys.argv", node.lineno)
            return None

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)

        if isinstance(node, ast.Attribute):
            return self._eval(node.value, env)

        if isinstance(node, ast.Subscript):
            return self._merge_many(
                [self._eval(node.value, env), self._eval(node.slice, env)]
            )

        if isinstance(node, ast.BinOp):
            return self._merge_many(
                [self._eval(node.left, env), self._eval(node.right, env)]
            )

        if isinstance(node, ast.BoolOp):
            return self._merge_many(self._eval(v, env) for v in node.values)

        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env)

        if isinstance(node, ast.IfExp):
            return self._merge_many(
                [self._eval(node.body, env), self._eval(node.orelse, env)]
            )

        if isinstance(node, ast.JoinedStr):
            return self._merge_many(self._eval(v, env) for v in node.values)

        if isinstance(node, ast.FormattedValue):
            return self._merge_many(
                [self._eval(node.value, env), self._eval(node.format_spec, env)]
            )

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._merge_many(self._eval(v, env) for v in node.elts)

        if isinstance(node, ast.Dict):
            return self._merge_many(
                [self._eval(k, env) for k in node.keys]
                + [self._eval(v, env) for v in node.values]
            )

        if isinstance(node, ast.Starred):
            return self._eval(node.value, env)

        if isinstance(node, ast.Await):
            return self._eval(node.value, env)

        if isinstance(node, ast.NamedExpr):
            value = self._eval(node.value, env)
            self._assign_target(node.target, value, env, node.lineno)
            return value

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            local = dict(env)
            for generator in node.generators:
                self._assign_target(
                    generator.target,
                    self._eval(generator.iter, local),
                    local,
                    node.lineno,
                )
            return self._eval(node.elt, local)

        if isinstance(node, ast.DictComp):
            local = dict(env)
            for generator in node.generators:
                self._assign_target(
                    generator.target,
                    self._eval(generator.iter, local),
                    local,
                    node.lineno,
                )
            return self._merge_many(
                [self._eval(node.key, local), self._eval(node.value, local)]
            )

        if isinstance(node, ast.Lambda):
            return None

        # Fallback conservador: qualquer subexpressão contaminada contamina
        # a expressão maior.
        return self._merge_many(
            self._eval(child, env)
            for child in ast.iter_child_nodes(node)
            if isinstance(child, ast.expr)
        )

    def _eval_call(self, node: ast.Call, env: dict[str, Taint]) -> Taint | None:
        dotted = self._dotted_name(node.func) or ""
        short_name = dotted.rsplit(".", 1)[-1] if dotted else ""

        # Fontes por chamada.
        if dotted == "input":
            return self._source_taint("input()", node.lineno)
        if isinstance(node.func, ast.Attribute):
            owner_dotted = self._dotted_name(node.func.value) or ""
            if node.func.attr in REQUEST_SOURCE_METHODS and (
                owner_dotted == "request" or owner_dotted.endswith(".request")
            ):
                return self._source_taint(
                    f"request.{node.func.attr}()", node.lineno
                )
            if node.func.attr == "get" and owner_dotted in {"os.environ", "environ"}:
                return self._source_taint("os.environ.get()", node.lineno)
            # request.args.get("x"), request.headers.get(...), etc.
            owner_source = self._source_from_node(node.func.value)
            if owner_source is not None:
                return owner_source

        arg_taints = [self._eval(arg, env) for arg in node.args]
        kw_taints = [self._eval(kw.value, env) for kw in node.keywords]
        object_taint = None
        if isinstance(node.func, ast.Attribute):
            object_taint = self._eval(node.func.value, env)
        combined = self._merge_many([object_taint, *arg_taints, *kw_taints])

        if combined is None:
            return None

        if dotted in NUMERIC_SANITIZERS or short_name in {"int", "float"}:
            return combined.sanitized(ALL_CATEGORIES)
        if dotted in SANITIZERS:
            return combined.sanitized(SANITIZERS[dotted])
        if short_name == "escape" and dotted.split(".")[0] in {
            "html",
            "markupsafe",
            "django",
        }:
            return combined.sanitized({"xss"})

        # Chamadas a funções locais: analisar o corpo com os parâmetros
        # contaminados para apanhar sinks dentro da função.
        if short_name in self.functions and short_name not in self._call_stack:
            self._analyze_local_call(short_name, node, arg_taints, kw_taints)

        # Propagação genérica por chamadas: str(x), x.strip(), "".join(x),
        # format(), funções desconhecidas, etc.
        if dotted:
            return combined.with_step(f"propagação: {dotted}() (linha {node.lineno})")
        return combined

    def _analyze_local_call(
        self,
        name: str,
        node: ast.Call,
        arg_taints: list[Taint | None],
        kw_taints: list[Taint | None],
    ) -> None:
        info = self.functions[name]
        env: dict[str, Taint] = {}
        for param, taint in zip(info.params, arg_taints):
            if taint is not None:
                env[param] = taint.with_step(
                    f"propagação: argumento {param} de {name}() (linha {node.lineno})"
                )
        for keyword, taint in zip(node.keywords, kw_taints):
            if keyword.arg and taint is not None:
                env[keyword.arg] = taint.with_step(
                    f"propagação: argumento {keyword.arg} de {name}() (linha {node.lineno})"
                )
        if not env:
            return
        previous = self._call_stack
        self._call_stack = (*previous, name)
        try:
            self._process_body(info.node.body, env)
        finally:
            self._call_stack = previous

    # ------------------------------------------------------------------
    # Atribuições e fluxo de controlo
    # ------------------------------------------------------------------
    def _assign_target(
        self,
        target: ast.AST,
        value: Taint | None,
        env: dict[str, Taint],
        line: int,
    ) -> None:
        if isinstance(target, ast.Name):
            if value is None:
                env.pop(target.id, None)
            else:
                env[target.id] = value.with_step(
                    f"propagação: {target.id} (linha {line})"
                )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._assign_target(element, value, env, line)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, value, env, line)
        # Atributos e subscripts não são modelados como variáveis.

    @staticmethod
    def _merge_envs(*envs: dict[str, Taint]) -> dict[str, Taint]:
        merged: dict[str, Taint] = {}
        for env in envs:
            for name, taint in env.items():
                merged[name] = (
                    taint if name not in merged else merged[name].merged(taint)
                )
        return merged

    def _process_body(
        self, body: Iterable[ast.stmt], env: dict[str, Taint]
    ) -> None:
        for statement in body:
            self._process_statement(statement, env)

    def _process_statement(
        self, node: ast.stmt, env: dict[str, Taint]
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Decoradores e defaults são avaliados no âmbito exterior.
            for decorator in node.decorator_list:
                self._check_sinks_in_expression(decorator, env)
            local_env: dict[str, Taint] = {}
            self._process_body(node.body, local_env)
            return

        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._check_sinks_in_expression(decorator, env)
            self._process_body(node.body, dict(env))
            return

        if isinstance(node, ast.Assign):
            self._check_sinks_in_expression(node.value, env)
            value = self._eval(node.value, env)
            for target in node.targets:
                self._assign_target(target, value, env, node.lineno)
            return

        if isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._check_sinks_in_expression(node.value, env)
                self._assign_target(
                    node.target, self._eval(node.value, env), env, node.lineno
                )
            return

        if isinstance(node, ast.AugAssign):
            self._check_sinks_in_expression(node.value, env)
            current = self._eval(node.target, env) if isinstance(node.target, ast.Name) else None
            value = self._merge_many([current, self._eval(node.value, env)])
            self._assign_target(node.target, value, env, node.lineno)
            return

        if isinstance(node, ast.Expr):
            self._check_sinks_in_expression(node.value, env)
            self._eval(node.value, env)
            return

        if isinstance(node, ast.Return):
            if node.value is not None:
                self._check_sinks_in_expression(node.value, env)
                self._eval(node.value, env)
            return

        if isinstance(node, ast.If):
            self._check_sinks_in_expression(node.test, env)
            branch_a = dict(env)
            branch_b = dict(env)
            self._process_body(node.body, branch_a)
            self._process_body(node.orelse, branch_b)
            env.clear()
            env.update(self._merge_envs(branch_a, branch_b))
            return

        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._check_sinks_in_expression(node.iter, env)
            iterable_taint = self._eval(node.iter, env)
            # Duas passagens apanham contaminação produzida dentro do ciclo.
            for _ in range(2):
                self._assign_target(node.target, iterable_taint, env, node.lineno)
                self._process_body(node.body, env)
            self._process_body(node.orelse, env)
            return

        if isinstance(node, ast.While):
            self._check_sinks_in_expression(node.test, env)
            for _ in range(2):
                self._process_body(node.body, env)
            self._process_body(node.orelse, env)
            return

        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._check_sinks_in_expression(item.context_expr, env)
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
            for handler in node.handlers:  # type: ignore[attr-defined]
                handler_env = dict(env)
                self._process_body(handler.body, handler_env)
                env.clear()
                env.update(self._merge_envs(env, handler_env))
            self._process_body(node.orelse, env)
            self._process_body(node.finalbody, env)
            return

        if isinstance(node, ast.Match):
            self._check_sinks_in_expression(node.subject, env)
            merged = dict(env)
            for case in node.cases:
                case_env = dict(env)
                self._process_body(case.body, case_env)
                merged = self._merge_envs(merged, case_env)
            env.clear()
            env.update(merged)
            return

        # Imports, pass, break, continue, assert, raise, delete, etc.
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._check_sinks_in_expression(child, env)
                self._eval(child, env)
            elif isinstance(child, ast.stmt):
                self._process_statement(child, env)

    # ------------------------------------------------------------------
    # Sinks
    # ------------------------------------------------------------------
    def _add_finding(
        self,
        *,
        node: ast.Call,
        rule_id: str,
        title: str,
        severity: str,
        cwe: str,
        sink: str,
        taint: Taint,
        message: str,
        recommendation: str,
    ) -> None:
        key = (rule_id, str(self.path), node.lineno, node.col_offset, sink, taint.sources)
        if key in self._finding_keys:
            return
        self._finding_keys.add(key)
        flow = [*taint.flow, f"sink: {sink} (linha {node.lineno})"]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                cwe=cwe,
                file=str(self.path),
                line=node.lineno,
                column=node.col_offset + 1,
                sink=sink,
                sources=list(taint.sources),
                flow=flow,
                message=message,
                recommendation=recommendation,
            )
        )

    @staticmethod
    def _is_unsafe(taint: Taint | None, category: str) -> bool:
        return taint is not None and category not in taint.sanitized_for

    def _check_sinks_in_expression(
        self, node: ast.AST, env: dict[str, Taint]
    ) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                self._check_call_sink(child, env)

    def _check_call_sink(self, node: ast.Call, env: dict[str, Taint]) -> None:
        dotted = self._dotted_name(node.func) or ""
        short_name = dotted.rsplit(".", 1)[-1] if dotted else ""
        first_taint = self._eval(node.args[0], env) if node.args else None
        all_arg_taint = self._merge_many(
            [self._eval(arg, env) for arg in node.args]
            + [self._eval(kw.value, env) for kw in node.keywords]
        )

        # SQL injection: execute/executemany/raw com query contaminada.
        if short_name in {"execute", "executemany", "raw", "execute_sql"}:
            if self._is_unsafe(first_taint, "sql"):
                self._add_finding(
                    node=node,
                    rule_id="IB-SQL-001",
                    title="Possível SQL injection",
                    severity="high",
                    cwe="CWE-89",
                    sink=f"{short_name}()",
                    taint=first_taint,
                    message="Dados controlados pelo utilizador chegam à query SQL sem parametrização.",
                    recommendation="Use placeholders e passe os valores como parâmetros separados.",
                )
            return

        # XSS: marcar HTML como seguro ou construir resposta sem escape.
        if dotted in {
            "mark_safe",
            "django.utils.safestring.mark_safe",
            "Markup",
            "markupsafe.Markup",
            "flask.Response",
            "Response",
            "django.http.HttpResponse",
            "HttpResponse",
        } or short_name in {"mark_safe", "Markup"}:
            if self._is_unsafe(all_arg_taint, "xss"):
                self._add_finding(
                    node=node,
                    rule_id="IB-XSS-001",
                    title="Possível Cross-Site Scripting (XSS)",
                    severity="high",
                    cwe="CWE-79",
                    sink=f"{short_name}()",
                    taint=all_arg_taint,
                    message="Dados controlados pelo utilizador são marcados como HTML seguro ou devolvidos sem escape.",
                    recommendation="Faça escape com html.escape/markupsafe.escape ou use templates com autoescape.",
                )
            return

        # Command injection.
        shell_true = any(
            kw.arg == "shell"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
        subprocess_names = {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
        }
        if dotted in {"os.system", "os.popen", "commands.getoutput"} or (
            dotted in subprocess_names and shell_true
        ):
            if self._is_unsafe(first_taint, "command"):
                self._add_finding(
                    node=node,
                    rule_id="IB-CMD-001",
                    title="Possível command injection",
                    severity="critical",
                    cwe="CWE-78",
                    sink=f"{dotted}()",
                    taint=first_taint,
                    message="Dados controlados pelo utilizador chegam a um comando de shell.",
                    recommendation="Evite shell=True; passe argumentos em lista e valide contra uma allowlist.",
                )
            return

        # Execução de código.
        if dotted in {"eval", "exec"}:
            if self._is_unsafe(first_taint, "code"):
                self._add_finding(
                    node=node,
                    rule_id="IB-CODE-001",
                    title="Execução de código controlado pelo utilizador",
                    severity="critical",
                    cwe="CWE-95",
                    sink=f"{dotted}()",
                    taint=first_taint,
                    message="Dados controlados pelo utilizador são executados como código Python.",
                    recommendation="Remova eval/exec; use parsing seguro, ast.literal_eval ou uma linguagem de expressões limitada.",
                )
            return

        # Desserialização insegura.
        if dotted in {"pickle.loads", "pickle.load", "_pickle.loads", "dill.loads", "marshal.loads"}:
            if self._is_unsafe(first_taint, "deserialization"):
                self._add_finding(
                    node=node,
                    rule_id="IB-DESER-001",
                    title="Desserialização insegura",
                    severity="critical",
                    cwe="CWE-502",
                    sink=f"{dotted}()",
                    taint=first_taint,
                    message="Dados controlados pelo utilizador são desserializados com um formato capaz de executar código.",
                    recommendation="Use JSON ou outro formato de dados; nunca desserialize pickle de origem não confiável.",
                )
            return

        if dotted in {"yaml.load", "yaml.unsafe_load"}:
            loader_nodes = []
            if len(node.args) > 1:
                loader_nodes.append(node.args[1])
            loader_nodes.extend(kw.value for kw in node.keywords if kw.arg == "Loader")
            loader_names = [self._dotted_name(item) or "" for item in loader_nodes]
            safe_loader = any(
                name.endswith("SafeLoader") or name.endswith("CSafeLoader")
                for name in loader_names
            )
            if dotted == "yaml.unsafe_load" or not safe_loader:
                if self._is_unsafe(first_taint, "deserialization"):
                    self._add_finding(
                        node=node,
                        rule_id="IB-DESER-002",
                        title="yaml.load inseguro",
                        severity="critical",
                        cwe="CWE-502",
                        sink=f"{dotted}()",
                        taint=first_taint,
                        message="YAML controlado pelo utilizador é carregado sem SafeLoader.",
                        recommendation="Use yaml.safe_load() ou Loader=SafeLoader.",
                    )
            return

        # Path traversal.
        if dotted in {"open", "io.open", "os.open"}:
            if self._is_unsafe(first_taint, "path"):
                self._add_finding(
                    node=node,
                    rule_id="IB-PATH-001",
                    title="Possível path traversal",
                    severity="high",
                    cwe="CWE-22",
                    sink=f"{dotted}()",
                    taint=first_taint,
                    message="Um caminho controlado pelo utilizador é aberto sem validação.",
                    recommendation="Normalize o caminho, confirme que fica dentro do diretório permitido e use allowlist quando possível.",
                )
            return


def analyze_source(source_code: str, path: str | Path = "<memory>") -> list[Finding]:
    """Analisa código Python em memória."""
    return FileAnalyzer(Path(path), source_code).analyze()


def analyze_file(path: str | Path) -> list[Finding]:
    file_path = Path(path)
    return analyze_source(file_path.read_text(encoding="utf-8"), file_path)


def analyze_paths(paths: Iterable[str | Path]) -> tuple[list[Finding], list[str]]:
    """Analisa ficheiros/diretórios e devolve (findings, erros)."""
    findings: list[Finding] = []
    errors: list[str] = []
    files: list[Path] = []

    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            errors.append(f"caminho não encontrado: {path}")
        elif path.is_dir():
            for candidate in sorted(path.rglob("*.py")):
                if any(
                    part in {".git", ".venv", "venv", "__pycache__", "node_modules"}
                    for part in candidate.parts
                ):
                    continue
                files.append(candidate)
        elif path.suffix == ".py":
            files.append(path)
        else:
            errors.append(f"ficheiro ignorado por não ser Python: {path}")

    for file_path in files:
        try:
            findings.extend(analyze_file(file_path))
        except SyntaxError as exc:
            errors.append(f"erro de sintaxe em {file_path}:{exc.lineno}: {exc.msg}")
        except OSError as exc:
            errors.append(f"não foi possível ler {file_path}: {exc}")

    findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    return findings, errors
