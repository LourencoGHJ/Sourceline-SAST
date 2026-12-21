from __future__ import annotations

import ast
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from tokenize import open as tokenize_open

from .models import ALL_CATEGORIES, Finding, Taint
from .rules import (
    FULL_SANITIZERS,
    REQUEST_SOURCE_ATTRS,
    REQUEST_SOURCE_METHODS,
    RULES,
    SANITIZERS,
    CustomRules,
    _name_matches,
)

SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"^(?:|changeme|change-me|example(?:[-_].*)?|placeholder(?:[-_].*)?|"
    r"your[-_].*|dummy(?:[-_].*)?|fake(?:[-_].*)?|sample(?:[-_].*)?|"
    r"demo(?:[-_].*)?|test[-_].*|x{4,}|<[^>]+>)$",
    re.IGNORECASE,
)
SECURITY_CONTEXT = re.compile(
    r"(access[_-]?token|auth[_-]?token|reset[_-]?token|session[_-]?token|"
    r"password|passwd|secret|otp|api[_-]?key|private[_-]?key|auth|nonce|"
    r"salt|credential|security)",
    re.IGNORECASE,
)
SECRET_NAME_EXCLUSION = re.compile(
    r"(?:^|[._-])(?:type|name|hint|label|field|header|param|url|path|id)$",
    re.IGNORECASE,
)
NOT_ROUTED = object()

SUPPRESSION = re.compile(
    r"#\s*sourceline:\s*ignore(?:\[([A-Z0-9,\- ]+)\])?",
    re.IGNORECASE,
)


@dataclass
class FunctionInfo:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]
    is_method: bool = False
    route_params: frozenset[str] = frozenset()
    is_route: bool = False
    request_params: frozenset[str] = frozenset()


@dataclass
class FileAnalyzer:
    path: Path
    source_code: str
    disabled_rules: frozenset[str] = frozenset()
    custom: CustomRules = field(default_factory=CustomRules)
    # Optional project-level resolver for calls into other local modules.
    # Signature: (caller, dotted_target, node, arg_taints, keyword_taints)
    # returning the taint of the call result, or None. Set by the scanner;
    # standalone single-file analysis leaves it unset.
    resolver: Callable[..., Taint | object] | None = None
    value_resolver: Callable[..., Taint | object] | None = None
    classes: dict[str, dict[str, FunctionInfo]] = field(default_factory=dict)
    instance_types: dict[str, str] = field(default_factory=dict)
    _module_env: dict[str, Taint] = field(default_factory=dict)
    _analyzed: bool = False
    tree: ast.Module = field(init=False)
    lines: list[str] = field(init=False)
    aliases: dict[str, str] = field(default_factory=dict)
    functions: dict[str, list[FunctionInfo]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    _finding_keys: set[tuple] = field(default_factory=set)
    _call_stack: tuple[str, ...] = ()
    _request_names: frozenset[str] = frozenset({"request", "req"})
    _route_depth: int = 0
    _context_names: tuple[str, ...] = ()
    _session_names: set[str] = field(default_factory=set)
    _current_function: str = ""
    _local_call_cache: dict[tuple, Taint | None] = field(default_factory=dict)
    _constant_containers: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.tree = ast.parse(self.source_code, filename=str(self.path))
        self.lines = self.source_code.splitlines()
        self._collect_imports_and_functions()
        self._collect_classes()

    def analyze(self) -> list[Finding]:
        env: dict[str, Taint] = {}
        self._process_body(self.tree.body, env)
        self._module_env = env
        self._analyzed = True
        self._check_hardcoded_secrets()
        self._check_config_patterns()
        self._check_entropy_secrets()
        return sorted(
            self.findings,
            key=lambda item: (item.file, item.line, item.column, item.rule_id),
        )

    def _collect_imports_and_functions(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign) and isinstance(
                node.value, (ast.Set, ast.List, ast.Tuple)
            ) and all(isinstance(item, ast.Constant) for item in node.value.elts):
                for target in node.targets:
                    key = self._storage_key(target)
                    if key:
                        self._constant_containers.add(key)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.aliases[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    # Relative import: anchor at this file's package. The
                    # scanner resolves by module-name suffix, so keeping
                    # the last few directory names is enough.
                    parts = [part for part in self.path.parent.parts if part != "/"]
                    keep = parts[-(node.level + 1):] if parts else []
                    if node.level > 1:
                        keep = keep[: -(node.level - 1)] or keep[:1]
                    base = ".".join(keep)
                    module = f"{base}.{module}" if module else base
                for alias in node.names:
                    local = alias.asname or alias.name
                    self.aliases[local] = (
                        f"{module}.{alias.name}" if module else alias.name
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *([node.args.vararg] if node.args.vararg else []),
                    *node.args.kwonlyargs,
                    *([node.args.kwarg] if node.args.kwarg else []),
                ]
                params = [arg.arg for arg in all_args]
                route_params: set[str] = set()
                is_route = False
                for decorator in node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    target = call.func if call else decorator
                    dotted = self._dotted_name(target) or ""
                    short = dotted.rsplit(".", 1)[-1]
                    if short in {
                        "route", "get", "post", "put", "patch", "delete",
                        "api_route", "websocket",
                    } and dotted != short:
                        is_route = True
                        if call and call.args and isinstance(
                            call.args[0], ast.Constant
                        ) and isinstance(call.args[0].value, str):
                            route = call.args[0].value
                            route_params.update(
                                re.findall(r"<(?:[^:>]+:)?([A-Za-z_]\w*)>", route)
                            )
                            route_params.update(
                                re.findall(r"\{([A-Za-z_]\w*)", route)
                            )
                        # FastAPI/Starlette routers inject query and path
                        # parameters; Flask's route decorator only injects
                        # the names present in the URL rule.
                        if dotted.split(".")[0] in {"router", "api"} and short != "route":
                            route_params.update(params)
                request_params = {
                    arg.arg
                    for arg in all_args
                    if arg.arg in {"request", "req"}
                    or (
                        arg.annotation is not None
                        and "Request" in ast.unparse(arg.annotation)
                    )
                }
                info = FunctionInfo(
                    node,
                    params,
                    bool(params and params[0] in {"self", "cls"}),
                    frozenset(route_params),
                    is_route,
                    frozenset(request_params),
                )
                self.functions.setdefault(node.name, []).append(info)

    def _collect_classes(self) -> None:
        def visit(body: Iterable[ast.stmt], prefix: str = "") -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    methods: dict[str, FunctionInfo] = {}
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            for info in self.functions.get(item.name, []):
                                if info.node is item:
                                    methods[item.name] = info
                    self.classes[prefix + node.name] = methods
                    visit(node.body, prefix + node.name + ".")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit(node.body, prefix)

        visit(self.tree.body)

    def module_env(self) -> dict[str, Taint]:
        if not self._analyzed:
            self.analyze()
        return dict(self._module_env)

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
        lineno = int(getattr(node, "lineno", 1))
        if dotted in {"os.environ", "environ"}:
            return self._source("os.environ", lineno)
        if dotted in {"sys.argv", "argv"}:
            return self._source("sys.argv", lineno)
        if dotted in {"sys.stdin", "stdin"}:
            return self._source("sys.stdin", lineno)

        if isinstance(node, ast.Attribute) and node.attr in REQUEST_SOURCE_ATTRS:
            owner = self._dotted_name(node.value)
            if owner and (
                owner in self._request_names or owner.endswith(".request")
            ):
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

        if (
            isinstance(node, ast.Name)
            and self.value_resolver is not None
            and node.id in self.aliases
        ):
            resolved = self.value_resolver(self, self.aliases[node.id], node)
            if isinstance(resolved, Taint):
                return resolved
            if resolved is not NOT_ROUTED:
                return None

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
            self._assign_target(node.target, value, env, node.lineno, node.value)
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
        for declared in self.custom.sources:
            if _name_matches(declared, dotted):
                return self._source(f"{declared}()", node.lineno)
        if dotted in {"os.getenv", "getenv"}:
            return self._source("os.getenv()", node.lineno)
        if isinstance(node.func, ast.Attribute):
            owner = self._dotted_name(node.func.value) or ""
            if node.func.attr in REQUEST_SOURCE_METHODS and (
                owner in self._request_names or owner.endswith(".request")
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

        if short_name in {"append", "extend", "add", "update"} and isinstance(
            node.func, ast.Attribute
        ):
            owner_key = self._storage_key(node.func.value)
            if owner_key and combined is not None:
                existing = env.get(owner_key)
                env[owner_key] = (
                    combined if existing is None else existing.merged(combined)
                )

        if combined is not None:
            if dotted in FULL_SANITIZERS or short_name in {"int", "float"}:
                return combined.sanitized(ALL_CATEGORIES)
            if dotted in SANITIZERS:
                return combined.sanitized(SANITIZERS[dotted])
            for declared, categories in self.custom.sanitizers.items():
                if _name_matches(declared, dotted):
                    if "all" in categories:
                        return combined.sanitized(ALL_CATEGORIES)
                    return combined.sanitized(categories)
            if short_name == "escape" and dotted.split(".")[0] in {
                "html",
                "markupsafe",
                "django",
            }:
                return combined.sanitized({"xss"})

        # Local helpers and project-local imports are analysed even when
        # no argument is tainted: the callee may itself read a source and
        # return it, or reach a sink with data it read on its own.
        routed = self._route_call(node, dotted, short_name, arg_taints, keyword_taints)
        if routed is not NOT_ROUTED:
            if isinstance(routed, Taint):
                return routed
            if combined is None:
                return None
            return combined.with_step(
                f"propagation: {dotted or short_name}() (line {node.lineno})"
            )

        if combined is None:
            return None
        if dotted:
            return combined.with_step(
                f"propagation: {dotted}() (line {node.lineno})"
            )
        return combined

    def _route_call(self, node, dotted, short_name, arg_taints, keyword_taints):
        """Analyse a call into a local helper or another project module.

        Returns the result taint (possibly None) when the call was routed,
        or the NOT_ROUTED sentinel for ordinary library calls.
        """
        if isinstance(node.func, ast.Attribute):
            owner = self._dotted_name(node.func.value) or ""
            if owner in {"self", "cls"}:
                if short_name in self.functions and short_name not in self._call_stack:
                    return self._analyze_local_call(
                        short_name, node, arg_taints, keyword_taints
                    )
                return NOT_ROUTED
            target = None
            if owner and owner in self.instance_types:
                target = f"{self.instance_types[owner]}.{short_name}"
            elif isinstance(node.func.value, ast.Call):
                constructor = self._dotted_name(node.func.value.func) or ""
                if constructor:
                    target = f"{constructor}.{short_name}"
            elif dotted:
                target = dotted
            if target is None:
                return NOT_ROUTED
            # Method of a class defined in this file.
            head = target.rsplit(".", 1)[0] if "." in target else ""
            if head in self.classes and short_name in self.classes[head]:
                if short_name in self._call_stack:
                    return None
                return self.analyze_call(
                    self.classes[head][short_name],
                    short_name,
                    node,
                    arg_taints,
                    keyword_taints,
                    is_method_call=True,
                )
            if self.resolver is not None and self._is_imported_target(target, node):
                return self.resolver(
                    self, target, node, arg_taints, keyword_taints
                )
            return NOT_ROUTED
        if isinstance(node.func, ast.Name):
            if short_name in self.functions:
                if short_name in self._call_stack:
                    return None
                return self._analyze_local_call(
                    short_name, node, arg_taints, keyword_taints
                )
            if short_name in self.classes:
                methods = self.classes[short_name]
                if "__init__" in methods and "__init__" not in self._call_stack:
                    self.analyze_call(
                        methods["__init__"],
                        "__init__",
                        node,
                        arg_taints,
                        keyword_taints,
                        is_method_call=True,
                    )
                return None
            if self.resolver is not None and dotted and short_name in self.aliases:
                return self.resolver(
                    self, dotted, node, arg_taints, keyword_taints
                )
        return NOT_ROUTED

    def _is_imported_target(self, target: str, node: ast.Call) -> bool:
        """Only follow calls whose root name came from an import.

        Without this gate, ``app.run()`` on a Flask object would resolve
        against any project file that happens to define ``run``.
        """
        root = target.split(".")[0]
        if root in self.aliases:
            return True
        if any(
            target == imported or target.startswith(imported + ".")
            for imported in self.aliases.values()
        ):
            return True
        if isinstance(node.func, ast.Attribute) and isinstance(
            node.func.value, ast.Name
        ):
            instance_type = self.instance_types.get(node.func.value.id, "")
            return instance_type.split(".")[0] in self.aliases
        if isinstance(node.func, ast.Attribute) and isinstance(
            node.func.value, ast.Call
        ):
            constructor = self._dotted_name(node.func.value.func) or ""
            return constructor.split(".")[0] in self.aliases
        return False

    def _function_info(self, name: str, node: ast.Call) -> FunctionInfo:
        candidates = self.functions[name]
        wants_method = isinstance(node.func, ast.Attribute)
        for candidate in candidates:
            if candidate.is_method == wants_method:
                return candidate
        return candidates[0]

    def _analyze_local_call(
        self,
        name: str,
        node: ast.Call,
        arg_taints: list[Taint | None],
        keyword_taints: list[Taint | None],
    ) -> Taint | None:
        info = self._function_info(name, node)
        return self.analyze_call(
            info,
            name,
            node,
            arg_taints,
            keyword_taints,
            is_method_call=isinstance(node.func, ast.Attribute),
        )

    def analyze_call(
        self,
        info: FunctionInfo,
        name: str,
        node: ast.Call,
        arg_taints: list[Taint | None],
        keyword_taints: list[Taint | None],
        is_method_call: bool = False,
    ) -> Taint | None:
        """Analyse one function/method body with concrete argument taint.

        Findings reached inside the callee are recorded on this analyser;
        the taint of the return value flows back to the caller.
        """
        env: dict[str, Taint] = {}
        params = info.params[1:] if info.is_method and is_method_call else info.params
        for param, taint in zip(params, arg_taints, strict=False):
            if taint is not None:
                env[param] = taint.with_step(
                    f"propagation: argument {param} of {name}() (line {node.lineno})"
                )
        for keyword, taint in zip(node.keywords, keyword_taints, strict=False):
            if keyword.arg and taint is not None:
                env[keyword.arg] = taint.with_step(
                    f"propagation: argument {keyword.arg} of {name}() (line {node.lineno})"
                )
        cache_key = (
            id(info.node),
            tuple(
                sorted(
                    (name, taint.sources, taint.sanitized_for)
                    for name, taint in env.items()
                )
            ),
        )
        if cache_key in self._local_call_cache:
            return self._local_call_cache[cache_key]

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
        result = self._merge_many(returns)
        self._local_call_cache[cache_key] = result
        return result

    def _assign_target(
        self,
        target: ast.AST,
        value: Taint | None,
        env: dict[str, Taint],
        line: int,
        value_node: ast.AST | None = None,
    ) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value_node, (ast.Tuple, ast.List)) and len(
                target.elts
            ) == len(value_node.elts):
                for element, item in zip(target.elts, value_node.elts, strict=False):
                    self._assign_target(
                        element, self._eval(item, env), env, line, item
                    )
            else:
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

    def _is_constant_container(self, node: ast.AST) -> bool:
        if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
            return all(isinstance(item, ast.Constant) for item in node.elts)
        key = self._storage_key(node)
        return bool(key and key in self._constant_containers)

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
            if self._is_constant_container(container):
                names.add(comparison.left.id)
        return names

    @staticmethod
    def _body_exits(body: Iterable[ast.stmt]) -> bool:
        return any(isinstance(item, (ast.Return, ast.Raise)) for item in body)

    def _early_exit_sanitizers(
        self, test: ast.AST
    ) -> list[tuple[str, frozenset[str]]]:
        """Values proven safe when the guarded branch leaves the function."""
        result: list[tuple[str, frozenset[str]]] = []
        comparisons = (
            test.values
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or)
            else [test]
        )
        for comparison in comparisons:
            if not isinstance(comparison, ast.Compare) or len(comparison.ops) != 1:
                continue
            if not isinstance(comparison.ops[0], ast.NotIn):
                continue
            container = comparison.comparators[0]
            if not self._is_constant_container(container):
                continue
            left = comparison.left
            if isinstance(left, ast.Name):
                result.append((left.id, ALL_CATEGORIES))
            elif (
                isinstance(left, ast.Attribute)
                and left.attr in {"hostname", "netloc"}
                and isinstance(left.value, ast.Call)
                and left.value.args
                and isinstance(left.value.args[0], ast.Name)
                and (self._dotted_name(left.value.func) or "").endswith("urlparse")
            ):
                result.append((left.value.args[0].id, frozenset({"ssrf"})))
        return result

    def _process_statement(self, node: ast.stmt, env: dict[str, Taint]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                self._check_expression(decorator, env)
            for default in (*node.args.defaults, *node.args.kw_defaults):
                if default is not None:
                    self._check_expression(default, env)
            info = next(
                (
                    item
                    for item in self.functions.get(node.name, [])
                    if item.node is node
                ),
                None,
            )
            local = dict(env)
            if info:
                for param in info.route_params:
                    if param in info.params:
                        local[param] = self._source(
                            f"route parameter {param}", node.lineno
                        )
            previous_names = self._request_names
            previous_route = self._route_depth
            previous_function = self._current_function
            if info:
                self._request_names = previous_names | info.request_params
                if info.is_route:
                    self._route_depth += 1
            self._current_function = node.name
            try:
                self._process_body(node.body, local)
            finally:
                self._request_names = previous_names
                self._route_depth = previous_route
                self._current_function = previous_function
            return
        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._check_expression(decorator, env)
            self._process_body(node.body, dict(env))
            return
        if isinstance(node, ast.Assign):
            previous = self._context_names
            self._context_names = tuple(
                key
                for target in node.targets
                if (key := self._storage_key(target))
            )
            try:
                self._check_expression(node.value, env)
                value = self._eval(node.value, env)
            finally:
                self._context_names = previous
            for target in node.targets:
                self._assign_target(target, value, env, node.lineno, node.value)
                if isinstance(node.value, ast.Call):
                    called = self._dotted_name(node.value.func) or ""
                    key = self._storage_key(target)
                    if key and called:
                        self.instance_types[key] = called
                    if key and called.rsplit(".", 1)[-1] in {
                        "Session", "Client", "AsyncClient"
                    }:
                        self._session_names.add(key)
            self._check_tls_assignment(node)
            return
        if isinstance(node, ast.AnnAssign):
            if node.value is not None:
                previous = self._context_names
                key = self._storage_key(node.target)
                self._context_names = (key,) if key else ()
                try:
                    self._check_expression(node.value, env)
                finally:
                    self._context_names = previous
                self._assign_target(
                    node.target,
                    self._eval(node.value, env),
                    env,
                    node.lineno,
                    node.value,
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
                previous = self._context_names
                if isinstance(node, ast.Return) and self._current_function:
                    self._context_names = (self._current_function,)
                try:
                    self._check_expression(node.value, env)
                    value = self._eval(node.value, env)
                finally:
                    self._context_names = previous
                if (
                    isinstance(node, ast.Return)
                    and self._route_depth
                    and value is not None
                    and value.is_unsafe_for("xss")
                    and isinstance(
                        node.value,
                        (ast.Name, ast.Subscript, ast.JoinedStr, ast.BinOp, ast.IfExp),
                    )
                ):
                    self._add_finding(
                        node, "SL-XSS-001", "return response", value
                    )
            return
        if isinstance(node, ast.If):
            self._check_expression(node.test, env)
            branch_a, branch_b = dict(env), dict(env)
            for name in self._allowlisted_names(node.test):
                if name in branch_a:
                    branch_a[name] = branch_a[name].sanitized(ALL_CATEGORIES)
            self._process_body(node.body, branch_a)
            self._process_body(node.orelse, branch_b)
            if self._body_exits(node.body) and not node.orelse:
                for name, categories in self._early_exit_sanitizers(node.test):
                    if name in branch_b:
                        branch_b[name] = branch_b[name].sanitized(categories)
                env.clear()
                env.update(branch_b)
            elif self._body_exits(node.orelse):
                for name in self._allowlisted_names(node.test):
                    if name in branch_a:
                        branch_a[name] = branch_a[name].sanitized(ALL_CATEGORIES)
                env.clear()
                env.update(branch_a)
            else:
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
        if isinstance(node, (ast.Try, ast.TryStar)):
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

    def _character_column(self, node: ast.AST) -> int:
        lineno = getattr(node, "lineno", 1)
        col_offset = getattr(node, "col_offset", 0)
        if not 1 <= lineno <= len(self.lines):
            return int(col_offset) + 1
        prefix = self.lines[lineno - 1].encode("utf-8")[:col_offset]
        return len(prefix.decode("utf-8", errors="ignore")) + 1

    def _add_finding(
        self,
        node: ast.AST,
        rule_id: str,
        sink: str,
        taint: Taint | None = None,
        source_label: str = "configuration",
    ) -> None:
        lineno = int(getattr(node, "lineno", 1))
        col_offset = int(getattr(node, "col_offset", 0))
        if rule_id in self.disabled_rules or self._suppressed(rule_id, lineno):
            return
        rule = self.custom.rule_map().get(rule_id) or RULES[rule_id]
        sources = taint.sources if taint else (source_label,)
        flow = (
            (*taint.flow, f"sink: {sink} (line {lineno})")
            if taint
            else (f"pattern: {sink} (line {lineno})",)
        )
        snippet = (
            self.lines[lineno - 1].strip() if 1 <= lineno <= len(self.lines) else ""
        )
        if rule_id in {"SL-SECRET-001", "SL-SECRET-002", "SL-FLASK-001"}:
            snippet = re.sub(r"(['\"]).*?\1", r"\1<redacted>\1", snippet)
        key = (rule_id, str(self.path), lineno, col_offset, sink)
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
                line=lineno,
                column=self._character_column(node),
                sink=sink,
                sources=sources,
                flow=flow,
                message=rule.message,
                recommendation=rule.recommendation,
                snippet=snippet,
                owasp=rule.owasp,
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
            constant = node.value.value if isinstance(node.value, ast.Constant) else None
            if dotted.endswith("check_hostname") and constant is False:
                self._add_finding(node, "SL-TLS-001", "check_hostname = False")
            if dotted.endswith("verify_mode"):
                value_name = self._dotted_name(node.value) or ""
                if value_name.endswith("CERT_NONE"):
                    self._add_finding(node, "SL-TLS-001", "verify_mode = CERT_NONE")
            owner = dotted.rsplit(".", 1)[0] if "." in dotted else ""
            if dotted.endswith(".verify") and constant is False and (
                owner in self._session_names
                or any(part in owner.lower() for part in ("session", "client"))
            ):
                self._add_finding(node, "SL-TLS-001", "session.verify = False")
            if dotted.endswith(".debug") and constant is True and owner.lower() in {
                "app", "application", "flask_app", "server"
            }:
                self._add_finding(node, "SL-DEBUG-001", "app.debug = True")
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and str(target.slice.value).upper() == "DEBUG"
                and constant is True
            ):
                self._add_finding(node, "SL-DEBUG-001", "config DEBUG = True")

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
            elif isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg:
                        pairs.append((keyword.arg, keyword.value))
                called = self._dotted_name(node.func) or ""
                if called in {"os.getenv", "getenv", "os.environ.get", "environ.get"}:
                    default = node.args[1] if len(node.args) > 1 else self._keyword(node, "default")
                    if default is not None:
                        env_name = (
                            node.args[0].value
                            if node.args
                            and isinstance(node.args[0], ast.Constant)
                            and isinstance(node.args[0].value, str)
                            else "environment fallback"
                        )
                        pairs.append((env_name, default))
            elif isinstance(node, ast.Dict):
                for key_node, value_node in zip(node.keys, node.values, strict=False):
                    if isinstance(key_node, ast.Constant) and isinstance(
                        key_node.value, str
                    ):
                        pairs.append((key_node.value, value_node))
            for name, value in pairs:
                if not SECRET_NAME.search(name) or SECRET_NAME_EXCLUSION.search(name):
                    continue
                if not isinstance(value, ast.Constant) or not isinstance(
                    value.value, str
                ):
                    continue
                secret = value.value.strip()
                if len(secret) < 8 or PLACEHOLDER.match(secret):
                    continue
                if secret.startswith(("${", "{{", "os.environ")):
                    continue
                self._add_finding(
                    value,
                    "SL-SECRET-001",
                    f"assignment to {name}",
                    source_label="source code",
                )


    # -- configuration / framework pattern rules (v0.3) ------------------

    @staticmethod
    def _const(node: ast.AST | None):
        return node.value if isinstance(node, ast.Constant) else None

    @classmethod
    def _contains_string(cls, node: ast.AST | None, wanted: str) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and node.value.lower() == wanted
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(cls._contains_string(item, wanted) for item in node.elts)
        if isinstance(node, ast.Dict):
            return any(cls._contains_string(value, wanted) for value in node.values)
        return False

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        counts: dict[str, int] = {}
        for char in value:
            counts[char] = counts.get(char, 0) + 1
        length = len(value)
        return -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        )

    def _check_jwt_cors_cookie(self, node: ast.Call, dotted: str, short_name: str) -> bool:
        """Return True when the call was handled by a v0.3 pattern rule."""
        lowered = dotted.lower()
        if short_name == "decode" and "jwt" in lowered:
            algorithms = self._keyword(node, "algorithms") or self._keyword(
                node, "algorithm"
            )
            options = self._keyword(node, "options")
            verify_off = self._keyword_is(node, "verify", False)
            if isinstance(options, ast.Dict):
                for key, value in zip(options.keys, options.values, strict=False):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value in {"verify_signature", "verify_exp", "verify_aud"}
                        and isinstance(value, ast.Constant)
                        and value.value is False
                    ):
                        verify_off = True
            if verify_off or self._contains_string(algorithms, "none"):
                self._add_finding(node, "SL-JWT-001", f"{dotted or short_name}()")
            return True
        if short_name in {"CORS", "CORSMiddleware"}:
            credentials = self._keyword_is(
                node, "supports_credentials", True
            ) or self._keyword_is(node, "allow_credentials", True)
            origins: ast.expr | None = (
                self._keyword(node, "origins")
                or self._keyword(node, "allow_origins")
                or self._keyword(node, "resources")
            )
            wildcard = self._contains_string(origins, "*") or any(
                self._contains_string(arg, "*") for arg in node.args
            )
            if credentials and wildcard:
                self._add_finding(node, "SL-CORS-001", f"{short_name}()")
            return True
        if short_name == "set_cookie":
            missing = []
            for flag in ("httponly", "secure", "samesite"):
                flag_value = self._keyword(node, flag)
                if flag_value is None or (
                    isinstance(flag_value, ast.Constant)
                    and flag_value.value in {False, None, ""}
                ):
                    missing.append(flag)
            if missing:
                self._add_finding(
                    node,
                    "SL-COOKIE-001",
                    f"set_cookie() missing {', '.join(missing)}",
                )
            return True
        return False

    def _check_config_patterns(self) -> None:
        assignments: list[tuple[str, ast.AST, ast.AST]] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    key = self._storage_key(target)
                    if key:
                        assignments.append((key, node.value, node))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                key = self._storage_key(node.target)
                if key:
                    assignments.append((key, node.value, node))
        names = {key.rsplit(".", 1)[-1].strip("'\"[]").upper() for key, _, _ in assignments}
        imports = " ".join(self.aliases.values()).lower()
        django_context = (
            "django" in imports
            or "ALLOWED_HOSTS" in names
            or self.path.name in {"settings.py", "base.py", "production.py"}
            and "DEBUG" in names
        )
        flask_context = "flask" in imports
        cors_all = cors_credentials = None
        for key, value, node in assignments:
            name = key.rsplit(".", 1)[-1].strip("'\"[]")
            bracket = re.search(r"\['([^']+)'\]$", key)
            if bracket:
                name = bracket.group(1)
            upper = name.upper()
            constant = self._const(value)
            if upper == "DEBUG" and constant is True and django_context:
                self._add_finding(node, "SL-DJANGO-001", "DEBUG = True")
            elif upper == "ALLOWED_HOSTS" and self._contains_string(value, "*"):
                self._add_finding(node, "SL-DJANGO-001", "ALLOWED_HOSTS = ['*']")
            elif upper == "CORS_ALLOW_ALL_ORIGINS" and constant is True:
                cors_all = node
            elif upper == "CORS_ALLOW_CREDENTIALS" and constant is True:
                cors_credentials = node
            elif upper in {
                "SESSION_COOKIE_HTTPONLY", "SESSION_COOKIE_SECURE",
                "CSRF_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE",
            } and constant is False:
                self._add_finding(node, "SL-COOKIE-001", f"{upper} = False")
            elif (
                upper in {"SESSION_COOKIE_SAMESITE", "CSRF_COOKIE_SAMESITE"}
                and constant is None
                and isinstance(value, ast.Constant)
            ):
                self._add_finding(node, "SL-COOKIE-001", f"{upper} = None")
            if (
                (upper == "SECRET_KEY" and (flask_context or "config" in key.lower()))
                or name == "secret_key"
            ) and isinstance(constant, str):
                weak = (
                    len(constant) < 16
                    or constant.lower() in {
                        "secret", "secret-key", "dev", "development", "changeme",
                        "flask-secret", "super-secret", "password", "default",
                    }
                    or self._entropy(constant) < 3.0
                )
                if weak and not PLACEHOLDER.match(constant):
                    self._add_finding(
                        value, "SL-FLASK-001", "weak SECRET_KEY",
                        source_label="source code",
                    )
        if cors_all is not None and cors_credentials is not None:
            self._add_finding(
                cors_all, "SL-CORS-001",
                "CORS_ALLOW_ALL_ORIGINS + CORS_ALLOW_CREDENTIALS",
            )

    _TOKEN_PREFIX = re.compile(
        r"^(?:sk-|ghp_|gho_|github_pat_|AKIA|ASIA|xox[baprs]-|glpat-|"
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----)"
    )
    _TOKEN_CHARSET = re.compile(r"^[A-Za-z0-9_\-+/=.]+$")
    _ENTROPY_NAME_EXCLUSION = re.compile(
        r"(hash|checksum|fingerprint|etag|version|uuid|guid|_id$|id$|"
        r"public|example|sample|placeholder|regex|pattern|format|template)",
        re.IGNORECASE,
    )

    def _check_entropy_secrets(self) -> None:
        """Flag token-shaped high-entropy literals (heuristic, redacted).

        Deliberately conservative: mixed character classes, no spaces,
        not a plain hex digest/UUID, and not under a name that already
        triggers SL-SECRET-001 or that suggests a public identifier.
        """
        candidates: list[tuple[str, ast.AST]] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    key = self._storage_key(target)
                    if key:
                        candidates.append((key, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                key = self._storage_key(node.target)
                if key:
                    candidates.append((key, node.value))
            elif isinstance(node, ast.Dict):
                for key_node, value_node in zip(node.keys, node.values, strict=False):
                    if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                        candidates.append((key_node.value, value_node))
        for name, value in candidates:
            if SECRET_NAME.search(name) or self._ENTROPY_NAME_EXCLUSION.search(name):
                continue
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                continue
            token = value.value.strip()
            if len(token) < 24 or " " in token or PLACEHOLDER.match(token):
                continue
            if token.startswith(("http://", "https://", "/", "./", "../")):
                continue
            known_prefix = bool(self._TOKEN_PREFIX.match(token))
            if not known_prefix:
                if not self._TOKEN_CHARSET.match(token):
                    continue
                if re.fullmatch(r"[0-9a-fA-F]+", token) and len(token) in {
                    32, 40, 56, 64, 96, 128,
                }:
                    continue  # looks like a digest, not a credential
                if re.fullmatch(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", token,
                ):
                    continue
                classes = sum(
                    bool(re.search(pattern, token))
                    for pattern in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[_\-+/=]")
                )
                if classes < 3 or self._entropy(token) < 4.2:
                    continue
            self._add_finding(
                value, "SL-SECRET-002", f"high-entropy literal assigned to {name}",
                source_label="source code",
            )

    @staticmethod
    def _has_fixed_http_host(node: ast.AST | None) -> bool:
        prefix = ""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = node.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
                left = left.left
            if isinstance(left, ast.Constant) and isinstance(left.value, str):
                prefix = left.value
        elif isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                prefix = first.value
        return bool(re.match(r"https?://[^/@\s]+/", prefix))

    def _check_call(self, node: ast.Call, env: dict[str, Taint]) -> None:
        dotted = self._dotted_name(node.func) or ""
        if dotted:
            short_name = dotted.rsplit(".", 1)[-1]
        elif isinstance(node.func, ast.Attribute):
            short_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            short_name = node.func.id
        else:
            short_name = ""
        first = self._eval(node.args[0], env) if node.args else None
        all_args = self._merge_many(
            [self._eval(arg, env) for arg in node.args]
            + [self._eval(keyword.value, env) for keyword in node.keywords]
        )

        for custom_sink in self.custom.sinks:
            if _name_matches(custom_sink.call, dotted or short_name):
                if len(node.args) > custom_sink.argument:
                    sink_taint = self._eval(node.args[custom_sink.argument], env)
                else:
                    sink_taint = all_args
                if sink_taint is not None and sink_taint.is_unsafe_for(
                    custom_sink.category
                ):
                    self._add_finding(
                        node,
                        custom_sink.rule_id,
                        f"{short_name}()",
                        sink_taint,
                    )
                return

        if self._check_jwt_cors_cookie(node, dotted, short_name):
            return

        def report(rule_id: str, category: str, taint: Taint | None, sink=None):
            if taint is not None and taint.is_unsafe_for(category):
                self._add_finding(node, rule_id, sink or f"{dotted or short_name}()", taint)
                return True
            return False

        if short_name in {"execute", "executemany", "raw", "execute_sql"}:
            report("SL-SQL-001", "sql", first, f"{short_name}()")
            return
        if short_name in {"mark_safe", "Markup"} or dotted in {
            "flask.Response",
            "Response",
            "django.http.HttpResponse",
            "HttpResponse",
            "flask.render_template_string",
            "render_template_string",
        }:
            nested = (
                node.args
                and isinstance(node.args[0], ast.Call)
                and (self._dotted_name(node.args[0].func) or "").rsplit(".", 1)[-1]
                in {"mark_safe", "Markup"}
            )
            if not nested:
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
            command_node = self._keyword(node, "args") or (
                node.args[0] if node.args else None
            )
            report(
                "SL-CMD-001",
                "command",
                self._eval(command_node, env) if command_node else first,
            )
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
            if not owner and isinstance(node.func.value, ast.Call):
                constructor = self._dotted_name(node.func.value.func) or ""
                if constructor.rsplit(".", 1)[-1] in {
                    "Session", "Client", "AsyncClient"
                }:
                    owner = "client"
        is_session_call = (
            short_name in session_methods
            and any(part in owner for part in ("session", "client"))
        )
        if dotted in http_calls or is_session_call:
            url_node = self._keyword(node, "url")
            if url_node is None and short_name == "request" and len(node.args) > 1:
                url_node = node.args[1]
            elif url_node is None and node.args:
                url_node = node.args[0]
            if not self._has_fixed_http_host(url_node):
                report(
                    "SL-SSRF-001",
                    "ssrf",
                    self._eval(url_node, env) if url_node else first,
                )
            if self._keyword_is(node, "verify", False):
                self._add_finding(node, "SL-TLS-001", f"{dotted or short_name}()")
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
            loader_name = (self._dotted_name(loader) or "") if loader else ""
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
            parser_name = (self._dotted_name(parser) or "") if parser else ""
            if not parser_name.startswith("defusedxml"):
                report("SL-XXE-001", "xxe", first)
            return

        if dotted in {"open", "io.open", "os.open", "os.remove", "os.unlink"} or short_name in {
            "send_file",
            "send_from_directory",
        }:
            path_node = (
                self._keyword(node, "file")
                or self._keyword(node, "path")
                or (node.args[0] if node.args else None)
            )
            report(
                "SL-PATH-001",
                "path",
                self._eval(path_node, env) if path_node else first,
                f"{short_name}()",
            )
            return
        if short_name in {
            "read_text", "read_bytes", "write_text", "write_bytes", "unlink"
        } and isinstance(node.func, ast.Attribute):
            report(
                "SL-PATH-001",
                "path",
                self._eval(node.func.value, env),
                f"{short_name}()",
            )
            return
        if short_name == "open" and isinstance(node.func, ast.Attribute):
            object_taint = self._eval(node.func.value, env)
            if object_taint is not None:
                report("SL-PATH-001", "path", object_taint, "open()")
                return

        if dotted in {"hashlib.new", "new"} and node.args and isinstance(
            node.args[0], ast.Constant
        ) and str(node.args[0].value).lower() in {"md5", "sha1", "des", "arc2", "arc4"}:
            if not self._keyword_is(node, "usedforsecurity", False):
                self._add_finding(node, "SL-CRYPTO-001", "hashlib.new()")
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
            context = " ".join((*self._context_names, self._current_function))
            if SECURITY_CONTEXT.search(context):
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
    custom: CustomRules | None = None,
) -> list[Finding]:
    return FileAnalyzer(
        Path(path),
        source_code,
        frozenset(disabled_rules),
        custom or CustomRules(),
    ).analyze()


def analyze_file(
    path: str | Path,
    disabled_rules: Iterable[str] = (),
    custom: CustomRules | None = None,
) -> list[Finding]:
    file_path = Path(path)
    with tokenize_open(file_path) as handle:
        return analyze_source(handle.read(), file_path, disabled_rules, custom)


