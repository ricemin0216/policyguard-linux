"""Bounded, additive Python parameter-to-SQL summaries using only the AST."""

from __future__ import annotations

import ast
import time
from dataclasses import dataclass
from pathlib import Path

from policyguard_engine.type_aliases import JsonDict

REQUEST = -1


@dataclass(frozen=True)
class Summary:
    function_file: str
    function_name: str
    parameter_index: int
    sink_file: str
    sink_line: int
    trace: tuple[str, ...]
    parameter_name: str
    positional_allowed: bool
    keyword_allowed: bool


@dataclass
class FunctionInfo:
    file: str
    module: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    local_names: dict[str, tuple[str, str]]
    imported_names: dict[str, tuple[str, str]]
    imported_modules: dict[str, str]

    @property
    def key(self) -> tuple[str, str]:
        return self.file, self.node.name

    @property
    def parameters(self) -> list[str]:
        args = self.node.args
        return [item.arg for item in [*args.posonlyargs, *args.args, *args.kwonlyargs]]


@dataclass(frozen=True)
class Event:
    origins: frozenset[int]
    sink_file: str
    sink_line: int
    trace: tuple[str, ...]
    call_file: str
    call_line: int


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _module_name(file: str) -> str:
    path = Path(file).with_suffix("")
    if path.name == '__init__':
        path = path.parent
    return ".".join(path.parts)


def _function_info(file: str, source: str, module_files: dict[str, str],
                   tree: ast.Module | None = None) -> list[FunctionInfo]:
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            return []
    module = _module_name(file)
    imported_names: dict[str, tuple[str, str]] = {}
    imported_modules: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            target_module = node.module or ''
            if node.level:
                package = list(Path(file).parent.parts)
                if node.level > len(package):
                    continue
                target_module = '.'.join(package[:len(package) - node.level + 1] + ([target_module] if target_module else []))
            for alias in node.names:
                child_module = target_module + '.' + alias.name
                if child_module in module_files:
                    imported_modules[alias.asname or alias.name] = module_files[child_module]
                elif target_module in module_files:
                    imported_names[alias.asname or alias.name] = (module_files[target_module], alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in module_files:
                    imported_modules[alias.asname or alias.name] = module_files[alias.name]
    functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    local_names = {node.name: (file, node.name) for node in functions}
    return [FunctionInfo(file, module, node, local_names, imported_names, imported_modules)
            for node in functions]


def _is_request_source(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and _dotted(node) == "request.json":
        return True
    if isinstance(node, ast.Subscript):
        return _dotted(node.value).startswith(("request.args", "request.form", "request.values"))
    if isinstance(node, ast.Call):
        name = _dotted(node.func)
        return name in {"request.get_json"} or (
            name.startswith(("request.args.", "request.form.", "request.values."))
            and name.endswith(".get"))
    return False


def _is_sql_sanitizer(node: ast.Call) -> bool:
    return _dotted(node.func).rsplit(".", 1)[-1] in {"int", "float", "Decimal"}


def _sql_query(node: ast.Call) -> ast.AST | None:
    if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executescript"} and node.args:
        return node.args[0]
    return None


def _callee(info: FunctionInfo, node: ast.Call, env: dict[str, set[int]]) -> tuple[str, str] | None:
    receiver = node.func if isinstance(node.func, ast.Name) else node.func.value if isinstance(node.func, ast.Attribute) else None
    if isinstance(receiver, ast.Name) and receiver.id in env:
        # Parameters and assignments shadow imported/global callable bindings,
        # even when the replacement itself carries no request data.
        return None
    if isinstance(node.func, ast.Name):
        if node.func.id in info.local_names:
            return info.local_names[node.func.id]
        return info.imported_names.get(node.func.id)
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        file = info.imported_modules.get(node.func.value.id)
        if file:
            return file, node.func.attr
    return None


def _evaluate(info: FunctionInfo, node: ast.AST, env: dict[str, set[int]],
              summaries: dict[tuple[str, str], list[Summary]], events: list[Event]) -> set[int]:
    if _is_request_source(node):
        return {REQUEST}
    if isinstance(node, ast.Name):
        return set(env.get(node.id, set()))
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Call):
        if _is_sql_sanitizer(node):
            return set()
        query = _sql_query(node)
        if query is not None:
            origins = _evaluate(info, query, env, summaries, events)
            if origins:
                events.append(Event(frozenset(origins), info.file, node.lineno,
                                    (f"{info.file}:{node.lineno} SQL execute",), info.file, node.lineno))
            return set()
        args = [_evaluate(info, arg, env, summaries, events) for arg in node.args]
        kwargs = {keyword.arg: _evaluate(info, keyword.value, env, summaries, events) for keyword in node.keywords}
        target = _callee(info, node, env)
        if target:
            for summary in summaries.get(target, []):
                origins = (args[summary.parameter_index] if summary.positional_allowed and summary.parameter_index < len(args)
                           else kwargs.get(summary.parameter_name, set()) if summary.keyword_allowed else set())
                if origins:
                    call = f"{info.file}:{node.lineno} {target[1]}()"
                    events.append(Event(frozenset(origins), summary.sink_file, summary.sink_line,
                                        (call, *summary.trace), info.file, node.lineno))
        origins = set().union(*args) if args else set()
        for value in kwargs.values():
            origins |= value
        return origins
    children: list[ast.AST] = []
    if isinstance(node, ast.Attribute):
        children = [node.value]
    elif isinstance(node, ast.Subscript):
        children = [node.value, node.slice]
    elif isinstance(node, (ast.BinOp, ast.BoolOp, ast.Compare)):
        children = list(node.values) if isinstance(node, ast.BoolOp) else [node.left, node.right] if isinstance(node, ast.BinOp) else [node.left, *node.comparators]
    elif isinstance(node, ast.JoinedStr):
        children = list(node.values)
    elif isinstance(node, ast.FormattedValue):
        children = [node.value]
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        children = list(node.elts)
    elif isinstance(node, ast.Dict):
        children = [*[key for key in node.keys if key is not None], *node.values]
    elif isinstance(node, ast.IfExp):
        children = [node.body, node.orelse]
    elif isinstance(node, ast.Await):
        children = [node.value]
    if not children:
        return set()
    result_origins: set[int] = set()
    for child in children:
        if child is not None:
            result_origins |= _evaluate(info, child, env, summaries, events)
    return result_origins


def _statements(info: FunctionInfo, statements: list[ast.stmt], env: dict[str, set[int]],
                summaries: dict[tuple[str, str], list[Summary]], events: list[Event]) -> None:
    for statement in statements:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            if statement.value is None:
                continue
            value = _evaluate(info, statement.value, env, summaries, events)
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    env[target.id] = set(value)
        elif isinstance(statement, ast.Expr):
            _evaluate(info, statement.value, env, summaries, events)
        elif isinstance(statement, ast.Return):
            if statement.value:
                _evaluate(info, statement.value, env, summaries, events)
        elif isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            if isinstance(statement, (ast.If, ast.While)):
                _evaluate(info, statement.test, env, summaries, events)
            else:
                _evaluate(info, statement.iter, env, summaries, events)
            before = {name: set(value) for name, value in env.items()}
            body_env = {name: set(value) for name, value in before.items()}
            else_env = {name: set(value) for name, value in before.items()}
            _statements(info, statement.body, body_env, summaries, events)
            _statements(info, statement.orelse, else_env, summaries, events)
            branches = [body_env, else_env] if isinstance(statement, ast.If) else [before, body_env, else_env]
            env.clear()
            for name in set().union(*(branch.keys() for branch in branches)):
                env[name] = set().union(*(branch.get(name, set()) for branch in branches))
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                _evaluate(info, item.context_expr, env, summaries, events)
            _statements(info, statement.body, env, summaries, events)
        elif isinstance(statement, ast.Try):
            _statements(info, statement.body, env, summaries, events)
            for handler in statement.handlers:
                _statements(info, handler.body, env, summaries, events)
            _statements(info, statement.orelse, env, summaries, events)
            _statements(info, statement.finalbody, env, summaries, events)


def _events(info: FunctionInfo, summaries: dict[tuple[str, str], list[Summary]],
            parameters: bool) -> list[Event]:
    env = {name: {index} if parameters else set() for index, name in enumerate(info.parameters)}
    events: list[Event] = []
    _statements(info, info.node.body, env, summaries, events)
    return events


def find_summary_findings(sources: dict[str, str], deadline: float,
                          trees: dict[str, ast.Module] | None = None) -> list[JsonDict]:
    python_sources = {file: source for file, source in sources.items() if file.endswith(".py")}
    module_files = {_module_name(file): file for file in python_sources}
    functions = [info for file, source in python_sources.items()
                 for info in _function_info(file, source, module_files,
                                            trees.get(file) if trees is not None else None)]
    summaries: dict[tuple[str, str], list[Summary]] = {}
    known: set[tuple[str, str, int, str, int]] = set()
    for _ in range(8):
        if time.monotonic() >= deadline:
            raise TimeoutError("Python summary analysis exceeded the shared scan deadline")
        added = 0
        for info in functions:
            for event in _events(info, summaries, parameters=True):
                for origin in event.origins:
                    if origin < 0 or origin >= len(info.parameters):
                        continue
                    identity = (info.file, info.node.name, origin, event.sink_file, event.sink_line)
                    if identity in known:
                        continue
                    known.add(identity)
                    summaries.setdefault(info.key, []).append(Summary(
                        info.file, info.node.name, origin, event.sink_file, event.sink_line, event.trace,
                        info.parameters[origin], origin < len(info.node.args.posonlyargs) + len(info.node.args.args),
                        origin >= len(info.node.args.posonlyargs)))
                    added += 1
        if not added:
            break
    findings: dict[tuple[str, str, int], JsonDict] = {}
    for info in functions:
        if time.monotonic() >= deadline:
            raise TimeoutError("Python summary analysis exceeded the shared scan deadline")
        for event in _events(info, summaries, parameters=False):
            if REQUEST not in event.origins:
                continue
            # A shared imported sink can serve several independent HTTP routes.
            # Anchor cross-file findings at each request call, retaining every sink
            # as supporting evidence rather than merging callers at the helper.
            cross_file = event.call_file != event.sink_file
            file = event.call_file if cross_file else event.sink_file
            line = event.call_line if cross_file else event.sink_line
            key = ("sql_injection", file, line)
            finding = findings.setdefault(key, {
                "rule_id": "policy-guard.python.summary.sql_injection",
                "file": file, "line": line, "language": "python",
                "vuln_type": "sql_injection",
                "message": "请求数据经项目内函数摘要流入 SQL 执行点；请核对调用链并采用参数化查询。",
                "severity": "high", "confidence": "medium", "status": "candidate",
                "detection_source": "python-ast-summary", "cwe": "CWE-89",
                "excerpt": python_sources[file].splitlines()[line - 1][:300],
                "summary_trace": [], "related_locations": [],
                "location_role": "request_call" if cross_file else "sql_sink",
                "summary_call_file": event.call_file,
                "summary_call_line": event.call_line,
            })
            if cross_file:
                sink = {"file": event.sink_file, "line": event.sink_line, "role": "sql_sink"}
                if sink not in finding["related_locations"]:
                    finding["related_locations"].append(sink)
            for step in event.trace:
                if step not in finding["summary_trace"]:
                    finding["summary_trace"].append(step)
    return list(findings.values())
