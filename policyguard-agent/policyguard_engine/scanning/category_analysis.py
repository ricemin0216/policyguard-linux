"""Bounded, additive category semantics for reviewed source constructs."""

from __future__ import annotations

import ast
import re
import time
from pathlib import Path

from policyguard_engine.type_aliases import JsonDict

CWES = {
    "use_after_free": "CWE-416", "integer_overflow": "CWE-190",
    "unauthorized_access": "CWE-862", "idor": "CWE-639",
    "session_fixation": "CWE-384", "sensitive_data_exposure": "CWE-532",
    "weak_randomness": "CWE-338", "deserialization": "CWE-502",
    "postmessage_origin": "CWE-346", "insecure_tls": "CWE-295",
    "business_logic": "CWE-840", "race_condition": "CWE-367", "redos": "CWE-1333",
}
MESSAGES = {
    "use_after_free": "堆对象释放后仍被读取或写入；请核对对象生命周期并在释放前完成访问。",
    "integer_overflow": "尺寸或计数相关的整数运算未拒绝溢出；请使用精确运算或显式范围检查。",
    "unauthorized_access": "管理路由中的敏感变更缺少可识别的认证或角色装饰器。",
    "idor": "对象变更直接使用请求选择的租户范围；请改用已认证主体并核对资源归属。",
    "session_fixation": "认证状态建立前未轮换会话标识；请先重新生成会话。",
    "sensitive_data_exposure": "密码、令牌或密钥变量被写入日志；请移除值或使用固定脱敏标记。",
    "weak_randomness": "安全令牌或重置码使用非密码学随机源；请使用系统密码学随机 API。",
    "deserialization": "请求数据进入可构造对象的反序列化器；请使用数据-only 格式和安全解析器。",
    "postmessage_origin": "跨窗口消息数据在精确 origin 检查前被使用。",
    "insecure_tls": "HTTPS 客户端显式关闭证书校验；请保持证书和主机名验证。",
    "business_logic": "资金或额度变更使用未受业务状态约束的请求金额。",
    "race_condition": "文件检查与后续修改分离，存在非原子检查-执行序列。",
    "redos": "请求控制的正则表达式进入编译或匹配操作，复杂度不受信。",
}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _contains_request(node: ast.AST) -> bool:
    return any(_dotted(item).startswith("request") for item in ast.walk(node)
               if isinstance(item, (ast.Name, ast.Attribute)))


def _finding(file: str, line: int, language: str, kind: str, source: str) -> JsonDict:
    return {
        "rule_id": f"policy-guard.{language}.category.{kind}", "file": file, "line": line,
        "language": language, "vuln_type": kind, "message": MESSAGES[kind],
        "severity": "high" if kind in {"use_after_free", "deserialization", "unauthorized_access", "idor"} else "medium",
        "confidence": "medium", "status": "candidate", "detection_source": "bounded-category-semantics",
        "cwe": CWES[kind], "excerpt": source.splitlines()[line - 1][:300],
        "summary_call_file": file, "summary_call_line": line,
    }


def _request_names(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and _contains_request(node.value):
            targets: list[ast.expr] = list(node.targets)
        elif isinstance(node, ast.AnnAssign) and node.value is not None and _contains_request(node.value):
            targets = [node.target]
        else:
            continue
        names.update(target.id for target in targets if isinstance(target, ast.Name))
    return names


def _validated_names(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    validated: set[str] = set()
    for node in ast.walk(function):
        if not isinstance(node, ast.If):
            continue
        if not any(isinstance(statement, ast.Raise) for statement in ast.walk(node)):
            continue
        comparisons = [item for item in ast.walk(node.test) if isinstance(item, ast.Compare)]
        for comparison in comparisons:
            validated.update(item.id for item in ast.walk(comparison) if isinstance(item, ast.Name))
    return validated


def _route_path(decorator: ast.AST) -> str:
    if not isinstance(decorator, ast.Call) or not decorator.args:
        return ""
    name = _dotted(decorator.func)
    if not name.startswith("app.") and not name.startswith("router."):
        return ""
    return decorator.args[0].value if isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str) else ""


_PYTHON_ADMIN_CALLS = {"delete_user", "reset_password", "grant_role", "revoke_session", "remove_user", "update_role"}
_PYTHON_LOG_METHODS = {"debug", "info", "warning", "error", "critical", "exception", "log"}
_PYTHON_REGEX_METHODS = {"compile", "search", "match", "fullmatch", "sub", "subn", "findall", "finditer"}
_PYTHON_MONEY_CALLS = {"refund", "credit", "debit", "payout", "withdraw", "transfer"}
_PYTHON_SENSITIVE_LOG = re.compile(r"password|passwd|token|secret|api_?key|credential", re.I)


def _python_findings(file: str, source: str, tree: ast.AST | None = None) -> list[JsonDict]:
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            return []
    findings: list[JsonDict] = []
    functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for function in functions:
        request_names: set[str] | None = None
        validated_names: set[str] | None = None
        decorators = [_dotted(item.func if isinstance(item, ast.Call) else item) for item in function.decorator_list]
        authenticated = any(any(marker in name for marker in (
            "login_required", "require_role", "require_auth", "permission_required", "jwt_required", "auth_required"
        )) for name in decorators)
        admin_route = any(_route_path(item).startswith("/admin/") for item in function.decorator_list)
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            name = _dotted(node.func)
            leaf = name.rsplit(".", 1)[-1]
            if admin_route and not authenticated and leaf in _PYTHON_ADMIN_CALLS:
                findings.append(_finding(file, node.lineno, "python", "unauthorized_access", source))
            if name.split(".", 1)[0] in {"logging", "logger"} and leaf in _PYTHON_LOG_METHODS:
                sensitive = any(_PYTHON_SENSITIVE_LOG.search(item.id)
                                for argument in node.args for item in ast.walk(argument) if isinstance(item, ast.Name))
                if sensitive:
                    findings.append(_finding(file, node.lineno, "python", "sensitive_data_exposure", source))
            if name.startswith(("requests.", "httpx.")) and any(
                    keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False
                    for keyword in node.keywords):
                findings.append(_finding(file, node.lineno, "python", "insecure_tls", source))
            if name in {"pickle.load", "pickle.loads"}:
                if request_names is None:
                    request_names = _request_names(function)
                if any(_contains_request(argument) or (isinstance(argument, ast.Name) and argument.id in request_names)
                       for argument in node.args):
                    findings.append(_finding(file, node.lineno, "python", "deserialization", source))
            if name.startswith("re.") and leaf in _PYTHON_REGEX_METHODS and node.args:
                first = node.args[0]
                uses_request = _contains_request(first)
                if not uses_request and isinstance(first, ast.Name):
                    if request_names is None:
                        request_names = _request_names(function)
                    uses_request = first.id in request_names
                if uses_request:
                    findings.append(_finding(file, node.lineno, "python", "redos", source))
            if leaf in _PYTHON_MONEY_CALLS:
                if request_names is None:
                    request_names = _request_names(function)
                if any(_contains_request(argument) or (isinstance(argument, ast.Name) and argument.id in request_names)
                       for argument in node.args):
                    if validated_names is None:
                        validated_names = _validated_names(function)
                    variables = {item.id for argument in node.args for item in ast.walk(argument) if isinstance(item, ast.Name)}
                    if not variables & validated_names:
                        findings.append(_finding(file, node.lineno, "python", "business_logic", source))
    return findings


def _matching_brace(source: str, opening: int) -> int | None:
    depth = 0
    quote = ""
    escaped = False
    line_comment = False
    block_comment = False
    index = opening
    while index < len(source):
        char = source[index]
        pair = source[index:index + 2]
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if pair == "*/":
                block_comment = False
                index += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif pair == "//":
            line_comment = True
            index += 1
        elif pair == "/*":
            block_comment = True
            index += 1
        elif char in {'"', "'", "`"}:
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _blocks(source: str, pattern: str) -> list[tuple[str, int, int, str]]:
    blocks = []
    for match in re.finditer(pattern, source, re.M):
        opening = source.find("{", match.start(), match.end() + 1)
        if opening < 0:
            opening = source.find("{", match.end(), match.end() + 240)
        if opening < 0:
            continue
        closing = _matching_brace(source, opening)
        if closing is not None:
            blocks.append((match.group(1), opening, closing, source[opening + 1:closing]))
    return blocks


def _line(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _javascript_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    routes = _blocks(source, r"\bapp\.(?:post|get|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]")
    for route, opening, _, block in routes:
        if not re.search(r"login|sso|callback|auth", route, re.I):
            continue
        aliases = re.findall(r"\b(?:const|let|var)\s+(\w+)\s*=\s*req\.session\s*;", block)
        session_objects = "|".join(re.escape(name) for name in ["req.session", *aliases])
        for match in re.finditer(rf"(?:{session_objects})\.(?:userId|accountId|user|account)\s*=", block):
            if not re.search(r"\.regenerate\s*\(", block[:match.start()]):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "javascript", "session_fixation", source))
    functions = _blocks(source, r"\bfunction\s+(\w+)\s*\([^)]*\)\s*\{")
    for name, opening, _, block in functions:
        if not re.search(r"token|reset|session|secret|nonce|api_?key|password", name, re.I):
            continue
        for match in re.finditer(r"Math\.random\s*\(", block):
            findings.append(_finding(file, _line(source, opening + 1 + match.start()), "javascript", "weak_randomness", source))
    listeners = _blocks(source, r"window\.addEventListener\(\s*['\"]message['\"]\s*,\s*\(\s*(\w+)")
    for event, opening, _, block in listeners:
        origin_checks = list(re.finditer(rf"{re.escape(event)}\.origin\s*(?:===|!==|==|!=)", block))
        for match in re.finditer(rf"{re.escape(event)}\.data\b", block):
            if not any(check.start() < match.start() for check in origin_checks):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "javascript", "postmessage_origin", source))
    for match in re.finditer(r"rejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?", source):
        findings.append(_finding(file, _line(source, match.start()), "javascript", "insecure_tls", source))
    return findings


def _java_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    methods = _blocks(source, r"(?m)^\s*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?[\w<>\[\]]+\s+(\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w., ]+)?\{")
    for name, opening, _, block in methods:
        if re.search(r"size|count|capacity|length|total|buffer|packet", name, re.I) and "Integer.MAX_VALUE" not in block:
            arithmetic = r"(?:\breturn\s+[\w.]+\s*[+*]\s*[\w.]+\s*;|\b(?:[\w<>\[\]]+\s+)?\w+\s*=\s*[\w.]+\s*[+*]\s*[\w.]+\s*;)"
            for match in re.finditer(arithmetic, block):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "java", "integer_overflow", source))
        tenant_names = set(re.findall(r"\b(\w+)\s*=\s*request\.getParameter\(['\"]tenant['\"]\)", block))
        for match in re.finditer(r"^.*ForTenant.*$", block, re.M):
            line = match.group(0)
            request_tenant = "request.getParameter('tenant')" in line or 'request.getParameter("tenant")' in line
            bound_tenant = any(re.search(rf"\b{re.escape(tenant)}\b", line) for tenant in tenant_names)
            if (request_tenant or bound_tenant) and re.search(r"\.(?:update|delete|archive|share|remove|create|save)\w*ForTenant\s*\(", line):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "java", "idor", source))
        checks = list(re.finditer(r"Files\.(?:exists|notExists|isRegularFile)\s*\(\s*(\w+)\s*\)", block))
        for match in re.finditer(r"Files\.(?:write|move|delete)\s*\([^;]+;", block):
            operation = match.group(0)
            if "CREATE_NEW" in operation or "ATOMIC_MOVE" in operation:
                continue
            if any(check.start() < match.start() and re.search(rf"\b{re.escape(check.group(1))}\b", operation) for check in checks):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "java", "race_condition", source))
    return findings


def _go_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    for index, line in enumerate(source.splitlines(), 1):
        if line.strip().startswith("//"):
            continue
        if re.search(r"\bInsecureSkipVerify\s*:\s*true\b|\.\s*InsecureSkipVerify\s*=\s*true\b", line):
            findings.append(_finding(file, index, "go", "insecure_tls", source))
    return findings


def _php_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    for index, line in enumerate(source.splitlines(), 1):
        if re.search(r"\bunserialize\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b", line, re.I):
            findings.append(_finding(file, index, "php", "deserialization", source))
        if re.search(r"CURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)\s*(?:,|=>)\s*(?:false|0)\b", line, re.I):
            findings.append(_finding(file, index, "php", "insecure_tls", source))
    functions = _blocks(source, r"\bfunction\s+(\w+)\s*\([^)]*\)\s*\{")
    for name, opening, _, block in functions:
        if not re.search(r"token|reset|session|secret|nonce|api_?key|password", name, re.I):
            continue
        for match in re.finditer(r"\b(?:mt_)?rand\s*\(", block, re.I):
            findings.append(_finding(file, _line(source, opening + 1 + match.start()), "php", "weak_randomness", source))
    return findings


def _c_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    functions = _blocks(source, r"(?m)^\s*(?:static\s+)?[A-Za-z_]\w*\s*\*?\s*(\w+)\s*\([^;{}]*\)\s*\{")
    for _, opening, _, block in functions:
        freed: dict[str, int] = {}
        for match in re.finditer(r"^.*$", block, re.M):
            line = match.group(0)
            assigned = re.search(r"\b(\w+)\s*=\s*(?:malloc|calloc|realloc)\s*\(", line)
            if assigned:
                freed.pop(assigned.group(1), None)
            release = re.search(r"\bfree\s*\(\s*(\w+)\s*\)", line)
            if release:
                freed[release.group(1)] = match.start()
                continue
            for variable in freed:
                copied = re.search(rf"\b(?:strcpy|memcpy|memmove|sprintf|snprintf)\s*\(\s*{re.escape(variable)}\b", line)
                indexed = re.search(rf"\b{re.escape(variable)}\s*\[", line)
                dereferenced = re.search(rf"\*\s*{re.escape(variable)}\s*=", line)
                if copied or indexed or dereferenced:
                    findings.append(_finding(file, _line(source, opening + 1 + match.start()), "c", "use_after_free", source))
    return findings


def find_category_findings(sources: dict[str, str], deadline: float,
                           trees: dict[str, ast.Module] | None = None) -> list[JsonDict]:
    findings: dict[tuple[str, str, int], JsonDict] = {}
    analyzers = {"python": _python_findings, "javascript": _javascript_findings,
                 "typescript": _javascript_findings, "java": _java_findings, "c": _c_findings,
                 "go": _go_findings, "php": _php_findings}
    for file, source in sorted(sources.items()):
        if time.monotonic() > deadline:
            raise TimeoutError
        language = {".py": "python", ".js": "javascript", ".jsx": "javascript",
                    ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".c": "c",
                    ".go": "go", ".php": "php", ".phtml": "php"}.get(Path(file).suffix.lower())
        if language is None:
            continue
        analyzer = analyzers.get(language)
        if not analyzer:
            continue
        if language == "python":
            found = _python_findings(file, source, trees.get(file) if trees is not None else None)
        else:
            found = analyzer(file, source)
        for finding in found:
            findings.setdefault((str(finding["vuln_type"]), file, int(finding["line"])), finding)
    return list(findings.values())
