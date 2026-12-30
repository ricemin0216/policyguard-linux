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
    "weak_authentication": "CWE-287", "weak_crypto": "CWE-327",
    "resource_exhaustion": "CWE-400",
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
    "weak_authentication": "口令等认证凭据与硬编码字面量直接比较；请改用加盐哈希或恒定时间校验。",
    "weak_crypto": "使用已弱化的哈希或加密算法（MD5、SHA1、DES、RC4）；请改用 SHA-256 及以上或受尊重口令哈希。",
    "resource_exhaustion": "循环缺少退出条件或由请求控制循环次数；请限制循环边界并设置资源上限。",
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
            if name in {"hashlib.md5", "hashlib.sha1"} or (
                    name == "hashlib.new" and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str) and node.args[0].value.lower() in {"md5", "sha1"}):
                findings.append(_finding(file, node.lineno, "python", "weak_crypto", source))
        for node in ast.walk(function):
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and re.search(
                    r"password|passwd|passcode", node.left.id, re.I) and any(
                    isinstance(comparator, ast.Constant) and isinstance(comparator.value, str) and comparator.value
                    for comparator in node.comparators):
                findings.append(_finding(file, node.lineno, "python", "weak_authentication", source))
            if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and node.test.value is True:
                if not any(isinstance(item, (ast.Break, ast.Return, ast.Raise)) for item in ast.walk(node)):
                    findings.append(_finding(file, node.lineno, "python", "resource_exhaustion", source))
            if isinstance(node, ast.For) and isinstance(node.iter, ast.Call) and _dotted(node.iter.func) == "range" and node.iter.args:
                if request_names is None:
                    request_names = _request_names(function)
                if any(_contains_request(argument) or (isinstance(argument, ast.Name) and argument.id in request_names)
                       for argument in node.iter.args):
                    findings.append(_finding(file, node.lineno, "python", "resource_exhaustion", source))
        sensitive_function = bool(re.search(r"token|reset|session|secret|nonce|api_?key|password", function.name, re.I))
        checked: set[str] = set()
        calls = sorted((item for item in ast.walk(function) if isinstance(item, ast.Call)),
                       key=lambda item: (item.lineno, item.col_offset))
        for node in calls:
            name = _dotted(node.func)
            leaf = name.rsplit(".", 1)[-1]
            if sensitive_function and name.startswith("random.") and leaf in {
                    "random", "randint", "randrange", "choice", "choices", "getrandbits", "uniform", "shuffle", "sample"}:
                findings.append(_finding(file, node.lineno, "python", "weak_randomness", source))
            if name in {"os.path.exists", "os.path.isfile", "os.path.isdir"} and node.args:
                key = ast.unparse(node.args[0])
                if key:
                    checked.add(key)
                continue
            if not node.args or not checked:
                continue
            key = ast.unparse(node.args[0])
            if key not in checked:
                continue
            if name == "open":
                mode = node.args[1] if len(node.args) > 1 else next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "mode"), None)
                if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(ch in mode.value for ch in "wax+"):
                    findings.append(_finding(file, node.lineno, "python", "race_condition", source))
            elif name in {"os.remove", "os.unlink", "os.rename"}:
                findings.append(_finding(file, node.lineno, "python", "race_condition", source))
    return findings


_SOURCE_NOISE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`',
    re.S,
)
_LANGUAGE_BY_SUFFIX = {".py": "python", ".js": "javascript", ".jsx": "javascript",
                       ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".c": "c",
                       ".go": "go", ".php": "php", ".phtml": "php"}


def _mask_source(source: str) -> str:
    return _SOURCE_NOISE.sub(lambda match: " " * len(match.group(0)), source)


def _brace_pairs(source: str) -> dict[int, int]:
    masked = _mask_source(source)
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for match in re.finditer(r"[{}]", masked):
        index = match.start()
        if masked[index] == "{":
            stack.append(index)
        elif stack:
            pairs[stack.pop()] = index
    return pairs


def _blocks(source: str, pattern: str) -> list[tuple[str, int, int, str]]:
    pairs = _brace_pairs(source)
    blocks = []
    for match in re.finditer(pattern, source, re.M):
        opening = source.find("{", match.start(), match.end() + 1)
        if opening < 0:
            opening = source.find("{", match.end(), match.end() + 240)
        if opening < 0:
            continue
        closing = pairs.get(opening)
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
    for index, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        for match in re.finditer(r"(?:console\.(?:log|debug|info|warn|error|trace)|logger?\.(?:log|debug|info|warn|error|trace))\s*\(([^\n]*)", line):
            arguments = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", " ", match.group(1))
            if _PYTHON_SENSITIVE_LOG.search(arguments):
                findings.append(_finding(file, index, "javascript", "sensitive_data_exposure", source))
        if re.search(r"\b(?:new\s+)?RegExp\s*\([^;\n]*(?:\breq\b|\brequest\b)", line):
            findings.append(_finding(file, index, "javascript", "redos", source))
        if re.search(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]|\bcreateCipher(?:iv)?\s*\(\s*['\"](?:des|des3|rc4|bf)\b", line, re.I):
            findings.append(_finding(file, index, "javascript", "weak_crypto", source))
        if re.search(r"\b(?:password|passwd|pwd)\s*===?\s*['\"][^'\"]+['\"]|['\"][^'\"]+['\"]\s*===?\s*(?:password|passwd|pwd)\b", line):
            findings.append(_finding(file, index, "javascript", "weak_authentication", source))
        if re.search(r"\bfor\s*\([^;\n]*;[^;\n]*<\s*(?:parseInt\s*\(\s*)?(?:req|request)\.(?:query|body|params)\b", line):
            findings.append(_finding(file, index, "javascript", "resource_exhaustion", source))
    for _, opening, _, block in _blocks(source, r"(\bwhile\s*\(\s*(?:true|1)\s*\)|\bfor\s*\(\s*;\s*;\s*\))\s*\{"):
        if not re.search(r"\b(?:break|return|throw)\b", block):
            findings.append(_finding(file, _line(source, opening), "javascript", "resource_exhaustion", source))
    return findings


def _java_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    methods = _blocks(source, r"(?m)^\s*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?[\w<>\[\]]+\s+(\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w., ]+)?\{")
    for name, opening, _, block in methods:
        if re.search(r"size|count|capacity|length|total|buffer|packet", name, re.I) and "Integer.MAX_VALUE" not in block:
            arithmetic = (
                r"(?:\breturn\s+[A-Za-z_][\w.]*\s*[+*]\s*[A-Za-z_][\w.]*\s*;"
                r"|\b(?:[\w<>\[\]]+\s+)?\w+\s*=\s*[A-Za-z_][\w.]*\s*[+*]\s*[A-Za-z_][\w.]*\s*;)"
            )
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
        if re.search(r"token|reset|session|secret|nonce|api_?key|password", name, re.I):
            for match in re.finditer(r"\bnew\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(", block):
                findings.append(_finding(file, _line(source, opening + 1 + match.start()), "java", "weak_randomness", source))
    for index, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        for match in re.finditer(r"\b(?:System\.(?:out|err)\.print(?:ln|f)?|(?:log|logger|LOG|LOGGER)\.(?:trace|debug|info|warn|error|fatal))\s*\(([^;]*)", line):
            arguments = re.sub(r'"(?:\\.|[^"\\])*"', " ", match.group(1))
            if _PYTHON_SENSITIVE_LOG.search(arguments):
                findings.append(_finding(file, index, "java", "sensitive_data_exposure", source))
        if re.search(r"(?:Pattern\.compile\s*\([^;\n]*\b(?:request|req)\.getParameter\b|\.(?:matches|replaceAll|replaceFirst|split)\s*\(\s*\w*request\.getParameter\s*\()", line):
            findings.append(_finding(file, index, "java", "redos", source))
        if re.search(r"\bMessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"\s*\)|\bCipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC4|Blowfish)(?:/|\")", line, re.I):
            findings.append(_finding(file, index, "java", "weak_crypto", source))
        if re.search(r"\b(?:password|passwd)\s*\.\s*equals(?:IgnoreCase)?\s*\(\s*\"[^\"]+\"\s*\)", line):
            findings.append(_finding(file, index, "java", "weak_authentication", source))
    for _, opening, _, block in _blocks(source, r"(\bwhile\s*\(\s*(?:true|1)\s*\)|\bfor\s*\(\s*;\s*;\s*\))\s*\{"):
        if not re.search(r"\b(?:break|return|throw)\b", block):
            findings.append(_finding(file, _line(source, opening), "java", "resource_exhaustion", source))
    return findings


def _go_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    for index, line in enumerate(source.splitlines(), 1):
        if line.strip().startswith("//"):
            continue
        if re.search(r"\bInsecureSkipVerify\s*:\s*true\b|\.\s*InsecureSkipVerify\s*=\s*true\b", line):
            findings.append(_finding(file, index, "go", "insecure_tls", source))
        for match in re.finditer(r"\b(?:log|logger)\.(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Error|Errorf|Panic|Panicf|Warn|Warnf)\s*\(([^\n]*)", line):
            arguments = re.sub(r'"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`', " ", match.group(1))
            if _PYTHON_SENSITIVE_LOG.search(arguments):
                findings.append(_finding(file, index, "go", "sensitive_data_exposure", source))
        if re.search(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(", line):
            findings.append(_finding(file, index, "go", "weak_crypto", source))
        if re.search(r"\b(?:password|passwd)\s*==\s*\"[^\"]+\"", line):
            findings.append(_finding(file, index, "go", "weak_authentication", source))
    for _, opening, _, block in _blocks(source, r"(\bfor\s*)\s*\{"):
        if not re.search(r"\b(?:break|return)\b", block):
            findings.append(_finding(file, _line(source, opening), "go", "resource_exhaustion", source))
    return findings


def _php_findings(file: str, source: str) -> list[JsonDict]:
    findings: list[JsonDict] = []
    for index, line in enumerate(source.splitlines(), 1):
        if re.search(r"\bunserialize\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b", line, re.I):
            findings.append(_finding(file, index, "php", "deserialization", source))
        if re.search(r"CURLOPT_SSL_(?:VERIFYPEER|VERIFYHOST)\s*(?:,|=>)\s*(?:false|0)\b", line, re.I):
            findings.append(_finding(file, index, "php", "insecure_tls", source))
        for match in re.finditer(r"\berror_log\s*\(([^;]*)", line, re.I):
            arguments = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", " ", match.group(1))
            if re.search(r"\$(?:password|passwd|token|secret|api_?key|credential)\b", arguments, re.I):
                findings.append(_finding(file, index, "php", "sensitive_data_exposure", source))
        if re.search(r"\b(?:md5|sha1)\s*\(", line, re.I):
            findings.append(_finding(file, index, "php", "weak_crypto", source))
        if re.search(r"\$(?:password|passwd)\s*===?\s*['\"][^'\"]+['\"]", line, re.I):
            findings.append(_finding(file, index, "php", "weak_authentication", source))
    for _, opening, _, block in _blocks(source, r"(\bwhile\s*\(\s*(?:true|1)\s*\))\s*\{"):
        if not re.search(r"\b(?:break|return|exit|die)\b", block, re.I):
            findings.append(_finding(file, _line(source, opening), "php", "resource_exhaustion", source))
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
    for index, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        if re.search(r"\b(?:MD5|SHA1)_(?:Init|Update|Final)\s*\(|\b(?:EVP_md5|EVP_sha1)\s*\(", line):
            findings.append(_finding(file, index, "c", "weak_crypto", source))
        if re.search(r"\bstrcmp\s*\(\s*\w*(?:pass|pwd)\w*\s*,\s*\"[^\"]+\"\s*\)", line, re.I):
            findings.append(_finding(file, index, "c", "weak_authentication", source))
    for _, opening, _, block in _blocks(source, r"(\bwhile\s*\(\s*(?:1|true)\s*\)|\bfor\s*\(\s*;\s*;\s*\))\s*\{"):
        if not re.search(r"\b(?:break|return|goto)\b", block):
            findings.append(_finding(file, _line(source, opening), "c", "resource_exhaustion", source))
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
        language = _LANGUAGE_BY_SUFFIX.get(Path(file).suffix.lower())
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
