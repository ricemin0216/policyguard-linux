"""Validate source locations before scanning an upload batch."""

import re
from shutil import copyfile
from tempfile import TemporaryDirectory
from pathlib import Path

from policyguard_engine.type_aliases import JsonDict


LOCATION = re.compile(
    r"(?P<file>[^\s|,:：，]+\.(?:py|java|js|jsx|ts|tsx|php|phtml|cpp|cc|cxx|hpp|hh|h|c|go|rs|cs))\s*"
    r"(?:[:：|,#，]|\s)\s*(?:第\s*)?(?:line|行号)?\s*[:：]?\s*"
    r"(?P<line>\d+)(?:\s*[-–]\s*(?P<end>\d+))?", re.IGNORECASE,
)


DESCRIPTION_ALIASES = {
    "SQL注入": "sql_injection", "sql_injection": "sql_injection",
    "远程命令执行": "rce", "远程代码执行": "rce", "命令执行": "rce", "代码执行": "rce", "rce": "rce",
    "跨站脚本": "xss", "xss": "xss", "服务端请求伪造": "ssrf", "服务器端请求伪造": "ssrf", "ssrf": "ssrf",
    "路径遍历": "path_traversal", "目录遍历": "path_traversal", "path_traversal": "path_traversal",
    "任意文件上传": "file_upload", "文件上传": "file_upload", "file_upload": "file_upload",
    "跨站请求伪造": "csrf", "csrf": "csrf", "越权访问": "idor", "idor": "idor",
    "XML外部实体": "xxe", "xxe": "xxe", "服务端模板注入": "ssti", "模板注入": "ssti", "ssti": "ssti",
    "NoSQL注入": "nosql_injection", "nosql_injection": "nosql_injection",
    "LDAP注入": "ldap_injection", "ldap_injection": "ldap_injection",
    "XPath注入": "xpath_injection", "xpath_injection": "xpath_injection",
    "CRLF注入": "crlf_injection", "响应头拆分": "crlf_injection", "crlf_injection": "crlf_injection",
    "开放重定向": "open_redirect", "open_redirect": "open_redirect",
    "点击劫持": "clickjacking", "clickjacking": "clickjacking",
    "反序列化": "deserialization", "deserialization": "deserialization",
    "原型链污染": "prototype_pollution", "prototype_pollution": "prototype_pollution",
    "未授权访问": "unauthorized_access", "unauthorized_access": "unauthorized_access",
    "整数溢出": "integer_overflow", "整数回绕": "integer_overflow", "integer_overflow": "integer_overflow",
    "缓冲区溢出": "buffer_overflow", "buffer_overflow": "buffer_overflow",
    "未初始化内存": "uninitialized_memory", "uninitialized_memory": "uninitialized_memory",
    "释放后使用": "use_after_free", "use_after_free": "use_after_free",
    "会话固定": "session_fixation", "session_fixation": "session_fixation",
    "敏感信息泄露": "sensitive_data_exposure", "敏感数据泄露": "sensitive_data_exposure",
    "日志泄露敏感信息": "sensitive_data_exposure", "sensitive_data_exposure": "sensitive_data_exposure",
    "弱随机数": "weak_randomness", "不安全的随机数": "weak_randomness", "weak_randomness": "weak_randomness",
    "消息来源校验缺失": "postmessage_origin", "postMessage来源校验缺失": "postmessage_origin",
    "postmessage_origin": "postmessage_origin",
    "不安全TLS配置": "insecure_tls", "TLS证书校验关闭": "insecure_tls", "insecure_tls": "insecure_tls",
    "业务逻辑漏洞": "business_logic", "业务逻辑": "business_logic", "business_logic": "business_logic",
    "竞态条件": "race_condition", "条件竞争": "race_condition", "race_condition": "race_condition",
    "正则表达式拒绝服务": "redos", "redos": "redos",
    "弱认证": "weak_authentication", "认证绕过": "weak_authentication", "弱口令": "weak_authentication",
    "硬编码凭据": "weak_authentication", "身份认证缺失": "weak_authentication",
    "弱认证与会话校验": "weak_authentication", "weak_authentication": "weak_authentication",
    "弱加密": "weak_crypto", "弱哈希": "weak_crypto", "弱密码学算法": "weak_crypto",
    "弱加密算法": "weak_crypto", "weak_crypto": "weak_crypto",
    "资源耗尽": "resource_exhaustion", "资源耗尽与异常恢复": "resource_exhaustion",
    "无限循环": "resource_exhaustion", "resource_exhaustion": "resource_exhaustion",
}

def _description_vuln_type(text: str) -> str | None:
    compact = re.sub(r"[\s_\-]+", "", text.casefold())
    for alias, kind in sorted(DESCRIPTION_ALIASES.items(), key=lambda item: len(item[0]), reverse=True):
        normalized = re.sub(r"[\s_\-]+", "", alias.casefold())
        if normalized.isascii() and normalized.isalnum():
            pattern = re.escape(alias.casefold()).replace("_", r"[\s_-]*")
            if re.search(rf"(?<![a-z0-9]){pattern}(?![a-z0-9])", text.casefold()):
                return kind
        elif normalized in compact:
            return kind
    return None


def validate_description(description: JsonDict, folder: Path) -> list[JsonDict]:
    sources = {p.relative_to(folder).as_posix(): p for p in folder.rglob("*") if p.is_file()}
    locations: list[JsonDict] = []
    errors: list[str] = []
    for number, text in enumerate(description["text"].splitlines(), 1):
        match = LOCATION.search(text)
        if not match:
            continue
        kind = _description_vuln_type(text)
        path = match["file"].replace("\\", "/").removeprefix("./")
        matches = [p for p in sources if p == path or p.endswith("/" + path)]
        start, end = int(match["line"]), int(match["end"] or match["line"])
        if not kind:
            errors.append(f"说明第 {number} 行的漏洞类型无法识别")
        elif len(matches) != 1:
            errors.append(f"说明第 {number} 行的路径不存在或不唯一：{path}")
        else:
            try:
                lines = sources[matches[0]].read_text(encoding="utf-8-sig").splitlines()
            except (OSError, UnicodeError):
                errors.append(f"说明第 {number} 行对应源码无法按 UTF-8 读取：{path}")
                continue
            if not 1 <= start <= end <= len(lines):
                errors.append(f"说明第 {number} 行的代码行号无效：{path}:{start}-{end}")
            else:
                locations.append({"file": matches[0], "line": start, "end_line": end, "vuln_type": kind})
    if errors:
        raise ValueError("；".join(errors))
    if not locations:
        raise ValueError("代码说明须提供有效的相对文件路径、漏洞类型及具体行号，例如 app.py:11 SQL注入")
    return locations


def unpack_batch(uploads: list[tuple[str, bytes | Path]], folder: Path) -> int:
    from policyguard_engine.core.code_workflow import MAX_UNPACKED, unpack_sources

    count = 0
    total = 0
    for filename, content in uploads:
        # Separate staging detects cross-upload collisions without overwriting a source.
        with TemporaryDirectory(prefix="source-member-") as temporary:
            stage = Path(temporary)
            count += unpack_sources(content, filename, stage)
            existing = {p.relative_to(folder).as_posix().casefold() for p in folder.rglob("*") if p.is_file()}
            for file in sorted(stage.rglob("*")):
                if not file.is_file():
                    continue
                relative = file.relative_to(stage)
                key = relative.as_posix().casefold()
                if key in existing:
                    raise ValueError(f"上传文件路径重复或大小写冲突：{relative.as_posix()}")
                total += file.stat().st_size
                if total > MAX_UNPACKED:
                    raise ValueError("本批上传文件解压总量超过允许大小")
                target = folder / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                copyfile(file, target)
                existing.add(key)
    return count
