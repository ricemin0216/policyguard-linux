"""从漏洞 PoC（复现条件）提取攻击特征"""

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from policyguard_engine.core.http_body import form_parameters

from policyguard_engine.models.vuln import VulnRecord

# 攻击特征模式：内置基线 + 外部语料库补充（secknowledge-skill / hack-skills payload 语料）
ATTACK_PATTERNS: dict[str, list[str]] = {
    "sql_injection": [
        r"(?i)(union\s+select|\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'--|sleep\s*\("
        r"|\border\s+by\s+\d+|extractvalue\s*\(|updatexml\s*\(|benchmark\s*\(|waitfor\s+delay"
        r"|\b0x[0-9a-f]{8,}\b)"
    ],
    "xss": [
        r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|alert\s*\(|expression\s*\(|vbscript:)"
    ],
    "rce": [
        r"(?i)(;\s*(cat|ls|id|whoami|curl|wget|ping)\b|\$\(|\|\s*(bash|sh)\b|&&\s*(cat|id)\b|`[^`]+`)",
        r"(?i)\$\{\s*jndi\s*:\s*[a-z][a-z0-9+.-]*\s*:",
    ],
    "ssrf": [
        r"(?i)(127\.0\.0\.1|169\.254\.169\.254|localhost|0\.0\.0\.0|metadata|\[::1\])"
    ],
    "path_traversal": [
        r"(\.\./|\.\.\\|%2e%2e|%252e)",
        r"(?i)([a-z]:\\(windows|winnt))",
    ],
    "file_upload": [
        r"(?i)(\.(php|jsp|jspx|asp|aspx|asa|cer|asmx|sh|war|phtml)\b|<%|<\?php|webshell)"
    ],
    "unauthorized_access": [
        r"(?i)(/admin|/internal|/actuator|/console|/manager|/swagger|/druid|/phpmyadmin|/debug)"
    ],
    "ssti": [
        r"\{\{[^}]*\}\}|\$\{[^}]*\}|#\{[^}]*\}|@\{[^}]*\}|\*\{[^}]*\}"
    ],
    "xxe": [
        r"(?i)(<!DOCTYPE\s+[^>]*\[|<!ENTITY|SYSTEM\s+[\"'][a-z]+:)"
    ],
    "deserialization": [
        r"(?i)\brO0AB"
    ],
    "nosql_injection": [
        r"\$(ne|gt|gte|lt|lte|eq|in|nin|where|regex|exists|or|and)\b"
    ],
    "crlf_injection": [
        r"\r\n|\n\r",
        r"(?i)%0d%0a|%0a%0d",
    ],
    "prototype_pollution": [
        r"__proto__",
        r"(?i)constructor\s*\.\s*prototype",
    ],
    "ldap_injection": [r"(?i)(\(\||\)\(|\*\)|\(\w+=\*\)|\|\()"],
    "xpath_injection": [r"(?i)(\bor\b|\bcount\s*\(|//|/\*|\]\s*\|)"],
    "open_redirect": [r"(?i)(https?://|//|%2f%2f|%252f%252f)"],
    "integer_overflow": [r"(?i)(2147483647|4294967295|0x7fffffff|-2147483648|integer\s*overflow)"],
    "session_fixation": [r"(?i)(jsessionid|phpsessid|sessionid)\s*="],
    "sensitive_data_exposure": [r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[=:]"],
    "insecure_tls": [r"(?i)(verify\s*=\s*false|insecureskipverify|rejectunauthorized\s*[:=]\s*false|curl\s+-k)"],
    "redos": [r"(?i)(\((?:\?:)?[^)\n]*[+*][^)\n]*\)[+*]|\[[^\]\n]+\][+*][+*])"],
    "weak_authentication": [r"(?i)(password\s*[=:]\s*(?:admin|123456|password|root)\b|username\s*=\s*admin\b|default\s+credentials?)"],
    "weak_crypto": [r"(?i)(\bmd5\b|\bsha-?1\b|\bdes\b|\brc4\b|\becb\b)"],
    "resource_exhaustion": [r"(?i)(sleep\s*\(\s*[1-9]\d{2,}\s*\)|\bwhile\s*\(\s*(?:true|1)\s*\)|\brepeat\s*\(\s*\d{5,}|\bzip\s*bomb\b)"],
}


@dataclass
class ExtractedFeatures:
    method: str
    host: str
    uri_path: str
    uri_pattern: str  # ^/escaped/path(/.*)?$
    client_ip: str | None
    payload_params: dict[str, str] = field(default_factory=dict)  # 参数名 -> 载荷正则
    attack_pattern: str | None = None  # 主攻击特征（供 RASP 检测点使用）
    header_names: list[str] = field(default_factory=list)


def _client_ip(vuln: VulnRecord) -> str | None:
    if vuln.poc.client_ip:
        return vuln.poc.client_ip.strip()
    forwarded = vuln.poc.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return None


def extract(vuln: VulnRecord) -> ExtractedFeatures:
    parsed = urlparse(vuln.poc.uri)
    uri_path = parsed.path or "/"
    uri_pattern = f"^{re.escape(uri_path)}(/.*)?$"

    values = dict(vuln.poc.query)
    if vuln.poc.body:
        values.update(form_parameters(vuln.poc.body, vuln.poc.headers))

    patterns = ATTACK_PATTERNS.get(vuln.vuln_type, [])
    payload_params: dict[str, str] = {}
    attack_pattern: str | None = None
    for name, value in values.items():
        for pat in patterns:
            if re.search(pat, value):
                payload_params[name] = pat
                if attack_pattern is None:
                    attack_pattern = pat
                break

    if attack_pattern is None and vuln.poc.body:
        for pat in patterns:
            if re.search(pat, vuln.poc.body):
                attack_pattern = pat
                break

    return ExtractedFeatures(
        method=vuln.poc.method.upper(),
        host=vuln.target.host,
        uri_path=uri_path,
        uri_pattern=uri_pattern,
        client_ip=_client_ip(vuln),
        payload_params=payload_params,
        attack_pattern=attack_pattern,
        header_names=[k.lower() for k in vuln.poc.headers],
    )
