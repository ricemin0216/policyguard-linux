"""策略类型注册表：漏洞类型 -> 适用策略模板组合"""

STRATEGY_TYPES: dict[str, str] = {
    "block_ip": "IP 封禁",
    "block_uri": "URI 阻断",
    "param_validate": "参数校验",
    "header_validate": "请求头校验",
    "rate_limit": "速率限制",
    "rasp_hook": "RASP 检测点",
    "response_filter": "响应过滤",
    "allowlist": "访问白名单",
}

VULN_STRATEGY_MAP: dict[str, list[str]] = {
    "sql_injection": [
        "block_ip",
        "block_uri",
        "param_validate",
        "header_validate",
        "rate_limit",
        "rasp_hook",
    ],
    "xss": [
        "block_ip",
        "block_uri",
        "param_validate",
        "header_validate",
        "rasp_hook",
        "response_filter",
    ],
    "rce": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "ssrf": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "path_traversal": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
    ],
    "file_upload": [
        "block_ip",
        "block_uri",
        "param_validate",
        "header_validate",
        "rate_limit",
        "rasp_hook",
    ],
    "unauthorized_access": [
        "block_ip",
        "block_uri",
        "allowlist",
        "rate_limit",
    ],
    "ssti": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "xxe": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "deserialization": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "nosql_injection": [
        "block_ip",
        "block_uri",
        "param_validate",
        "header_validate",
        "rate_limit",
        "rasp_hook",
    ],
    "crlf_injection": [
        "block_ip",
        "block_uri",
        "param_validate",
        "header_validate",
        "rate_limit",
        "rasp_hook",
    ],
    "prototype_pollution": [
        "block_ip",
        "block_uri",
        "param_validate",
        "rasp_hook",
        "rate_limit",
    ],
    "ldap_injection": ["block_ip", "block_uri", "param_validate", "rate_limit"],
    "xpath_injection": ["block_ip", "block_uri", "param_validate", "rate_limit"],
    "open_redirect": ["block_ip", "block_uri", "param_validate", "rate_limit"],
    "csrf": ["block_ip", "block_uri", "header_validate", "rate_limit"],
    "idor": ["block_ip", "block_uri", "rate_limit"],
    "clickjacking": ["response_filter"],
    "default": [
        "block_ip",
        "block_uri",
        "rate_limit",
        "header_validate",
    ],
}

# 漏洞类型 -> 对应 RASP 产品的检测算法/hook 名称
RASP_HOOK_MAP: dict[str, str] = {
    "sql_injection": "sql_userinput",
    "xss": "xss_userinput",
    "rce": "command_exec",
    "ssrf": "ssrf_request",
    "path_traversal": "directory_traversal",
    "file_upload": "file_upload_check",
    "unauthorized_access": "unauthorized_access",
    "nosql_injection": "nosql_injection",
    "crlf_injection": "header_injection",
    "prototype_pollution": "prototype_pollution",
}

STRATEGY_PRIORITY: dict[str, int] = {
    "allowlist": 5,
    "block_ip": 10,
    "block_uri": 20,
    "param_validate": 30,
    "response_filter": 30,
    "header_validate": 35,
    "rasp_hook": 40,
    "rate_limit": 50,
}

DEFAULT_RATE_LIMIT = "60/60"  # 每 60 秒 60 次
