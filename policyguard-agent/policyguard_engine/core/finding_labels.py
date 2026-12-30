"""Chinese labels for package readers; machine-facing identifiers remain stable."""

from policyguard_engine.type_aliases import JsonDict

VULNERABILITY_NAMES = {
    'sql_injection': 'SQL注入', 'xss': '跨站脚本', 'rce': '远程代码执行',
    'ssrf': '服务端请求伪造', 'path_traversal': '路径遍历', 'file_upload': '任意文件上传',
    'csrf': '跨站请求伪造', 'idor': '越权访问', 'xxe': 'XML外部实体注入',
    'ssti': '服务端模板注入', 'nosql_injection': 'NoSQL注入', 'ldap_injection': 'LDAP注入',
    'xpath_injection': 'XPath注入', 'crlf_injection': '回车换行注入',
    'open_redirect': '开放重定向', 'clickjacking': '点击劫持', 'deserialization': '不安全反序列化',
    'prototype_pollution': '原型链污染', 'unauthorized_access': '未授权访问',
    'uninitialized_memory': '未初始化内存使用', 'use_after_free': '释放后使用',
    'buffer_overflow': '缓冲区溢出',
    'integer_overflow': '整数溢出', 'session_fixation': '会话固定',
    'sensitive_data_exposure': '敏感信息泄露', 'weak_randomness': '弱随机数',
    'postmessage_origin': 'postMessage来源校验缺失', 'insecure_tls': '不安全TLS配置',
    'business_logic': '业务逻辑漏洞', 'race_condition': '竞态条件',
    'redos': '正则表达式拒绝服务',
    'weak_authentication': '弱认证与会话校验', 'weak_crypto': '弱密码学算法',
    'resource_exhaustion': '资源耗尽与异常恢复',
}
SEVERITY_NAMES = {
    'critical': '严重', '严重': '严重', '致命': '严重', '危急': '严重',
    'high': '高危', '高危': '高危', '高': '高危',
    'medium': '中危', '中危': '中危', '中': '中危',
    'low': '低危', '低危': '低危', '低': '低危',
    'info': '提示', 'informational': '提示', '提示': '提示',
}


def severity_name(value: object) -> str:
    return SEVERITY_NAMES.get(str(value or '').strip().lower(), '未评级')


def finding_information(item: JsonDict) -> JsonDict:
    finding = item.get('finding') or {}
    policy = item.get('policy') or {}
    kind = policy.get('vuln_type') or finding.get('vuln_type')
    severity = finding.get('severity') or (finding.get('vuln') or {}).get('severity')
    return {'缺陷编号': item.get('finding_id', ''), '文件': finding.get('file', ''),
            '行号': finding.get('line'), '漏洞类型': VULNERABILITY_NAMES.get(str(kind or ''), '未分类'),
            '漏洞严重等级': severity_name(severity)}


def information_lines(result: JsonDict) -> list[str]:
    return [f"- 代码漏洞类型：{info['漏洞类型']}；漏洞严重等级：{info['漏洞严重等级']}；位置：{info['文件']}:{info['行号']}"
            for info in map(finding_information, result.get('policies', []))]
