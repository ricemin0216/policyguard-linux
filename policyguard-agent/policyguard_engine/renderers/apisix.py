"""APISIX 路由插件配置建议渲染器。"""

from datetime import timedelta

from policyguard_engine.models.policy import Policy
from policyguard_engine.type_aliases import JsonDict

_NOTES = {
    "allowlist": "建议在该路由启用 key-auth/basic-auth 鉴权插件，仅放行携带有效凭据的请求",
    "param_validate": "网关无原生参数内容校验插件，建议由 WAF 承担或使用 serverless-pre-function 自定义",
    "header_validate": "可使用 serverless-pre-function 插件校验请求头存在性",
    "rasp_hook": "RASP 检测需由应用内 agent 实现，网关无法覆盖",
    "response_filter": "可配置 response-rewrite 插件对响应体做过滤，具体规则需结合 WAF",
}


def render(policy: Policy) -> JsonDict:
    plugins: dict[str, JsonDict] = {}
    notes: list[str] = []
    for rule in policy.rules:
        if "api_gateway" not in rule.products:
            continue
        if rule.type == "block_uri":
            for c in rule.conditions:
                if c.field == "uri" and c.op == "regex" and c.value:
                    entry = plugins.setdefault(
                        "uri-blocker", {"block_rules": [], "rejected_code": 403}
                    )
                    value = c.value
                    if value.endswith("$"):
                        value = value[:-1] + r"(?:\?.*)?$"
                    entry["block_rules"].append(value)
        elif rule.type == "block_ip":
            for c in rule.conditions:
                if c.field == "ip" and c.op == "cidr" and c.value:
                    entry = plugins.setdefault("ip-restriction", {"blacklist": []})
                    entry["blacklist"].append(c.value)
        elif rule.type == "rate_limit":
            for c in rule.conditions:
                if c.field == "rate" and c.op == "gt" and c.value and "/" in c.value:
                    count, _, window = c.value.partition("/")
                    if not (count.isdecimal() and window.isdecimal() and int(count) > 0 and int(window) > 0):
                        notes.append(f"{rule.rule_id}：限速值无效，无法生成 limit-count 配置")
                        continue
                    plugins["limit-count"] = {
                        "count": int(count),
                        "time_window": int(window),
                        "key_type": "var",
                        "key": "remote_addr",
                        "rejected_code": 429,
                    }
        elif rule.type == "allowlist":
            plugins["key-auth"] = {"header": "Authorization"}
            notes.append("key-auth 适用于 API Key 鉴权；需为合法调用方配置 Consumer 与有效凭据。若现有系统使用 Bearer/JWT，请改用兼容的鉴权插件")
        elif rule.type == "response_filter":
            if policy.vuln_type == "clickjacking":
                plugins["response-rewrite"] = {"headers": {"set": {
                    "Content-Security-Policy": "frame-ancestors 'none'",
                    "X-Frame-Options": "DENY",
                }}}
                notes.append("禁止嵌入会影响合法 iframe；若业务需要嵌入，应将 frame-ancestors 改为明确允许的来源")
            else:
                plugins["response-rewrite"] = {
                    "status_code": 503,
                    "body": "This resource is temporarily unavailable while a security issue is being fixed.",
                    "headers": {"set": {"Content-Type": "text/plain; charset=utf-8"}},
                }
                notes.append("响应替换会暂停目标资源，作为临时隔离方案；上下文转义仍须在应用中修复")
        else:
            reason = _NOTES.get(rule.type)
            if reason:
                notes.append(f"{rule.rule_id}（{rule.type}）：{reason}")
    return {
        "product": "apisix",
        "route": {**({"hosts": [policy.target_host]} if policy.target_host else {}),
                  **({"uri": "/*", "vars": [["uri", "~~", policy.target_path_pattern]]}
                     if policy.target_path_pattern else ({"uri": policy.target_path} if policy.target_path else {})),
                  **({"methods": [policy.target_method]} if policy.target_method else {})},
        "plugins": plugins,
        "expires_at_utc": (policy.generated_at + timedelta(hours=policy.ttl_hours)).isoformat(),
        "notes": notes + ["到期或修复后需撤除临时路由插件配置"],
    }
