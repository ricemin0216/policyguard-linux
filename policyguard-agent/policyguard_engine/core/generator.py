"""策略生成引擎：将漏洞特征实例化为厂商无关的策略 IR"""

import ipaddress
import re

from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.core.extractor import ATTACK_PATTERNS, ExtractedFeatures, extract
from policyguard_engine.core.registry import (
    DEFAULT_RATE_LIMIT,
    RASP_HOOK_MAP,
    STRATEGY_PRIORITY,
    VULN_STRATEGY_MAP,
)
from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.models.vuln import VulnRecord


def generate_policy(vuln: VulnRecord) -> Policy:
    feats = extract(vuln)
    strategy_types = VULN_STRATEGY_MAP.get(vuln.vuln_type) or VULN_STRATEGY_MAP["default"]
    rules: list[PolicyRule] = []
    for strategy in strategy_types:
        rules.extend(_build_rules(strategy, vuln, feats))
    return Policy(
        policy_id=f"POL-{vuln.vuln_id}",
        vuln_id=vuln.vuln_id,
        vuln_type=vuln.vuln_type,
        target_host=vuln.target.host,
        target_path=feats.uri_path,
        rules=rules,
    )


def _build_rules(
    strategy: str, vuln: VulnRecord, feats: ExtractedFeatures
) -> list[PolicyRule]:
    builders = {
        "block_ip": _rule_block_ip,
        "block_uri": _rule_block_uri,
        "param_validate": _rule_param_validate,
        "header_validate": _rule_header_validate,
        "rate_limit": _rule_rate_limit,
        "rasp_hook": _rule_rasp_hook,
        "response_filter": _rule_response_filter,
        "allowlist": _rule_allowlist,
    }
    builder = builders.get(strategy)
    if builder is None:
        return []
    base: JsonDict = dict(
        rule_id=f"{vuln.vuln_id}-{strategy}",
        type=strategy,
        priority=STRATEGY_PRIORITY.get(strategy, 100),
        ttl_hours=72,
    )
    result = builder(vuln, feats, base)
    if result is None:
        return []
    return result if isinstance(result, list) else [result]


def _rule_block_ip(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule | None:
    if not feats.client_ip:
        return None
    try:
        cidr = str(ipaddress.ip_network(feats.client_ip, strict=False))
    except ValueError:
        cidr = feats.client_ip  # retain the input so the validator reports it
    return PolicyRule(
        **base,
        conditions=[Condition(field="ip", op="cidr", value=cidr)],
        action="deny",
        products=["waf", "api_gateway"],
        note="临时封禁验证源 IP，阻断攻击者重试",
    )


def _rule_block_uri(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule | None:
    if feats.uri_path == "/" and feats.payload_params:
        return None
    return PolicyRule(
        **base,
        conditions=[Condition(field="uri", op="regex", value=feats.uri_pattern)],
        action="deny",
        products=["waf", "api_gateway"],
        note="临时阻断漏洞所在 URI，待修复后放开",
    )


def _rule_param_validate(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> list[PolicyRule]:
    rules: list[PolicyRule] = []
    for seq, (param, pattern) in enumerate(feats.payload_params.items(), 1):
        rules.append(
            PolicyRule(
                **{**base, "rule_id": f"{vuln.vuln_id}-param_validate-{seq}"},
                conditions=[Condition(field=f"param:{param}", op="regex", value=pattern)],
                action="deny",
                products=["waf"],
                note=f"参数 {param} 命中攻击特征即拒绝",
            )
        )
    if not rules and feats.attack_pattern and vuln.poc.body:
        rules.append(PolicyRule(
            **base,
            conditions=[Condition(field="body", op="regex", value=feats.attack_pattern)],
            action="deny", products=["waf"],
            note="请求体命中复现载荷特征即拒绝；需要启用请求体读取",
        ))
    return rules


def _rule_header_validate(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule | list[PolicyRule] | None:
    attack_headers: list[PolicyRule] = []
    for name, value in vuln.poc.headers.items():
        pattern = next((p for p in ATTACK_PATTERNS.get(vuln.vuln_type, [])
                        if re.search(p, value)), None)
        if pattern:
            attack_headers.append(PolicyRule(
                **{**base, "rule_id": f"{base['rule_id']}-{len(attack_headers) + 1}"},
                conditions=[Condition(field=f"header:{name}", op="regex", value=pattern)],
                action="deny", products=["waf"], note=f"请求头 {name} 命中复现攻击特征即拒绝",
            ))
    if attack_headers:
        return attack_headers
    if vuln.vuln_type == "csrf":
        for name in ("Origin", "Referer"):
            actual = next((value for key, value in vuln.poc.headers.items()
                           if key.lower() == name.lower()), None)
            if actual and vuln.target.host.lower() not in actual.lower():
                return PolicyRule(
                    **base,
                    conditions=[Condition(field=f"header:{name}", op="regex",
                                          value=f"^{re.escape(actual)}$")],
                    action="deny", products=["waf", "api_gateway"],
                    note=f"临时拒绝来自复现请求中的跨站 {name}；最终应验证 CSRF Token 与同源策略",
                )
        if not any(k.lower() == "origin" for k in vuln.poc.headers):
            return PolicyRule(
                **base,
                conditions=[Condition(field="header:Origin", op="not_exists")],
                action="deny", products=["waf", "api_gateway"],
                note="临时拒绝缺失 Origin 的状态修改请求；部署前核对合法客户端",
            )
        return None
    # A missing-header guard only covers a PoC that actually lacks the header.
    # Emitting `exists + deny` for a present header inverted the recommendation.
    if "referer" in feats.header_names:
        return None
    return PolicyRule(
        **base,
        conditions=[Condition(field="header:referer", op="not_exists")],
        action="deny",
        products=["waf", "api_gateway"],
        note="临时拒绝缺失 Referer 的请求；部署前确认合法客户端是否发送该头",
    )


def _rule_rate_limit(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule:
    return PolicyRule(
        **base,
        conditions=[Condition(field="rate", op="gt", value=DEFAULT_RATE_LIMIT)],
        action="deny",
        products=["api_gateway", "waf"],
        note="单 IP 限速，抑制批量利用",
    )


def _rule_rasp_hook(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule | None:
    if not feats.attack_pattern:
        return None
    if vuln.vuln_type == "rce" and "jndi" in feats.attack_pattern.lower():
        return None
    hook = RASP_HOOK_MAP.get(vuln.vuln_type, "generic_check")
    return PolicyRule(
        **base,
        conditions=[Condition(field="hook", op="regex", value=feats.attack_pattern)],
        action="deny",
        products=["rasp"],
        stage="runtime",
        note=f"在应用内 {hook} 检测点启用临时检测",
    )


def _rule_response_filter(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule:
    note = ("在目标页面响应设置 Content-Security-Policy: frame-ancestors 'none'（或明确允许的来源）；"
            "可同时设置 X-Frame-Options: DENY") if vuln.vuln_type == "clickjacking" else \
           "临时将受影响资源的响应替换为纯文本维护页；会暂停该资源，修复时应在应用输出点进行上下文转义"
    return PolicyRule(
        **base,
        conditions=[Condition(field="uri", op="regex", value=feats.uri_pattern)],
        action="sanitize",
        products=["waf", "api_gateway"],
        stage="response",
        note=note,
    )


def _rule_allowlist(vuln: VulnRecord, feats: ExtractedFeatures, base: JsonDict) -> PolicyRule | None:
    if "authorization" in feats.header_names:
        return None
    return PolicyRule(
        **base,
        conditions=[Condition(field="header:Authorization", op="not_exists")],
        action="deny",
        products=["api_gateway"],
        note="在目标路由启用真实凭据校验；缺失 Authorization 的复现请求应被拒绝",
    )
