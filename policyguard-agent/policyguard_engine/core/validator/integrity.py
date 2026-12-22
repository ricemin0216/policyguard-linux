"""策略完整性检查：必填字段 / 语法 / 复现条件覆盖度 / TTL"""

import ipaddress
import re
from urllib.parse import urlparse

from policyguard_engine.core.http_body import form_parameters
from policyguard_engine.core.registry import STRATEGY_TYPES

from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.models.report import IntegrityIssue
from policyguard_engine.models.vuln import VulnRecord

KNOWN_OPS = {"eq", "ne", "regex", "contains", "cidr", "gt", "lt", "exists", "not_exists"}
KNOWN_ACTIONS = {"deny", "allow", "log", "sanitize"}
KNOWN_PRODUCTS = {"waf", "rasp", "api_gateway"}
FIELD_OPS = {
    "ip": {"eq", "ne", "cidr"},
    "uri": {"eq", "ne", "regex", "contains"},
    "method": {"eq", "ne", "regex"},
    "body": {"eq", "ne", "regex", "contains", "exists", "not_exists"},
    "rate": {"gt"},
    "hook": {"regex"},
}


def check_integrity(policy: Policy, vuln: VulnRecord | None = None) -> list[IntegrityIssue]:
    issues: list[IntegrityIssue] = []
    if not policy.rules:
        issues.append(IntegrityIssue(rule_id="<policy>", code="MISSING_FIELD",
                                     severity="error", message="策略没有任何规则"))
    if policy.ttl_hours <= 0:
        issues.append(IntegrityIssue(rule_id="<policy>", code="TTL_MISSING",
                                     severity="error", message="策略缺少有效期"))
    if vuln is not None and policy.target_host and policy.target_host.lower() != vuln.target.host.lower():
        issues.append(IntegrityIssue(rule_id="<policy>", code="COVERAGE_MISS",
                                     severity="error", message="策略目标主机与漏洞验证对象不一致"))
    path_covered = True
    if policy.target_path_pattern:
        try:
            re.compile(policy.target_path_pattern)
            if vuln is not None:
                path_covered = bool(re.search(policy.target_path_pattern, urlparse(vuln.poc.uri).path))
        except re.error:
            issues.append(IntegrityIssue(rule_id="<policy>", code="SYNTAX_ERROR",
                                         severity="error", message="策略路径范围正则无效"))
    elif vuln is not None and policy.target_path:
        path_covered = policy.target_path == urlparse(vuln.poc.uri).path
    if not path_covered:
        issues.append(IntegrityIssue(rule_id="<policy>", code="COVERAGE_MISS",
                                     severity="error", message="策略目标路径与漏洞复现路径不一致"))
    if vuln is not None and policy.target_method and policy.target_method.upper() != vuln.poc.method.upper():
        issues.append(IntegrityIssue(rule_id="<policy>", code="COVERAGE_MISS",
                                     severity="error", message="策略请求方法与漏洞复现条件不一致"))
    for rule in policy.rules:
        _check_rule_fields(rule, issues)
        if vuln is not None:
            _check_coverage(rule, vuln, issues)
    return issues


def _check_rule_fields(rule: PolicyRule, issues: list[IntegrityIssue]) -> None:
    if not rule.rule_id:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id or "<empty>", code="MISSING_FIELD",
                           severity="error", message="规则缺少 rule_id")
        )
    if rule.type not in STRATEGY_TYPES:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                           severity="error", message=f"未知策略类型: {rule.type}")
        )
    if not rule.conditions:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id, code="MISSING_FIELD",
                           severity="error", message="规则缺少匹配条件")
        )
    if rule.action not in KNOWN_ACTIONS:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id, code="MISSING_FIELD",
                           severity="error", message=f"未知动作: {rule.action}")
        )
    if rule.ttl_hours <= 0:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id, code="TTL_MISSING",
                           severity="error", message="临时策略缺少有效期（ttl_hours <= 0）")
        )
    if not rule.products or any(p not in KNOWN_PRODUCTS for p in rule.products):
        issues.append(IntegrityIssue(rule_id=rule.rule_id, code="MISSING_FIELD",
                                     severity="error", message="规则缺少有效的适用产品"))
    for cond in rule.conditions:
        allowed = FIELD_OPS.get(cond.field)
        if cond.field.startswith(("header:", "param:")) and cond.field.split(":", 1)[1]:
            allowed = {"eq", "ne", "regex", "contains", "exists", "not_exists"}
        if allowed is None or (cond.op in KNOWN_OPS and cond.op not in allowed):
            issues.append(IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                                         severity="error", message=f"未知字段或不适用的操作符: {cond.field}/{cond.op}"))
        if cond.op not in KNOWN_OPS:
            issues.append(
                IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                               severity="error", message=f"未知操作符: {cond.op}")
            )
            continue
        if cond.op not in {"exists", "not_exists"} and not cond.value:
            issues.append(
                IntegrityIssue(rule_id=rule.rule_id, code="MISSING_FIELD",
                               severity="error", message=f"条件 {cond.field} 缺少 value")
            )
        if cond.op == "regex" and cond.value:
            try:
                re.compile(cond.value)
            except re.error as exc:
                issues.append(
                    IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                                   severity="error", message=f"非法正则: {exc}")
                )
        if cond.op == "cidr" and cond.value:
            try:
                ipaddress.ip_network(cond.value, strict=False)
            except ValueError:
                issues.append(
                    IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                                   severity="error", message=f"非法 CIDR: {cond.value}")
                )
        if cond.field == "rate" and cond.op == "gt" and cond.value:
            parts = cond.value.split("/")
            if len(parts) != 2 or not all(x.isdecimal() and int(x) > 0 for x in parts):
                issues.append(IntegrityIssue(rule_id=rule.rule_id, code="SYNTAX_ERROR",
                                             severity="error", message="限速值须为正整数/正整数"))


def _check_coverage(rule: PolicyRule, vuln: VulnRecord, issues: list[IntegrityIssue]) -> None:
    """覆盖度：规则条件是否与复现条件（PoC）一致。deny/sanitize/log 要求条件命中 PoC，
    allow（白名单）要求 PoC 不满足条件（即攻击请求会被拒绝）。"""
    try:
        results = [_condition_holds(c, vuln) for c in rule.conditions]
    except re.error:
        # Syntax has already been reported by _check_rule_fields. Coverage is
        # indeterminate for an invalid pattern, not a reason to crash the API.
        return
    if any(r is None for r in results):
        return
    holds = all(results)
    covered = (not holds) if rule.action == "allow" else holds
    if not covered:
        issues.append(
            IntegrityIssue(rule_id=rule.rule_id, code="COVERAGE_MISS",
                           severity="error", message="规则条件未覆盖漏洞复现条件（PoC）")
        )


def _condition_holds(cond: Condition, vuln: VulnRecord) -> bool | None:
    field, op, value = cond.field, cond.op, cond.value
    if op not in {"exists", "not_exists"} and not value:
        return None
    text = value or ""
    poc = vuln.poc

    if field == "ip":
        ip = poc.client_ip
        if not ip:
            return None
        if op == "cidr":
            try:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(text, strict=False)
            except ValueError:
                return None
        if op == "eq":
            return ip == text
        if op == "ne":
            return ip != text
        return None

    if field == "uri":
        path = urlparse(poc.uri).path
        if op == "regex":
            return bool(re.search(text, poc.uri)) or bool(re.search(text, path))
        if op == "eq":
            return poc.uri == text or path == text
        if op == "ne":
            return text not in {poc.uri, path}
        if op == "contains":
            return text in poc.uri
        return None

    if field.startswith("param:"):
        name = field.split(":", 1)[1]
        val = poc.query.get(name)
        if val is None and poc.body:
            val = form_parameters(poc.body, poc.headers).get(name)
        if val is None:
            return op == "not_exists"
        if op in {"exists", "not_exists"}:
            return op == "exists"
        return _match_value(op, value, val)

    if field.startswith("header:"):
        name = field.split(":", 1)[1].lower()
        if op in {"exists", "not_exists"}:
            if op == "not_exists":
                return name not in {k.lower() for k in poc.headers}
            return name in {k.lower() for k in poc.headers}
        val = next((v for k, v in poc.headers.items() if k.lower() == name), None)
        if val is None:
            return False
        return _match_value(op, value, val)

    if field == "method":
        if op in {"eq", "ne"}:
            same = poc.method.upper() == (value or "").upper()
            return same if op == "eq" else not same
        if op == "regex":
            return bool(re.search(value or "", poc.method.upper()))
        return None

    if field == "body":
        if op in {"exists", "not_exists"}:
            return bool(poc.body is not None) if op == "exists" else poc.body is None
        if not poc.body:
            return None
        return _match_value(op, value, poc.body)

    if field == "hook":
        # RASP 检测点：攻击特征应能命中 PoC 的任一参数或请求体
        targets = list(poc.query.values())
        if poc.body:
            targets.append(poc.body)
            targets.extend(v for v in form_parameters(poc.body, poc.headers).values() if v)
        return any(bool(re.search(value or "", t)) for t in targets)

    return None  # rate 等结构性条件不参与 PoC 覆盖度判断


def _match_value(op: str, value: str | None, actual: str) -> bool | None:
    if op == "regex":
        return bool(re.search(value or "", actual))
    if op == "eq":
        return actual == value
    if op == "ne":
        return actual != value
    if op == "contains":
        return (value or "") in actual
    return None
