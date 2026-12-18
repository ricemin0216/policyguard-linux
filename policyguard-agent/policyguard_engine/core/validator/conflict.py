"""策略冲突检查：矛盾(CONTRADICT) / 遮蔽(SHADOW) / 冗余(REDUNDANT)

仅在能够确定性判断时输出结论（保守策略），避免误报影响校验准确率。
"""

import ipaddress
import re

from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.models.report import ConflictIssue


def check_conflicts(policy: Policy, existing: list[PolicyRule] | None = None) -> list[ConflictIssue]:
    rules = list(policy.rules) + list(existing or [])
    issues: list[ConflictIssue] = []
    for i in range(len(rules)):
        for j in range(i + 1, len(rules)):
            a, b = rules[i], rules[j]
            if a.rule_id == b.rule_id:
                issues.append(
                    ConflictIssue(rule_a=a.rule_id, rule_b=b.rule_id, code="REDUNDANT",
                                  message="规则 ID 重复")
                )
                continue
            if a.stage != b.stage:
                continue
            rel = _rule_relation(a, b)
            if rel == "equivalent":
                if a.action != b.action:
                    issues.append(
                        ConflictIssue(rule_a=a.rule_id, rule_b=b.rule_id, code="CONTRADICT",
                                      message=f"相同条件但动作冲突（{a.action} vs {b.action}）")
                    )
                else:
                    issues.append(
                        ConflictIssue(rule_a=a.rule_id, rule_b=b.rule_id, code="REDUNDANT",
                                      message="条件与动作完全相同，规则冗余")
                    )
            elif rel in ("a_contains_b", "b_contains_a"):
                broader, narrower = (a, b) if rel == "a_contains_b" else (b, a)
                if a.action != b.action:
                    issues.append(
                        ConflictIssue(rule_a=broader.rule_id, rule_b=narrower.rule_id,
                                      code="SHADOW",
                                      message=f"宽规则 {broader.rule_id} 遮蔽窄规则 {narrower.rule_id}，"
                                              f"动作不同（{broader.action} vs {narrower.action}）")
                    )
                else:
                    issues.append(
                        ConflictIssue(rule_a=broader.rule_id, rule_b=narrower.rule_id,
                                      code="REDUNDANT",
                                      message=f"规则 {broader.rule_id} 覆盖 {narrower.rule_id} 的全部条件，冗余")
                    )
    return issues


def _rule_relation(a: PolicyRule, b: PolicyRule) -> str | None:
    """等价 / a包含b / b包含a / 无确定关系"""
    def unique(conditions: list[Condition]) -> list[Condition]:
        predicates = {(_field_key(c.field), c.op, c.value): c for c in conditions}
        return list(predicates.values())
    a_conditions, b_conditions = unique(a.conditions), unique(b.conditions)
    fields_a = {_field_key(c.field) for c in a_conditions}
    fields_b = {_field_key(c.field) for c in b_conditions}
    if len(fields_a) != len(a_conditions) or len(fields_b) != len(b_conditions):
        return None  # repeated fields require conjunction reasoning, not dict overwrite
    if not fields_a or not fields_b:
        return None
    if fields_a < fields_b:
        broader = {_field_key(c.field): c for c in a_conditions}
        narrower = {_field_key(c.field): c for c in b_conditions}
        if all(_condition_relation(c, narrower[field]) in ("equal", "a_contains_b")
               for field, c in broader.items()):
            return "a_contains_b"
        return None
    if fields_b < fields_a:
        broader = {_field_key(c.field): c for c in b_conditions}
        narrower = {_field_key(c.field): c for c in a_conditions}
        if all(_condition_relation(narrower[field], c) in ("equal", "b_contains_a")
               for field, c in broader.items()):
            return "b_contains_a"
        return None
    if fields_a != fields_b:
        return None
    b_map = {_field_key(c.field): c for c in b_conditions}
    relations: list[str] = []
    for ca in a_conditions:
        rel = _condition_relation(ca, b_map[_field_key(ca.field)])
        if rel is None:
            return None
        relations.append(rel)
    if all(r == "equal" for r in relations):
        return "equivalent"
    if all(r in ("equal", "a_contains_b") for r in relations) and "a_contains_b" in relations:
        return "a_contains_b"
    if all(r in ("equal", "b_contains_a") for r in relations) and "b_contains_a" in relations:
        return "b_contains_a"
    return None


def _field_key(field: str) -> str:
    return field.lower() if field.lower().startswith("header:") else field


def _condition_relation(c1: Condition, c2: Condition) -> str | None:
    if _field_key(c1.field) != _field_key(c2.field) or c1.op != c2.op:
        return None
    if c1.value == c2.value:
        return "equal"
    if c1.op == "regex":
        if _regex_contains(c1.value or "", c2.value or ""):
            return "a_contains_b"
        if _regex_contains(c2.value or "", c1.value or ""):
            return "b_contains_a"
        return None
    if c1.op == "cidr":
        if c1.value is None or c2.value is None:
            return None
        try:
            n1 = ipaddress.ip_network(c1.value, strict=False)
            n2 = ipaddress.ip_network(c2.value, strict=False)
        except ValueError:
            return None
        if n1.version != n2.version:
            return None
        if n1 == n2:
            return "equal"
        if isinstance(n1, ipaddress.IPv4Network) and isinstance(n2, ipaddress.IPv4Network):
            if n2.subnet_of(n1):
                return "a_contains_b"
            if n1.subnet_of(n2):
                return "b_contains_a"
            return None
        if isinstance(n1, ipaddress.IPv6Network) and isinstance(n2, ipaddress.IPv6Network):
            if n2.subnet_of(n1):
                return "a_contains_b"
            if n1.subnet_of(n2):
                return "b_contains_a"
            return None
        return None
    return None


def _regex_prefix(pattern: str) -> str | None:
    """提取形如 ^literal... 的正则的字面量前缀（保守近似）"""
    if not pattern.startswith("^"):
        return None
    body = pattern[1:]
    for i, ch in enumerate(body):
        if ch in ".*+?[](){}|^$\\":
            return body[:i] if i > 0 else None
    return None


_WILDCARD_REST = re.compile(
    r"\.\*\$?|/\.\*\$?|\(\.\*\)\?\$?|\(/\.\*\)\?\$?|\(\.\*\)\$?|\(/\.\*\)\$?"
)


def _regex_contains(outer: str, inner: str) -> bool:
    """保守判断 outer 的正则语言是否包含 inner（前缀近似）"""
    if outer == inner:
        return True
    prefix_outer = _regex_prefix(outer)
    prefix_inner = _regex_prefix(inner)
    if prefix_outer is None or prefix_inner is None:
        return False
    if not prefix_inner.startswith(prefix_outer):
        return False
    rest = outer[1 + len(prefix_outer):]
    if rest in {"(/.*)?$", "(/.*)?"}:
        # /api and descendants do not include /api2.
        if prefix_inner == prefix_outer:
            return inner[1 + len(prefix_inner):] == "$"
        return prefix_inner.startswith(prefix_outer + "/")
    if rest in {"(/.*)$", "(/.*)"}:
        return prefix_inner.startswith(prefix_outer + "/")
    return bool(_WILDCARD_REST.fullmatch(rest))
