"""Canonical request scope shared by generation and HTTP renderers."""
import re

from policyguard_engine.models.policy import Condition, Policy
from policyguard_engine.type_aliases import JsonDict


def host_pattern(host: str) -> str:
    host = host.strip('[]')
    literal = r'\[' + re.escape(host) + r'\]' if ':' in host else re.escape(host)
    return '(?i)^' + literal + r'(?::[0-9]+)?$'


def authority(host: str, port: int | None = None) -> str:
    host = '[' + host.strip('[]') + ']' if ':' in host else host
    return host + (':' + str(port) if port is not None else '')


def scoped_conditions(conditions: list[Condition], pattern: str | None, method: str | None) -> list[Condition]:
    if not pattern:
        return list(conditions)
    scoped = [Condition(field='uri', op='regex', value=pattern)]
    if method:
        scoped.append(Condition(field='method', op='eq', value=method))
    return scoped + [condition for condition in conditions if condition.field not in {'uri', 'method'}]


def separate_covered_alternatives(policy: Policy) -> list[JsonDict]:
    """Keep validation strict; do not activate rules already covered on every product.

An unconditional route deny subsumes attack-specific denies inside that route.
Preserve these suggestions for review rather than mixing them into the active
configuration or suppressing the validator's redundancy diagnosis.
"""
    from policyguard_engine.core.validator.conflict import check_conflicts
    alternatives: list[JsonDict] = []
    while True:
        rules = {rule.rule_id: rule for rule in policy.rules}
        removable = next((issue for issue in check_conflicts(policy)
                          if issue.code == 'REDUNDANT' and issue.rule_a != issue.rule_b
                          and rules[issue.rule_a].type == 'block_uri'
                          and rules[issue.rule_a].action == rules[issue.rule_b].action
                          and set(rules[issue.rule_b].products) <= set(rules[issue.rule_a].products)), None)
        if not removable:
            break
        rule = rules[removable.rule_b]
        alternatives.append({'rule': rule.model_dump(mode='json'), 'covered_by': removable.rule_a,
                             'reason': '整条接口隔离已覆盖该规则，作为未激活备选保留，不重复下发。'})
        policy.rules = [item for item in policy.rules if item.rule_id != rule.rule_id]
    return alternatives
