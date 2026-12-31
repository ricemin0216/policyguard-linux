"""ModSecurity SecRule 建议渲染器。"""

from hashlib import sha256
from datetime import timedelta

from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.core.http_scope import host_pattern, scoped_conditions

_VAR_MAP = {
    "host": "REQUEST_HEADERS:Host",
    "uri": "REQUEST_URI",
    "ip": "REMOTE_ADDR",
    "method": "REQUEST_METHOD",
    "body": "REQUEST_BODY",
}

_OP_MAP = {
    "eq": "@streq",
    "ne": "!@streq",
    "regex": "@rx",
    "contains": "@contains",
    "cidr": "@ipMatch",
    "gt": "@gt",
}

_UNSUPPORTED = ("rate", "hook")


def _variable(cond: Condition) -> str | None:
    if cond.field in _VAR_MAP:
        return _VAR_MAP[cond.field]
    if cond.field.startswith("param:"):
        return f"ARGS:{cond.field.split(':', 1)[1]}"
    if cond.field.startswith("header:"):
        return f"REQUEST_HEADERS:{cond.field.split(':', 1)[1]}"
    return None


def _action(rule: PolicyRule) -> str:
    if rule.action == "allow":
        return "allow"
    if rule.action == "log":
        return "pass,log"
    return "deny,status:403"


def _quoted(value: str) -> str:
    """Keep generated directives on one line and quote embedded double quotes."""
    cleaned = value.replace("\r", "").replace("\n", "").replace('\\"', '"')
    return cleaned.replace('"', '\\"')


def render(policy: Policy) -> str:
    expires = (policy.generated_at + timedelta(hours=policy.ttl_hours)).isoformat()
    lines = ["# 临时防护策略（ModSecurity SecRule）", f"# 来源策略: {policy.policy_id}",
             f"# 到期时间（UTC）: {expires}；需在到期或修复后撤除", ""]
    # Allocate a stable namespace per policy. Consecutive policies previously
    # reused 910000 and could not safely coexist in one ModSecurity config.
    namespace = int.from_bytes(sha256(policy.policy_id.encode()).digest()[:4], "big") % 8_000_000
    rid = 100_000_000 + namespace * 100
    for rule in policy.rules:
        if "waf" not in rule.products:
            continue
        if rule.action == "sanitize":
            lines.append(f"# {rule.rule_id}: {rule.note or '响应处理需由应用或专用响应处理模块实现'}")
            lines.append("# ModSecurity SecRule 不提供本建议所需的响应重写；可选 APISIX response-rewrite 配置或在应用中实施")
            continue
        if any(c.field in _UNSUPPORTED or not _variable(c) or c.op not in {*_OP_MAP, 'exists', 'not_exists'}
               for c in rule.conditions):
            lines.append(f"# {rule.rule_id}: 包含 ModSecurity 未支持的条件，未生成不完整规则：{rule.note or rule.type}")
            continue
        phase = "2" if any(c.field in {"body"} or c.field.startswith("param:") for c in rule.conditions) else "1"
        scoped = scoped_conditions(rule.conditions, policy.target_path_pattern, policy.target_method)
        usable = [
            c
            for c in scoped
            if c.field not in _UNSUPPORTED and _variable(c)
            and (c.op in _OP_MAP or c.op in {"exists", "not_exists"})
        ]
        if not usable:
            lines.append(f"# {rule.rule_id}: 该规则类型（{rule.type}）不适用于 ModSecurity：{rule.note or ''}")
            continue
        if policy.target_host:
            usable.insert(0, Condition(field="host", op="regex", value=host_pattern(policy.target_host)))
        total = len(usable)
        for i, cond in enumerate(usable):
            var = _variable(cond) or ""
            if cond.op in {"exists", "not_exists"}:
                head = f"&{var}"
                op, value = ("@gt", "0") if cond.op == "exists" else ("@eq", "0")
            else:
                head, op, value = var, _OP_MAP[cond.op], cond.value or ""
                # REQUEST_URI can include the query string; URI rules match its path component.
                if cond.field == "uri" and cond.op == "regex" and value.endswith("$"):
                    value = value[:-1] + r"(?:\?.*)?$"
            chain = ",chain" if i < total - 1 else ""
            message = _quoted(rule.note or rule.type).replace("'", "\\'")
            actions = (f"id:{rid},phase:{phase},{_action(rule)}{chain},"
                       f"msg:'{message}'") if i == 0 else ("chain" if chain else "t:none")
            lines.append(
                f'SecRule {head} "{op} {_quoted(value)}" "{actions}"'
            )
        rid += 1
    lines.append("")
    return "\n".join(lines)
