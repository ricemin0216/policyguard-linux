"""通用抽象格式渲染器（厂商无关）"""

from policyguard_engine.models.policy import Policy
from policyguard_engine.type_aliases import JsonDict


def render(policy: Policy) -> JsonDict:
    return policy.model_dump(mode="json")
