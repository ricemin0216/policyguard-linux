"""通用抽象格式渲染器（厂商无关）"""

from policyguard_engine.models.policy import Policy


def render(policy: Policy) -> dict:
    return policy.model_dump(mode="json")
