from __future__ import annotations

from typing import Any

from policyguard_engine.models.policy import Policy

SUPPORTED_RENDERERS = ("abstract", "modsecurity", "openrasp", "apisix")


def render_policy(policy: Policy, target: str) -> Any:
    if target == "abstract":
        from policyguard_engine.renderers.abstract import render as abstract_render
        return abstract_render(policy)
    if target == "modsecurity":
        from policyguard_engine.renderers.modsecurity import render as modsecurity_render
        return modsecurity_render(policy)
    if target == "openrasp":
        from policyguard_engine.renderers.openrasp import render as openrasp_render
        return openrasp_render(policy)
    if target == "apisix":
        from policyguard_engine.renderers.apisix import render as apisix_render
        return apisix_render(policy)
    raise ValueError(f"不支持的渲染目标: {target}，可选: {SUPPORTED_RENDERERS}")
