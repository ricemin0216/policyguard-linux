from app.models.policy import Policy

SUPPORTED_RENDERERS = ("abstract", "modsecurity", "openrasp", "apisix")


def render_policy(policy: Policy, target: str):
    if target == "abstract":
        from app.renderers.abstract import render
    elif target == "modsecurity":
        from app.renderers.modsecurity import render
    elif target == "openrasp":
        from app.renderers.openrasp import render
    elif target == "apisix":
        from app.renderers.apisix import render
    else:
        raise ValueError(f"不支持的渲染目标: {target}，可选: {SUPPORTED_RENDERERS}")
    return render(policy)
