from fastapi import APIRouter, HTTPException

from app.api.schemas import GenerateRequest, GenerateResponse
from app.core import agent_core
from app.core.generator import generate_policy
from app.core.validator import validate_policy
from app.renderers import SUPPORTED_RENDERERS, render_policy

router = APIRouter(prefix="/api/v1", tags=["policies"])


@router.post("/policies/generate", response_model=GenerateResponse)
def generate(req: GenerateRequest) -> GenerateResponse:
    policy = None
    agent_error = None
    if agent_core.enabled():
        try:
            policy, _analysis = agent_core.propose_vulnerability_policy(req.vuln)
            policy = agent_core.align_vulnerability_policy(policy, req.vuln)
        except agent_core.AgentCoreError as exc:
            agent_error = exc
            policy = None
    validation = None
    if policy is not None:
        validation = validate_policy(policy, req.vuln, req.existing_rules)
        if not validation.integrity_passed or not validation.conflict_free:
            agent_error = agent_core.AgentCoreError("AGENT_INVALID_POLICY", "智能体返回的策略未通过校验")
            policy = None
    if policy is None:
        if agent_error is not None and not agent_core.fallback_enabled():
            raise HTTPException(status_code=502, detail={"code": agent_error.code, "message": agent_error.message})
        policy = generate_policy(req.vuln)
        validation = validate_policy(policy, req.vuln, req.existing_rules)
    targets = list(SUPPORTED_RENDERERS) if "all" in req.targets else req.targets
    rendered = {t: render_policy(policy, t) for t in targets}
    return GenerateResponse(policy=policy, validation=validation, rendered=rendered)
