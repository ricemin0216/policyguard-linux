from fastapi import APIRouter

from app.api.schemas import GenerateRequest, GenerateResponse
from app.core.generator import generate_policy
from app.core.validator import validate_policy
from app.renderers import SUPPORTED_RENDERERS, render_policy

router = APIRouter(prefix="/api/v1", tags=["policies"])


@router.post("/policies/generate", response_model=GenerateResponse)
def generate(req: GenerateRequest) -> GenerateResponse:
    policy = generate_policy(req.vuln)
    validation = validate_policy(policy, req.vuln, req.existing_rules)
    targets = list(SUPPORTED_RENDERERS) if "all" in req.targets else req.targets
    rendered = {t: render_policy(policy, t) for t in targets}
    return GenerateResponse(policy=policy, validation=validation, rendered=rendered)
