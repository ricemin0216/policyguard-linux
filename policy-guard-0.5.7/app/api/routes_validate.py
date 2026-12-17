from fastapi import APIRouter

from app.api.schemas import ValidateRequest
from app.core.validator import validate_policy
from app.models.report import ValidationReport

router = APIRouter(prefix="/api/v1", tags=["policies"])


@router.post("/policies/validate", response_model=ValidationReport)
def validate(req: ValidateRequest) -> ValidationReport:
    return validate_policy(req.policy, req.vuln, req.existing_rules)
