from pydantic import BaseModel, Field
from typing import Literal

from app.models.policy import Policy, PolicyRule
from app.models.report import ValidationReport
from app.models.vuln import VulnRecord


class GenerateRequest(BaseModel):
    vuln: VulnRecord
    targets: list[Literal["all", "abstract", "modsecurity", "openrasp", "apisix"]] = Field(
        default_factory=lambda: ["abstract"], min_length=1
    )
    existing_rules: list[PolicyRule] = Field(default_factory=list)


class GenerateResponse(BaseModel):
    policy: Policy
    validation: ValidationReport
    rendered: dict[str, object]


class ValidateRequest(BaseModel):
    policy: Policy
    vuln: VulnRecord | None = None
    existing_rules: list[PolicyRule] = Field(default_factory=list)
