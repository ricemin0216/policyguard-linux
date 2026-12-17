from typing import Literal

from pydantic import BaseModel, Field


class IntegrityIssue(BaseModel):
    rule_id: str
    code: str  # MISSING_FIELD / SYNTAX_ERROR / COVERAGE_MISS / TTL_MISSING
    severity: Literal["error", "warning"]
    message: str


class ConflictIssue(BaseModel):
    rule_a: str
    rule_b: str
    code: str  # CONTRADICT / SHADOW / REDUNDANT
    message: str


class ValidationReport(BaseModel):
    policy_id: str
    integrity_passed: bool
    conflict_free: bool
    integrity_issues: list[IntegrityIssue] = Field(default_factory=list)
    conflict_issues: list[ConflictIssue] = Field(default_factory=list)
