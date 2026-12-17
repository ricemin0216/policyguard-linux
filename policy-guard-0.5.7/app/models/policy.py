from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field


class Condition(BaseModel):
    """策略规则条件（厂商无关中间表示）"""

    field: str  # ip / uri / method / param:<name> / header:<name> / body / rate / hook
    op: str  # eq / ne / regex / contains / cidr / gt / exists
    value: Optional[str] = None


class PolicyRule(BaseModel):
    rule_id: str
    type: str
    conditions: list[Condition]
    action: Literal["deny", "allow", "log", "sanitize"] = "deny"
    priority: int = 100
    ttl_hours: int = 72
    products: list[str] = Field(default_factory=lambda: ["waf", "api_gateway"])
    stage: Literal["request", "response", "runtime"] = "request"
    note: Optional[str] = None


class Policy(BaseModel):
    """临时防护策略（IR）"""

    policy_id: str
    vuln_id: str
    vuln_type: str
    target_host: Optional[str] = None
    target_path: Optional[str] = None
    target_method: Optional[str] = None
    target_path_pattern: Optional[str] = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ttl_hours: int = 72
    rules: list[PolicyRule]
