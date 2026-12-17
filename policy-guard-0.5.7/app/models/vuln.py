from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Target(BaseModel):
    """验证对象：漏洞所在的目标主机"""

    scheme: str = "http"
    host: str = Field(min_length=1)
    port: Optional[int] = Field(default=None, ge=1, le=65535)


class HttpRequest(BaseModel):
    """复现条件：触发漏洞的原始请求"""

    method: str = Field(min_length=1)
    uri: str = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = None
    client_ip: Optional[str] = None


class VulnRecord(BaseModel):
    """已确认漏洞的统一输入模型（漏洞标准化层）"""

    vuln_id: str
    vuln_type: str
    cwe: Optional[str] = None
    title: str
    severity: Severity = Severity.HIGH
    target: Target
    poc: HttpRequest
    description: Optional[str] = None
