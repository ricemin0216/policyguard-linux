"""Optional PolicyGuard Agent core-algorithm backend (system backend/frontend stay unchanged).

When ``POLICY_GUARD_CORE_BACKEND=agent``, policy generation is delegated to the
PolicyGuard Agent's local/intranet API (``POST /api/v1/analyze/policy``) instead of the
in-process rule engine. Validation, rendering, packaging, reports, approval gates and
every HTTP/browser route remain in this system. ``builtin`` (default) keeps the
original behavior; on agent errors the system can fall back to the built-in algorithm
(``POLICY_GUARD_AGENT_FALLBACK=builtin``, default) or fail explicitly (``none``).
"""

from __future__ import annotations

import json
import os
from urllib import request as urllib_request
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from app.models.policy import Policy
from app.models.vuln import VulnRecord

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class AgentCoreError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def enabled() -> bool:
    return (os.environ.get("POLICY_GUARD_CORE_BACKEND") or "builtin").strip().lower() == "agent"


def fallback_enabled() -> bool:
    return (os.environ.get("POLICY_GUARD_AGENT_FALLBACK") or "builtin").strip().lower() != "none"


def _endpoint() -> str:
    base = (os.environ.get("POLICY_GUARD_AGENT_URL") or "").strip().rstrip("/")
    if not base:
        raise AgentCoreError("AGENT_NOT_CONFIGURED", "核心算法后端为 agent，但未配置 POLICY_GUARD_AGENT_URL")
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AgentCoreError("AGENT_NOT_CONFIGURED", "POLICY_GUARD_AGENT_URL 须为 http:// 或 https:// 地址")
    path = (os.environ.get("POLICY_GUARD_AGENT_ANALYZE_PATH") or "/api/v1/analyze/policy").strip()
    if not path.startswith("/"):
        path = "/" + path
    return base + path


def _timeout() -> float:
    try:
        value = float(os.environ.get("POLICY_GUARD_AGENT_TIMEOUT_SECONDS") or 60)
    except ValueError:
        return 60.0
    return value if value > 0 else 60.0


def _post_json(url: str, payload: dict, timeout: float) -> dict:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    token = (os.environ.get("POLICY_GUARD_AGENT_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    host = (urlparse(url).hostname or "").lower()
    opener = (urllib_request.build_opener(urllib_request.ProxyHandler({})) if host in _LOOPBACK
              else urllib_request.build_opener())
    request = urllib_request.Request(url, data=data, headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read()
    except HTTPError as exc:
        detail_code = ""
        detail_message = ""
        try:
            body = json.loads(exc.read().decode("utf-8", "replace"))
            if isinstance(body, dict):
                detail_code = str(body.get("code") or "")
                detail_message = str(body.get("message") or body.get("detail") or "")
        except (ValueError, OSError):
            pass
        raise AgentCoreError(detail_code or "AGENT_HTTP_ERROR",
                             detail_message or f"智能体核心算法服务返回 HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise AgentCoreError("AGENT_UNAVAILABLE", f"无法连接智能体核心算法服务: {exc}") from exc
    try:
        result = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise AgentCoreError("AGENT_INVALID_RESPONSE", "智能体核心算法服务返回了非 JSON 响应") from exc
    if not isinstance(result, dict) or not isinstance(result.get("policy"), dict):
        raise AgentCoreError("AGENT_INVALID_RESPONSE", "智能体响应缺少 policy 对象")
    return result


def _parse_policy(result: dict) -> tuple[Policy, dict]:
    try:
        policy = Policy.model_validate(result["policy"])
    except Exception as exc:
        raise AgentCoreError("AGENT_INVALID_POLICY", "智能体返回的 policy 不符合策略结构") from exc
    analysis = result.get("analysis")
    return policy, analysis if isinstance(analysis, dict) else {}


def propose_finding_policy(scan: dict, finding: dict, override: dict, ttl: int,
                           source_context=None) -> tuple[Policy, dict]:
    """Ask the Agent core for a Policy IR proposal for one finding."""
    payload = {"kind": "finding", "scan": scan, "finding": finding, "override": override, "ttl_hours": ttl}
    if source_context:
        payload["source_context"] = source_context
    result = _post_json(_endpoint(), payload, _timeout())
    return _parse_policy(result)


def propose_vulnerability_policy(vuln: VulnRecord) -> tuple[Policy, dict]:
    """Ask the Agent core for a Policy IR proposal for one confirmed vulnerability."""
    payload = {"kind": "vulnerability", "vuln": vuln.model_dump(mode="json")}
    result = _post_json(_endpoint(), payload, _timeout())
    return _parse_policy(result)


def _apply_identity(policy: Policy, *, policy_id: str, vuln_id: str, vuln_type: str,
                    target_host, target_path: str, target_path_pattern: str | None,
                    target_method, ttl: int) -> Policy:
    policy.policy_id = policy_id
    policy.vuln_id = vuln_id
    policy.vuln_type = vuln_type
    policy.target_host = target_host
    policy.target_path = target_path
    policy.target_path_pattern = target_path_pattern
    policy.target_method = target_method
    policy.ttl_hours = ttl
    for rule in policy.rules:
        rule.ttl_hours = ttl
    return policy


def align_finding_policy(policy: Policy, scan: dict, finding: dict, vuln, path: str,
                         method: str, ttl: int, confirmed: bool) -> Policy:
    """Overwrite system-owned identity/scope/TTL on an Agent policy proposal."""
    from app.core.code_workflow import route_pattern

    pattern = route_pattern(path)
    if confirmed:
        return _apply_identity(policy, policy_id=f"POL-{vuln.vuln_id}", vuln_id=vuln.vuln_id,
                               vuln_type=vuln.vuln_type, target_host=vuln.target.host, target_path=path,
                               target_path_pattern=pattern, target_method=None if method == "*" else method,
                               ttl=ttl)
    return _apply_identity(policy, policy_id=f"CODE-{scan['project_id']}-{finding['finding_id']}",
                           vuln_id=finding["finding_id"], vuln_type=finding["vuln_type"],
                           target_host=urlparse(scan["target_base_url"]).hostname, target_path=path,
                           target_path_pattern=pattern, target_method=None if method == "*" else method,
                           ttl=ttl)


def align_vulnerability_policy(policy: Policy, vuln: VulnRecord) -> Policy:
    """Overwrite identity fields on an Agent policy proposal for a confirmed vulnerability."""
    return _apply_identity(policy, policy_id=f"POL-{vuln.vuln_id}", vuln_id=vuln.vuln_id,
                           vuln_type=vuln.vuln_type, target_host=vuln.target.host,
                           target_path=urlparse(vuln.poc.uri).path or "/",
                           target_path_pattern=policy.target_path_pattern,
                           target_method=policy.target_method, ttl=policy.ttl_hours or 72)
