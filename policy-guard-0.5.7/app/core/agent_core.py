"""Optional PolicyGuard Agent core-algorithm backend (system backend/frontend stay unchanged).

When ``POLICY_GUARD_CORE_BACKEND=agent`` (process env) or the admin runtime
setting selects ``agent``, policy generation is delegated to the PolicyGuard
Agent's local/intranet API (``POST /api/v1/analyze/policy``) instead of the
in-process rule engine. Validation, rendering, packaging, reports, approval
gates and every HTTP/browser route remain in this system. ``builtin``
(default) keeps the original behavior; on agent errors the system can fall back
to the built-in algorithm (``POLICY_GUARD_AGENT_FALLBACK=builtin``, default) or
fail explicitly (``none``).

Runtime settings saved from the admin UI (``<data_dir>/settings/core_algorithm.json``)
take precedence per field over the matching environment variables; fields not
present in the settings file fall back to the environment and then defaults.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from urllib import request as urllib_request
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse

from app.models.policy import Policy
from app.models.vuln import VulnRecord

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_SETTINGS_RELATIVE = Path("settings") / "core_algorithm.json"
_DEFAULT_ANALYZE_PATH = "/api/v1/analyze/policy"


class AgentCoreError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def settings_path() -> Path:
    from app.core.code_workflow import data_dir

    return data_dir() / _SETTINGS_RELATIVE


def _read_settings() -> dict:
    try:
        raw = settings_path().read_text(encoding="utf-8")
    except OSError:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _value(settings: dict, key: str, env_name: str) -> str:
    if key in settings:
        value = settings[key]
        return value.strip() if isinstance(value, str) else ""
    return (os.environ.get(env_name) or "").strip()


def _timeout(settings: dict | None = None) -> float:
    values = _read_settings() if settings is None else settings
    if "timeout_seconds" in values:
        try:
            value = float(values["timeout_seconds"])
        except (TypeError, ValueError):
            return 60.0
        return value if value > 0 else 60.0
    try:
        value = float(os.environ.get("POLICY_GUARD_AGENT_TIMEOUT_SECONDS") or 60)
    except ValueError:
        return 60.0
    return value if value > 0 else 60.0


def validate_agent_url(value: str) -> str:
    base = (value or "").strip().rstrip("/")
    if not base:
        return ""
    parsed = urlparse(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Agent 服务地址须为 http:// 或 https:// 地址")
    if parsed.username or parsed.password:
        raise ValueError("Agent 服务地址不能包含用户名或密码")
    if parsed.query or parsed.fragment:
        raise ValueError("Agent 服务地址不能包含查询参数或片段")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Agent 服务端口无效") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Agent 服务端口无效")
    return base


def _valid_base_url(value: str) -> bool:
    try:
        return bool(validate_agent_url(value))
    except ValueError:
        return False


def enabled() -> bool:
    return _value(_read_settings(), "backend", "POLICY_GUARD_CORE_BACKEND").lower() == "agent"


def fallback_enabled() -> bool:
    return _value(_read_settings(), "fallback", "POLICY_GUARD_AGENT_FALLBACK").lower() != "none"


def _endpoint() -> str:
    base = validate_agent_url(_value(_read_settings(), "agent_url", "POLICY_GUARD_AGENT_URL"))
    if not base:
        raise AgentCoreError(
            "AGENT_NOT_CONFIGURED",
            "核心算法后端为 agent，但未配置 Agent 服务地址（可在管理后台 → 核心算法设置中填写）",
        )
    path = _value(_read_settings(), "agent_analyze_path", "POLICY_GUARD_AGENT_ANALYZE_PATH") or _DEFAULT_ANALYZE_PATH
    if not path.startswith("/"):
        path = "/" + path
    return base + path


def _token() -> str:
    return _value(_read_settings(), "agent_token", "POLICY_GUARD_AGENT_TOKEN")


def _request_json(url: str, payload: dict | None, timeout: float, token: str, method: str = "POST") -> object:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    host = (urlparse(url).hostname or "").lower()
    opener = (urllib_request.build_opener(urllib_request.ProxyHandler({})) if host in _LOOPBACK
              else urllib_request.build_opener())
    request = urllib_request.Request(url, data=data, headers=headers, method=method)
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
        if exc.code == 401 and not detail_code:
            detail_code = "AGENT_UNAUTHORIZED"
            detail_message = "Agent 服务鉴权失败（HTTP 401），请检查 Token"
        raise AgentCoreError(detail_code or "AGENT_HTTP_ERROR",
                             detail_message or f"智能体核心算法服务返回 HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise AgentCoreError("AGENT_UNAVAILABLE", f"无法连接智能体核心算法服务: {exc}") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise AgentCoreError("AGENT_INVALID_RESPONSE", "智能体核心算法服务返回了非 JSON 响应") from exc


def _post_json(url: str, payload: dict, timeout: float) -> dict:
    result = _request_json(url, payload, timeout, _token(), "POST")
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


def describe_settings() -> dict:
    settings = _read_settings()
    def source(key: str, env_name: str) -> str:
        if key in settings:
            return "settings"
        if (os.environ.get(env_name) or "").strip():
            return "env"
        return "default"

    backend = "agent" if _value(settings, "backend", "POLICY_GUARD_CORE_BACKEND").lower() == "agent" else "builtin"
    agent_url = _value(settings, "agent_url", "POLICY_GUARD_AGENT_URL")
    token = _value(settings, "agent_token", "POLICY_GUARD_AGENT_TOKEN")
    analyze_path = _value(settings, "agent_analyze_path", "POLICY_GUARD_AGENT_ANALYZE_PATH") or _DEFAULT_ANALYZE_PATH
    fallback = "none" if _value(settings, "fallback", "POLICY_GUARD_AGENT_FALLBACK").lower() == "none" else "builtin"
    timeout_source = ("settings" if "timeout_seconds" in settings else
                      "env" if (os.environ.get("POLICY_GUARD_AGENT_TIMEOUT_SECONDS") or "").strip() else "default")
    return {
        "backend": backend,
        "enabled": backend == "agent",
        "ready": backend == "agent" and _valid_base_url(agent_url),
        "agent_url": agent_url,
        "agent_token_configured": bool(token),
        "agent_analyze_path": analyze_path,
        "fallback": fallback,
        "timeout_seconds": _timeout(settings),
        "sources": {
            "backend": source("backend", "POLICY_GUARD_CORE_BACKEND"),
            "agent_url": source("agent_url", "POLICY_GUARD_AGENT_URL"),
            "agent_token": source("agent_token", "POLICY_GUARD_AGENT_TOKEN"),
            "agent_analyze_path": source("agent_analyze_path", "POLICY_GUARD_AGENT_ANALYZE_PATH"),
            "fallback": source("fallback", "POLICY_GUARD_AGENT_FALLBACK"),
            "timeout_seconds": timeout_source,
        },
        "settings_file": str(settings_path()),
        "saved": bool(settings),
    }


def save_settings(*, backend: str, agent_url: str | None = None, agent_token: str | None = None,
                  clear_agent_token: bool = False, agent_analyze_path: str | None = None,
                  fallback: str = "builtin", timeout_seconds: float = 60.0) -> dict:
    candidate = dict(_read_settings())
    candidate["backend"] = backend
    candidate["fallback"] = fallback
    candidate["timeout_seconds"] = timeout_seconds
    if agent_url is not None:
        candidate["agent_url"] = validate_agent_url(agent_url)
    if agent_analyze_path is not None:
        path = agent_analyze_path.strip() or _DEFAULT_ANALYZE_PATH
        if not path.startswith("/"):
            path = "/" + path
        candidate["agent_analyze_path"] = path
    if clear_agent_token:
        candidate["agent_token"] = ""
    elif agent_token is not None:
        candidate["agent_token"] = agent_token.strip()
    if backend == "agent":
        effective_url = (candidate.get("agent_url") if isinstance(candidate.get("agent_url"), str)
                         else (os.environ.get("POLICY_GUARD_AGENT_URL") or "").strip())
        if not validate_agent_url(effective_url):
            raise ValueError("启用智能体核心算法前请填写 Agent 服务地址（http:// 或 https://）")

    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(candidate, ensure_ascii=False, indent=2), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return describe_settings()


def probe_agent(*, agent_url: str | None = None, agent_token: str | None = None,
                clear_agent_token: bool = False, timeout_seconds: float | None = None) -> dict:
    settings = _read_settings()
    raw_url = _value(settings, "agent_url", "POLICY_GUARD_AGENT_URL") if agent_url is None else agent_url
    base = validate_agent_url(raw_url)
    if not base:
        raise ValueError("请先填写 Agent 服务地址（http:// 或 https://）")
    if clear_agent_token:
        token = ""
    elif agent_token is not None:
        token = agent_token.strip()
    else:
        token = _value(settings, "agent_token", "POLICY_GUARD_AGENT_TOKEN")
    timeout = _timeout(settings) if timeout_seconds is None else max(1.0, float(timeout_seconds))
    probe_timeout = min(timeout, 15.0)
    health = _request_json(base + "/healthz", None, probe_timeout, token, "GET")
    if not isinstance(health, dict) or health.get("status") != "ok":
        raise AgentCoreError("AGENT_INVALID_RESPONSE", "Agent 服务健康检查未返回 ok")
    strategy_types = _request_json(base + "/api/v1/strategy-types", None, probe_timeout, token, "GET")
    if not isinstance(strategy_types, dict):
        raise AgentCoreError("AGENT_INVALID_RESPONSE", "Agent 策略类型接口返回格式无效")
    count = strategy_types.get("count")
    return {
        "ok": True,
        "service": str(health.get("service") or "policyguard-agent"),
        "engine": str(health.get("engine") or ""),
        "instance_id": str(health.get("instanceId") or ""),
        "agent_url": base,
        "token_checked": bool(token),
        "strategy_types": count if isinstance(count, int) else len(strategy_types.get("types") or []),
    }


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
