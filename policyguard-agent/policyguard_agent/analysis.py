"""Agent strategy-analysis core delegated by the PolicyGuard system.

The PolicyGuard system keeps its backend/frontend unchanged and can delegate its
policy-generation core to this Agent via ``POST /api/v1/analyze/policy``. Every call
starts from the deterministic 0.5.7 engine baseline, then optionally asks a configured
OpenAI-compatible LLM (local Ollama or intranet API) for a policy proposal plus a
Chinese explanation. Proposals must pass the engine validator; multiple rounds
(``rounds``, 1-5) are decided by majority vote; any failure falls back to the baseline
so the deterministic result and the system's validation gate always remain.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urlunparse

import httpx

from policyguard_engine import ENGINE_VERSION
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.finding_labels import finding_information
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.http_scope import scoped_conditions, separate_covered_alternatives
from policyguard_engine.core.registry import STRATEGY_TYPES
from policyguard_engine.core.target_binding import resolve_target
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.policy import Policy
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.renderers import SUPPORTED_RENDERERS, render_policy

from .type_aliases import JsonDict

MAX_ROUNDS = 5
MAX_THINKING_STEPS = 24
_OUTPUT_CLIP = 400
_REASONING_CLIP = 1200
_DETAIL_CLIP = 420
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
ROUND_ERROR_DETAILS = {
    "llm-error": "模型调用失败，未获得响应",
    "invalid-json": "模型输出无法解析为 JSON 对象",
    "empty-response": "模型既未给出策略提案，也未给出解释",
    "invalid-policy": "提案未通过结构、完整性或冲突校验门",
}


class AnalysisFailure(ValueError):
    """Engine-level analysis failure carrying a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _analysis_mode() -> str:
    mode = (os.environ.get("PG_AGENT_ANALYSIS_MODE") or "auto").strip().lower() or "auto"
    if mode not in {"auto", "engine", "llm"}:
        raise ValueError("PG_AGENT_ANALYSIS_MODE 必须是 auto、engine 或 llm")
    return mode


def _parse_rounds(value: object) -> int:
    raw: object = value if value is not None else os.environ.get("PG_AGENT_ANALYSIS_ROUNDS", "1")
    if isinstance(raw, bool):
        raise ValueError("rounds 必须为 1 到 5 的整数")
    if isinstance(raw, int):
        rounds = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        rounds = int(raw.strip())
    else:
        raise ValueError("rounds 必须为 1 到 5 的整数")
    if not 1 <= rounds <= MAX_ROUNDS:
        raise ValueError("rounds 必须为 1 到 5 的整数")
    return rounds


def _parse_ttl(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 168:
        raise ValueError("ttl_hours 必须为 1 到 168 的整数")
    return value


def _llm_timeout() -> float:
    raw = (os.environ.get("PG_AGENT_LLM_TIMEOUT_SECONDS") or "60").strip()
    try:
        value = float(raw)
    except ValueError:
        return 60.0
    return value if value > 0 else 60.0


def _llm_profiles() -> dict[str, tuple[str, str, str | None]]:
    raw = (os.environ.get("PG_AGENT_LLM_PROFILES") or "").strip()
    if not raw:
        return {}
    try:
        data: object = json.loads(raw)
    except ValueError as exc:
        raise ValueError("PG_AGENT_LLM_PROFILES 必须是 JSON 对象") from exc
    if not isinstance(data, dict):
        raise ValueError("PG_AGENT_LLM_PROFILES 必须是 JSON 对象")
    profiles: dict[str, tuple[str, str, str | None]] = {}
    for raw_name, raw_item in data.items():
        name = str(raw_name).strip()
        if not name or not isinstance(raw_item, dict):
            raise ValueError("PG_AGENT_LLM_PROFILES 每项必须包含 base_url 与 model")
        base_url = str(raw_item.get("base_url") or "").strip().rstrip("/")
        model = str(raw_item.get("model") or "").strip()
        if not base_url or not model:
            raise ValueError(f"PG_AGENT_LLM_PROFILES[{name}] 需要 base_url 与 model")
        api_key = str(raw_item.get("api_key") or "").strip() or None
        env_key = str(raw_item.get("api_key_env") or "").strip()
        if api_key is None and env_key:
            api_key = (os.environ.get(env_key) or "").strip() or None
        profiles[name] = (base_url, model, api_key)
    return profiles


def _llm_config(profile: str | None = None) -> tuple[str, str, str | None] | None:
    if profile is not None:
        name = str(profile).strip()
        if not name:
            raise ValueError("llm_profile 必须是非空字符串")
        profiles = _llm_profiles()
        item = profiles.get(name)
        if item is None:
            raise ValueError(f"未知的 llm_profile: {name}")
        return item
    base_url = (os.environ.get("PG_AGENT_LLM_BASE_URL") or "").strip().rstrip("/")
    model = (os.environ.get("PG_AGENT_LLM_MODEL") or "").strip()
    if not base_url or not model:
        return None
    api_key = (os.environ.get("PG_AGENT_LLM_API_KEY") or "").strip() or None
    return base_url, model, api_key


def _align_to_baseline(proposal: Policy, baseline: Policy) -> Policy:
    """Keep system-owned identity/scope/TTL and re-apply route scope to LLM rules."""
    proposal.policy_id = baseline.policy_id
    proposal.vuln_id = baseline.vuln_id
    proposal.vuln_type = baseline.vuln_type
    proposal.target_host = baseline.target_host
    proposal.target_path = baseline.target_path
    proposal.target_method = baseline.target_method
    proposal.target_path_pattern = baseline.target_path_pattern
    proposal.ttl_hours = baseline.ttl_hours
    for rule in proposal.rules:
        rule.ttl_hours = baseline.ttl_hours
        rule.conditions = scoped_conditions(rule.conditions, baseline.target_path_pattern, baseline.target_method)
    return proposal


def _proposal_valid(policy: Policy, vuln: VulnRecord | None) -> bool:
    report = validate_policy(policy, vuln)
    return report.integrity_passed and report.conflict_free


def render_products(policy: Policy, missing: list[str]) -> tuple[JsonDict, JsonDict]:
    """Render all supported products and mark which ones produced valid config."""
    rendered: JsonDict = {name: render_policy(policy, name) for name in SUPPORTED_RENDERERS}
    modsecurity = rendered.get("modsecurity")
    apisix = rendered.get("apisix")
    openrasp = rendered.get("openrasp")
    available = {
        "modsecurity": isinstance(modsecurity, str)
        and any(line.startswith("SecRule ") for line in modsecurity.splitlines()),
        "apisix": isinstance(apisix, dict) and bool(apisix.get("plugins")),
        "openrasp": isinstance(openrasp, dict) and bool(openrasp.get("plugin_source")),
    }
    product_results: JsonDict = {
        name: {
            "status": "generated" if exists else "unsupported",
            "message": ("已生成模板" if missing else "已生成配置") if exists
            else "该产品未生成有效配置，请参考渲染说明或选用其他支持的产品",
        }
        for name, exists in available.items()
    }
    return rendered, product_results


def _build_prompt(facts: JsonDict, baseline: Policy) -> str:
    baseline_text = json.dumps(baseline.model_dump(mode="json"), ensure_ascii=False)[:12000]
    strategy_types = " / ".join(STRATEGY_TYPES)
    generic_note = ""
    if facts.get("baseline_kind") == "generic-draft":
        generic_note = (
            "\n6) 该漏洞类型暂无专门策略映射，基线是通用 draft 隔离策略（路由隔离 block_uri + RASP 检测点 rasp_hook）；"
            "请明确说明这是通用缓解/隔离、并非针对该类型的专门防护，不要编造未配置的类型专用规则。"
        )
    return (
        "你是 PolicyGuard 的临时防护策略分析智能体。请基于给定事实与规则引擎基线策略，"
        "只输出一个 JSON 对象（不要输出 JSON 以外的文字），格式：\n"
        '{"explanation": "中文说明（不超过260字）：策略针对的代码块/位置（优先引用事实中的源码上下文/行号与关键代码，'
        '其次接口路由）、核心规则如何阻断或缓解及预期效果，以及验证边界。", "policy": {完整 Policy IR 对象}}\n'
        "要求：\n"
        "1) policy 是对基线策略的完整替代提案，必须保持相同的 policy_id/vuln_id/vuln_type/"
        "target_host/target_path/target_method/target_path_pattern；每条规则需包含 rule_id、type、"
        "conditions、action、priority、ttl_hours、products、stage；"
        f"rule.type 仅限内置策略类型：{strategy_types}（不得自造或使用未列出的类型名）。\n"
        "2) conditions.field 仅限 ip / uri / method / param:<名称> / header:<名称> / body / rate / hook；"
        "action 仅限 deny/allow/log/sanitize；products 仅限 waf/rasp/api_gateway。\n"
        "3) 系统会用规则引擎重新校验：覆盖度、完整性或冲突任一不通过即回退基线策略，"
        "未知的 rule.type 也会被校验门拒绝。\n"
        "4) 若没有把握改进基线策略，可省略 policy 字段，仅返回 explanation，系统会沿用基线策略。\n"
        "5) 若输入事实含 source_context / excerpt / related_locations / summary_trace，"
        "请结合具体代码行与调用链说明策略针对的代码块与效果；不要编造未提供的信息。"
        "只分析本条输入的这一个漏洞：禁止分析、评论、扩展或生成针对其它漏洞（其它文件、行号、类型或接口）的说明或规则；"
        "即使源码上下文或证据中存在其它问题，也不要将其纳入本条目的解释或策略。\n"
        + generic_note + "\n\n"
        "输入事实：\n" + json.dumps(facts, ensure_ascii=False)[:8000]
        + "\n\n规则引擎基线策略：\n" + baseline_text
    )


def _llm_chat(base_url: str, model: str, api_key: str | None, prompt: str) -> tuple[str, str | None]:
    """Call the OpenAI-compatible chat endpoint; return ``(content, reasoning)``."""
    url = base_url.rstrip("/")
    if not url.endswith("/chat/completions"):
        url += "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    host = (urlparse(url).hostname or "").lower()
    try:
        with httpx.Client(timeout=_llm_timeout(), trust_env=host not in _LOOPBACK) as client:
            response = client.post(
                url,
                headers=headers,
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0,
                },
            )
            response.raise_for_status()
            data = response.json()
    except Exception as exc:
        raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc
    try:
        message = data["choices"][0]["message"]
        content = message["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("LLM 响应缺少 choices[0].message.content") from exc
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("LLM 响应内容为空")
    reasoning: str | None = None
    if isinstance(message, dict):
        for key in ("reasoning_content", "reasoning"):
            raw_reasoning = message.get(key)
            if isinstance(raw_reasoning, str) and raw_reasoning.strip():
                reasoning = raw_reasoning.strip()
                break
    return content, reasoning


def _extract_json(text: str) -> JsonDict | None:
    candidates = [match.group(1).strip() for match in _FENCE.finditer(text)]
    candidates.append(text.strip())
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        candidates.append(text[start:end + 1])
    for candidate in candidates:
        if not candidate:
            continue
        try:
            value = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    # Real local models may emit adjacent objects ({"explanation": ...}\n{"policy": ...}).
    decoder = json.JSONDecoder()
    objects: list[JsonDict] = []
    index = 0
    while index < len(text):
        brace = text.find("{", index)
        if brace < 0:
            break
        try:
            value, index = decoder.raw_decode(text, brace)
        except ValueError:
            index = brace + 1
            continue
        if isinstance(value, dict):
            objects.append(value)
    if not objects:
        return None
    if len(objects) == 1:
        return objects[0]
    merged: JsonDict = {}
    for obj in objects:
        for key in ("explanation", "policy"):
            if key in obj:
                merged[key] = obj[key]
    return merged or objects[0]


def _propose_round(
    base_url: str, model: str, api_key: str | None, prompt: str,
    baseline: Policy, vuln: VulnRecord | None,
) -> tuple[Policy | None, str | None, str | None, JsonDict]:
    """Return ``(valid_policy, explanation, error_code, trace)`` for one LLM round."""
    started = time.monotonic()
    try:
        text, reasoning = _llm_chat(base_url, model, api_key, prompt)
    except Exception as exc:
        return None, None, "llm-error", {
            "kind": "error", "status": "error", "error": "llm-error",
            "duration_ms": _elapsed_ms(started),
            "summary": f"模型调用失败：{type(exc).__name__}",
            "output": None, "reasoning": None,
        }
    duration_ms = _elapsed_ms(started)
    base_trace: JsonDict = {
        "duration_ms": duration_ms,
        "output": _clip(text, _OUTPUT_CLIP, keep_lines=True),
        "reasoning": _clip(reasoning, _REASONING_CLIP, keep_lines=True) if reasoning else None,
    }
    data = _extract_json(text)
    if data is None:
        return None, None, "invalid-json", {
            **base_trace, "kind": "error", "status": "warn", "error": "invalid-json",
            "summary": f"模型输出不是有效 JSON（{len(text)} 字符）",
        }
    raw_explanation = data.get("explanation")
    explanation: str | None = None
    if isinstance(raw_explanation, str) and raw_explanation.strip():
        explanation = raw_explanation.strip()[:1000]
    raw_policy = data.get("policy")
    if raw_policy is None:
        if explanation is None:
            return None, None, "empty-response", {
                **base_trace, "kind": "error", "status": "warn", "error": "empty-response",
                "summary": "响应 JSON 缺少 policy 与 explanation 字段",
            }
        return None, explanation, None, {
            **base_trace, "kind": "explanation", "status": "ok", "error": None,
            "summary": f"仅返回策略解释（{len(explanation)} 字），未提供 policy 提案",
        }
    if not isinstance(raw_policy, dict):
        return None, explanation, "invalid-policy", {
            **base_trace, "kind": "error", "status": "warn", "error": "invalid-policy",
            "summary": "policy 字段不是 JSON 对象",
        }
    try:
        proposal = Policy.model_validate(raw_policy)
    except Exception:
        return None, explanation, "invalid-policy", {
            **base_trace, "kind": "error", "status": "warn", "error": "invalid-policy",
            "summary": "policy 字段不符合 Policy IR 结构",
        }
    proposal = _align_to_baseline(proposal, baseline)
    if not _proposal_valid(proposal, vuln):
        return None, explanation, "invalid-policy", {
            **base_trace, "kind": "error", "status": "warn", "error": "invalid-policy",
            "summary": "提案未通过完整性或冲突校验",
        }
    types = "、".join(dict.fromkeys(rule.type for rule in proposal.rules))
    actions = "、".join(dict.fromkeys(rule.action for rule in proposal.rules))
    summary = f"有效提案：{len(proposal.rules)} 条规则（{types}），动作 {actions}"
    if explanation:
        summary += f"；附解释 {len(explanation)} 字"
    return proposal, explanation, None, {
        **base_trace, "kind": "proposal", "status": "ok", "error": None, "summary": summary,
    }


def _pick_explanation(items: list[str]) -> str | None:
    if not items:
        return None
    counts = Counter(items)
    best = max(counts.values())
    return next(item for item in items if counts[item] == best)


def _fingerprint(policy: Policy) -> str:
    value = policy.model_dump(mode="json", exclude={"generated_at"})
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def _majority(policies: list[Policy]) -> tuple[Policy, int, str, list[str]]:
    counts: dict[str, int] = {}
    first: dict[str, Policy] = {}
    order: list[str] = []
    keys: list[str] = []
    for policy in policies:
        key = _fingerprint(policy)
        keys.append(key)
        if key not in counts:
            counts[key] = 0
            first[key] = policy
            order.append(key)
        counts[key] += 1
    best = max(counts.values())
    winner = next(key for key in order if counts[key] == best)
    return first[winner], best, winner, keys


def _elapsed_ms(started: float) -> int:
    return int(round((time.monotonic() - started) * 1000))


def _clip(value: object, limit: int, *, keep_lines: bool = False) -> str:
    text = str(value or "")
    if keep_lines:
        text = "\n".join(line.rstrip() for line in text.strip().splitlines())
    else:
        text = " ".join(text.split())
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _thinking_step(actor: str, stage: str, title: str, detail: str, *,
                   status: str = "ok", round_no: int | None = None,
                   model: str | None = None, duration_ms: int | None = None,
                   error: str | None = None, output: str | None = None,
                   reasoning: str | None = None) -> JsonDict:
    step: JsonDict = {
        "actor": actor, "stage": stage, "title": title,
        "detail": _clip(detail, _DETAIL_CLIP), "status": status,
    }
    if round_no is not None:
        step["round"] = round_no
    if model:
        step["model"] = model
    if duration_ms is not None:
        step["duration_ms"] = duration_ms
    if error:
        step["error"] = error
    if output:
        step["output"] = output
    if reasoning:
        step["reasoning"] = reasoning
    return step


def _baseline_step(baseline: Policy, source: str) -> JsonDict:
    types = "、".join(dict.fromkeys(rule.type for rule in baseline.rules)) or "无"
    detail = (f"{source}：policy_id={baseline.policy_id}，接口 {baseline.target_method or '*'} "
              f"{baseline.target_path or '待补充'}，{len(baseline.rules)} 条规则（{types}），"
              f"TTL {baseline.ttl_hours} 小时")
    return _thinking_step("harness", "baseline", "生成规则引擎基线", detail)


def _finding_facts_step(scan: JsonDict, finding: JsonDict, source_context: JsonDict | None,
                        generic_baseline: bool) -> JsonDict:
    parts: list[str] = []
    if source_context:
        code = str(source_context.get("code") or "")
        lines = len(code.splitlines())
        span = ""
        if source_context.get("start_line") and source_context.get("end_line"):
            span = (f"{source_context.get('file') or finding.get('file') or ''} "
                    f"行 {source_context['start_line']}-{source_context['end_line']}，")
        parts.append(f"源码上下文：{span}{lines} 行，定位第 {finding.get('line') or '?'} 行")
    else:
        parts.append("未提供源码上下文，仅使用发现元数据与接口信息")
    related = finding.get("related_locations")
    if isinstance(related, list) and related:
        parts.append(f"关联位置 {len(related)} 处")
    trace = finding.get("summary_trace")
    if isinstance(trace, list) and trace:
        parts.append(f"静态调用链 {len(trace)} 步")
    if finding.get("vuln") or scan.get("input_type") == "vulnerability_json":
        parts.append("附带已确认漏洞记录与 PoC 请求")
    if generic_baseline:
        parts.append("漏洞类型无专门策略映射 → 启用通用 draft 隔离基线")
    return _thinking_step("harness", "facts", "整理输入事实", "；".join(parts))


def _prompt_step(facts: JsonDict, prompt: str) -> JsonDict:
    facts_text = json.dumps(facts, ensure_ascii=False)
    detail = (f"注入输入事实（{len(facts_text)} 字符，字段 {'、'.join(facts.keys())}）与规则引擎基线策略；"
              f"约束只输出 JSON、rule.type 白名单 {len(STRATEGY_TYPES)} 类；"
              f"提示词共 {len(prompt)} 字符")
    return _thinking_step("harness", "prompt", "构造智能体提示词", detail, status="info",
                          output=_clip(prompt, _OUTPUT_CLIP, keep_lines=True))


def _round_steps(round_no: int, model: str, trace: JsonDict) -> list[JsonDict]:
    kind = str(trace.get("kind") or "error")
    error = trace.get("error")
    duration = trace.get("duration_ms")
    agent = _thinking_step(
        "agent", "round", f"第 {round_no} 轮 · 模型 {model}",
        str(trace.get("summary") or ""), status=str(trace.get("status") or "warn"),
        round_no=round_no, model=model,
        duration_ms=duration if isinstance(duration, int) else None,
        error=str(error) if error else None,
        output=trace.get("output") or None,
        reasoning=trace.get("reasoning") or None,
    )
    if kind == "proposal":
        detail = "对齐基线身份、接口范围与 TTL；完整性校验通过且未发现规则冲突 → 采纳本轮提案"
        status = "ok"
    elif kind == "explanation":
        detail = "未提供 policy → 不替换基线，仅提取解释文本"
        status = "info"
    else:
        detail = "本轮作废：" + ROUND_ERROR_DETAILS.get(str(error or ""), str(error or "未知问题"))
        status = "error" if error == "llm-error" else "warn"
    harness = _thinking_step(
        "harness", "validate", f"第 {round_no} 轮 · 校验门", detail, status=status,
        round_no=round_no, error=str(error) if error else None,
    )
    return [agent, harness]


def _engine_analysis(requested: str, thinking: list[JsonDict]) -> JsonDict:
    reason = ("分析模式为 engine，未启用 LLM" if requested == "engine"
              else "未检测到可用 LLM 配置（PG_AGENT_LLM_BASE_URL / PG_AGENT_LLM_MODEL 或 llm_profile）")
    decision = _thinking_step(
        "harness", "decide", "采用规则引擎基线",
        f"{reason} → Harness 跳过智能体多轮推理，直接采用规则引擎基线并返回确定性结果",
        status="info",
    )
    return {
        "engine": "agent",
        "engine_version": ENGINE_VERSION,
        "requested_mode": requested,
        "mode": "engine",
        "policy_source": "engine-baseline",
        "model": None,
        "rounds": 1,
        "valid_rounds": 0,
        "agreement": 0,
        "stable": False,
        "explanation": None,
        "fallback_reason": None,
        "round_errors": None,
        "thinking": [*thinking, decision][:MAX_THINKING_STEPS],
    }


def _llm_result(baseline: Policy, proposals: list[Policy], explanations: list[str],
                errors: list[str], rounds: int, model: str, requested: str,
                thinking: list[JsonDict], generic_baseline: bool = False,
                proposal_explanations: list[str | None] | None = None) -> JsonDict:
    explanation = _pick_explanation(explanations)
    analysis: JsonDict = {
        "engine": "agent",
        "engine_version": ENGINE_VERSION,
        "requested_mode": requested,
        "model": model,
        "rounds": rounds,
        "round_errors": errors or None,
    }
    if generic_baseline:
        analysis["generic_baseline"] = True
    if proposals:
        chosen, agreement, chosen_key, keys = _majority(proposals)
        paired = [
            paired_explanation
            for key, paired_explanation in zip(keys, proposal_explanations or [])
            if paired_explanation and key == chosen_key
        ]
        explanation = _pick_explanation(paired) or explanation
        stable = agreement * 2 > rounds
        source = "llm-majority" if agreement > 1 else "llm-proposal"
        analysis.update({
            "mode": "llm",
            "policy_source": source,
            "valid_rounds": len(proposals),
            "agreement": agreement,
            "stable": stable,
            "explanation": explanation,
            "fallback_reason": None,
        })
        decision = _thinking_step(
            "harness", "decide", "多轮多数决策",
            f"{rounds} 轮中 {len(proposals)} 轮通过校验，{agreement} 轮提案一致"
            f"（{'达到' if stable else '未达'}严格过半）→ 采用"
            f"{'LLM 多轮多数' if source == 'llm-majority' else '有效 LLM 提案'}；"
            f"身份、接口范围与 TTL 以系统基线为准",
            status="ok",
        )
        analysis["thinking"] = [*thinking, decision][:MAX_THINKING_STEPS]
        return {"policy": chosen.model_dump(mode="json"), "analysis": analysis}
    if explanation is not None:
        analysis.update({
            "mode": "llm-explanation",
            "policy_source": "engine-baseline",
            "valid_rounds": 0,
            "agreement": 0,
            "stable": False,
            "explanation": explanation,
            "fallback_reason": None,
        })
        decision = _thinking_step(
            "harness", "decide", "沿用基线并采纳解释",
            f"{rounds} 轮中无有效策略提案，但提取到 {len(explanations)} 份策略解释 → "
            f"策略沿用规则引擎基线（llm-explanation）",
            status="info",
        )
        analysis["thinking"] = [*thinking, decision][:MAX_THINKING_STEPS]
        return {"policy": baseline.model_dump(mode="json"), "analysis": analysis}
    reason = "llm-error" if errors and all(code == "llm-error" for code in errors) else "invalid-proposals"
    analysis.update({
        "mode": "engine-fallback",
        "policy_source": "engine-baseline",
        "valid_rounds": 0,
        "agreement": 0,
        "stable": False,
        "explanation": None,
        "fallback_reason": reason,
    })
    failure = "多轮 LLM 调用均失败（llm-error）" if reason == "llm-error" else "LLM 提案均未通过校验门"
    decision = _thinking_step(
        "harness", "decide", "回退规则引擎基线",
        f"{failure} → 回退规则引擎基线（{reason}），保证返回确定性可部署结果",
        status="warn",
    )
    analysis["thinking"] = [*thinking, decision][:MAX_THINKING_STEPS]
    return {"policy": baseline.model_dump(mode="json"), "analysis": analysis}


def _vuln_facts(vuln: VulnRecord) -> JsonDict:
    return {
        "kind": "vulnerability",
        "vulnerability": {
            "vuln_id": vuln.vuln_id,
            "vuln_type": vuln.vuln_type,
            "title": vuln.title,
            "cwe": vuln.cwe,
            "target_host": vuln.target.host,
            "method": vuln.poc.method,
            "uri": vuln.poc.uri,
            "query": vuln.poc.query,
            "body": (vuln.poc.body or "")[:500],
            "description": (vuln.description or "")[:500],
        },
    }


def _normalize_source_context(value: object) -> JsonDict | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        code = value.strip()
        return {"code": code[:1600]} if code else None
    if not isinstance(value, dict):
        raise ValueError("source_context 必须是字符串或包含 code 字符串的对象")
    raw_code = value.get("code")
    if raw_code is None:
        return None
    if not isinstance(raw_code, str):
        raise ValueError("source_context.code 必须是字符串")
    if not raw_code.strip():
        return None
    result: JsonDict = {"code": raw_code.strip()[:1600]}
    for key in ("file", "line", "start_line", "end_line"):
        if value.get(key) not in (None, ""):
            result[key] = value[key]
    return result


def _finding_facts(scan: JsonDict, finding: JsonDict, vuln: VulnRecord | None,
                   source_context: JsonDict | None = None, generic_baseline: bool = False) -> JsonDict:
    facts: JsonDict = {"kind": "finding"}
    for key in ("project_id", "target_base_url", "target_status", "input_type"):
        if scan.get(key) is not None:
            facts[key] = scan[key]
    meta: JsonDict = {}
    for key in ("finding_id", "file", "line", "language", "vuln_type", "severity", "message",
                "route", "method", "status", "cwe", "excerpt"):
        value = finding.get(key)
        if value is None:
            continue
        meta[key] = value[:300] if key == "excerpt" and isinstance(value, str) else value
    facts["finding"] = meta
    if source_context:
        facts["source_context"] = source_context
    related = finding.get("related_locations")
    if isinstance(related, list) and related:
        facts["related_locations"] = related[:6]
    trace = finding.get("summary_trace")
    if isinstance(trace, list) and trace:
        facts["summary_trace"] = [str(step)[:300] for step in trace[:8]]
    if vuln is not None:
        facts["vulnerability"] = _vuln_facts(vuln)["vulnerability"]
    if generic_baseline:
        facts["baseline_kind"] = "generic-draft"
        facts["baseline_note"] = (
            "该漏洞类型暂无专门策略映射；基线为通用 draft 隔离策略"
            "（block_uri 路由隔离 + rasp_hook 运行时检测点），并非类型专用防护。"
        )
    return facts


def _finding_vuln(scan: JsonDict, finding: JsonDict, baseline: Policy) -> VulnRecord | None:
    confirmed = bool(finding.get("vuln")) or scan.get("input_type") == "vulnerability_json"
    if not confirmed:
        return None
    vuln = VulnRecord.model_validate(finding.get("vuln") or scan["vuln"])
    path = baseline.target_path or "/"
    vuln.poc.uri = urlunparse(urlparse(vuln.poc.uri)._replace(path=path))
    vuln.poc.method = baseline.target_method or "*"
    return vuln


def _generic_draft_baseline(scan: JsonDict, finding: JsonDict, override: JsonDict, ttl: int) -> Policy:
    """Build the generic draft baseline for a finding type without a strategy mapping."""
    from policyguard_engine.core.code_workflow import make_draft_policy, route_pattern

    path = override.get("path") or finding.get("route")
    method = (override.get("method") or finding.get("method") or "*").upper()
    if method not in {"*", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raise AnalysisFailure("INVALID_METHOD", "请求方法无效，请核对接口说明")
    if not path:
        path = "/__pending_route__/" + str(finding.get("finding_id") or "")
    try:
        route_pattern(path)
    except ValueError as exc:
        raise AnalysisFailure("INVALID_ROUTE", str(exc)) from exc
    scan_for_policy: JsonDict = {**scan, "target_base_url": str(scan.get("target_base_url") or "")}
    policy = make_draft_policy(scan_for_policy, finding, path, method, ttl)
    for rule in policy.rules:
        rule.conditions = scoped_conditions(rule.conditions, policy.target_path_pattern, policy.target_method)
    report = validate_policy(policy)
    if not report.integrity_passed or not report.conflict_free:
        raise AnalysisFailure("VALIDATION_FAILED", "通用 draft 基线策略完整性或冲突校验未通过")
    return policy


def _run_rounds(base_url: str, model: str, api_key: str | None, prompt: str,
                baseline: Policy, vuln: VulnRecord | None, rounds: int,
                thinking: list[JsonDict]) -> tuple[list[Policy], list[str | None], list[str], list[str]]:
    proposals: list[Policy] = []
    proposal_explanations: list[str | None] = []
    explanations: list[str] = []
    errors: list[str] = []
    # 各轮并发发起（每轮同 prompt、互不依赖），再按轮次顺序汇总，多数表决与思考轨迹顺序保持稳定。
    with ThreadPoolExecutor(max_workers=rounds, thread_name_prefix="pg-agent-llm") as pool:
        futures = [pool.submit(_propose_round, base_url, model, api_key, prompt, baseline, vuln)
                   for _ in range(rounds)]
        results: list[tuple[Policy | None, str | None, str | None, JsonDict]] = [
            future.result() for future in futures
        ]
    for round_no, (proposal, explanation, error, trace) in enumerate(results, 1):
        thinking.extend(_round_steps(round_no, model, trace))
        if explanation is not None:
            explanations.append(explanation)
        if proposal is not None:
            proposals.append(proposal)
            proposal_explanations.append(explanation)
        if error is not None:
            errors.append(error)
    return proposals, proposal_explanations, explanations, errors


def _analyze_vulnerability(payload: JsonDict, rounds: int, requested: str,
                           llm: tuple[str, str, str | None] | None) -> JsonDict:
    raw = payload.get("vuln")
    if not isinstance(raw, dict):
        raise ValueError("缺少 vuln 对象（VulnRecord JSON）")
    try:
        vuln = VulnRecord.model_validate(raw)
    except Exception as exc:
        raise ValueError("vuln 字段不完整或类型不正确") from exc
    baseline = generate_policy(vuln)
    thinking: list[JsonDict] = [
        _thinking_step(
            "harness", "input", "接收分析请求",
            f"分析对象：已确认漏洞 {vuln.vuln_id}（{vuln.vuln_type}，{vuln.poc.method.upper()} "
            f"{urlparse(vuln.poc.uri).path or '/'}）；请求模式 {requested}，LLM 轮数 {rounds}",
            status="info",
        ),
        _thinking_step(
            "harness", "facts", "整理输入事实",
            f"提取漏洞描述（{len(vuln.description or '')} 字符）、PoC 请求"
            f"（{vuln.poc.method.upper()} {urlparse(vuln.poc.uri).path or '/'}）与复现条件；"
            f"CWE {vuln.cwe or '未提供'}",
        ),
        _baseline_step(baseline, "规则引擎按漏洞类型映射生成基线策略"),
    ]
    if llm is None:
        return {"policy": baseline.model_dump(mode="json"), "analysis": _engine_analysis(requested, thinking)}
    base_url, model, api_key = llm
    facts = _vuln_facts(vuln)
    prompt = _build_prompt(facts, baseline)
    thinking.append(_prompt_step(facts, prompt))
    proposals, proposal_explanations, explanations, errors = _run_rounds(
        base_url, model, api_key, prompt, baseline, vuln, rounds, thinking
    )
    return _llm_result(baseline, proposals, explanations, errors, rounds, model, requested,
                       thinking, proposal_explanations=proposal_explanations)


def _analyze_finding(payload: JsonDict, rounds: int, requested: str,
                     llm: tuple[str, str, str | None] | None) -> JsonDict:
    scan = payload.get("scan")
    finding = payload.get("finding")
    if not isinstance(scan, dict) or not isinstance(finding, dict):
        raise ValueError("scan 与 finding 必须都是 JSON 对象")
    override = payload.get("override")
    if override is None:
        override = {}
    if not isinstance(override, dict):
        raise ValueError("override 必须是 JSON 对象")
    raw_context = payload.get("source_context")
    if raw_context is None:
        raw_context = finding.get("source_context")
    if raw_context is None:
        raw_context = finding.get("code_context")
    source_context = _normalize_source_context(raw_context)
    ttl = _parse_ttl(payload.get("ttl_hours", 72))
    baseline_item = generate_finding(scan, finding, override, ttl)
    generic_baseline = False
    if baseline_item.get("generation_status") == "failed":
        error = baseline_item.get("error") or {}
        code = str(error.get("code") or "GENERATION_FAILED")
        confirmed = bool(finding.get("vuln")) or scan.get("input_type") == "vulnerability_json"
        if code == "UNSUPPORTED_VULNERABILITY" and llm is not None and not confirmed:
            baseline = _generic_draft_baseline(scan, finding, override, ttl)
            generic_baseline = True
        else:
            raise AnalysisFailure(code, str(error.get("message") or "策略基线生成失败"))
    else:
        baseline = Policy.model_validate(baseline_item["policy"])
    thinking: list[JsonDict] = [
        _thinking_step(
            "harness", "input", "接收分析请求",
            f"分析对象：代码发现 {finding.get('file') or '未知文件'}:{finding.get('line') or '?'}"
            f"（{finding.get('vuln_type') or '未分类'}，接口 {finding.get('method') or '*'} "
            f"{finding.get('route') or '未指定'}，finding_id={finding.get('finding_id') or '—'}）；"
            f"请求模式 {requested}，LLM 轮数 {rounds}",
            status="info",
        ),
        _finding_facts_step(scan, finding, source_context, generic_baseline),
    ]
    if generic_baseline:
        types = "、".join(dict.fromkeys(rule.type for rule in baseline.rules))
        thinking.append(_thinking_step(
            "harness", "baseline", "生成通用 draft 隔离基线",
            f"该漏洞类型无专门策略映射 → 构造通用 draft 隔离基线（policy_id={baseline.policy_id}，"
            f"接口 {baseline.target_method or '*'} {baseline.target_path or '待补充'}，规则 {types}），"
            f"仅路由隔离 + RASP 检测点，并非类型专用防护",
            status="warn",
        ))
    else:
        thinking.append(_baseline_step(baseline, "规则引擎按漏洞类型映射生成基线策略"))
    if llm is None:
        return {"policy": baseline.model_dump(mode="json"), "analysis": _engine_analysis(requested, thinking)}
    vuln = _finding_vuln(scan, finding, baseline)
    base_url, model, api_key = llm
    facts = _finding_facts(scan, finding, vuln, source_context, generic_baseline)
    prompt = _build_prompt(facts, baseline)
    thinking.append(_prompt_step(facts, prompt))
    proposals, proposal_explanations, explanations, errors = _run_rounds(
        base_url, model, api_key, prompt, baseline, vuln, rounds, thinking
    )
    return _llm_result(baseline, proposals, explanations, errors, rounds, model, requested,
                       thinking, generic_baseline=generic_baseline, proposal_explanations=proposal_explanations)


def analyze_policy(payload: JsonDict) -> JsonDict:
    """Analyze one finding or confirmed vulnerability and return ``{policy, analysis}``."""
    if not isinstance(payload, dict):
        raise ValueError("请求体必须是 JSON 对象")
    kind = payload.get("kind")
    if kind is None:
        kind = "finding" if "finding" in payload else ("vulnerability" if "vuln" in payload else None)
    if kind not in {"finding", "vulnerability"}:
        raise ValueError("kind 必须是 finding 或 vulnerability")
    rounds = _parse_rounds(payload.get("rounds"))
    requested = _analysis_mode()
    raw_profile = payload.get("llm_profile")
    if raw_profile is not None and (not isinstance(raw_profile, str) or not raw_profile.strip()):
        raise ValueError("llm_profile 必须是非空字符串")
    llm = _llm_config(raw_profile if isinstance(raw_profile, str) else None)
    if requested == "llm" and llm is None:
        raise ValueError("PG_AGENT_ANALYSIS_MODE=llm 需要配置 PG_AGENT_LLM_BASE_URL 与 PG_AGENT_LLM_MODEL（或提供 llm_profile）")
    active_llm = llm if requested in {"auto", "llm"} else None
    if kind == "vulnerability":
        return _analyze_vulnerability(payload, rounds, requested, active_llm)
    return _analyze_finding(payload, rounds, requested, active_llm)


def _fallback_analysis(base_failed: bool, code: str, message: str) -> JsonDict:
    return {
        "engine": "agent", "used": False,
        "fallback": "none" if base_failed else "builtin",
        "error": {"code": code, "message": message},
    }


def enrich_finding_item(scan: JsonDict, finding: JsonDict, item: JsonDict,
                        override: JsonDict | None = None, ttl: int = 72) -> JsonDict:
    """Attach agent analysis/thinking to one engine finding item in place.

    Runs the same core as ``/api/v1/analyze/policy``. The analyzed policy replaces
    the engine baseline when the LLM proposed one (``mode=llm``) or when the baseline
    itself failed (unmapped finding recovered via the generic draft baseline). Any
    failure keeps the baseline and records an explicit fallback entry.
    """
    override = override if isinstance(override, dict) else {}
    baseline_failed = item.get("generation_status") == "failed"
    try:
        result = analyze_policy({
            "kind": "finding", "scan": scan, "finding": finding,
            "override": override, "ttl_hours": ttl,
        })
    except AnalysisFailure as exc:
        item["strategy_analysis"] = _fallback_analysis(baseline_failed, exc.code, exc.message)
        return item
    except Exception as exc:  # defensive: enrichment must never break generation
        item["strategy_analysis"] = _fallback_analysis(
            baseline_failed, "ANALYSIS_ERROR", f"{type(exc).__name__}: {exc}"
        )
        return item
    analysis: JsonDict = result["analysis"] if isinstance(result.get("analysis"), dict) else {}
    item["strategy_analysis"] = {"engine": "agent", "used": True, **analysis}
    if not baseline_failed and str(analysis.get("mode") or "engine") != "llm":
        return item
    return _adopt_analyzed_policy(scan, finding, item, override, result, baseline_failed)


def _adopt_analyzed_policy(scan: JsonDict, finding: JsonDict, item: JsonDict, override: JsonDict,
                           result: JsonDict, baseline_failed: bool) -> JsonDict:
    try:
        policy = Policy.model_validate(result["policy"])
    except Exception:
        item["strategy_analysis"] = _fallback_analysis(
            baseline_failed, "INVALID_ANALYZED_POLICY", "智能体返回的策略不符合 Policy IR 结构"
        )
        return item
    for rule in policy.rules:
        rule.conditions = scoped_conditions(rule.conditions, policy.target_path_pattern, policy.target_method)
    confirmed = bool(finding.get("vuln")) or scan.get("input_type") == "vulnerability_json"
    vuln = _finding_vuln(scan, finding, policy) if confirmed else None
    path = override.get("path") or finding.get("route")
    _, scope = resolve_target(str(scan.get("target_base_url") or ""))
    scope = str(finding.get("target_status") or scan.get("target_status") or scope)
    missing = ["target_base_url"] if scope == "placeholder" else []
    if not path:
        missing.append("target_path")
    alternatives = separate_covered_alternatives(policy)
    validation = validate_policy(policy, vuln)
    item.update(policy=policy.model_dump(mode="json"), validation=validation.model_dump(mode="json"),
                missing_fields=missing, alternative_rules=alternatives)
    labels = finding_information(item)
    item.update(vulnerability_label=labels["漏洞类型"], severity_label=labels["漏洞严重等级"])
    if not validation.integrity_passed or not validation.conflict_free:
        item.update(generation_status="failed", deployable=False, download_url=None,
                    error={"code": "VALIDATION_FAILED", "message": "策略完整性或冲突校验未通过，详见报告"})
        return item
    rendered, product_results = render_products(policy, missing)
    item["rendered"] = rendered
    item["product_results"] = product_results
    if not any(entry["status"] == "generated" for entry in product_results.values()):
        item.update(generation_status="failed", deployable=False, download_url=None,
                    error={"code": "NO_EFFECTIVE_CONFIGURATION", "message": "各目标产品均未产生有效防护配置"})
        return item
    item.pop("error", None)
    item.update(generation_status="template" if missing else "success", deployable=not missing)
    return item
