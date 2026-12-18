"""Decision policies that make the runner an agent rather than a script.

The reference agent is deterministic: it decomposes the job, uses tools,
normalizes input, retries only transient failures, and stops at a human
approval gate before anything could be deployed. `LLMAdvisor` is an optional
hook for harnesses that want a model to narrate or escalate, but it is never
required for correctness.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

from .type_aliases import JsonDict


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Decision:
    action: str  # "retry" | "skip" | "escalate"
    reason: str


class FailurePolicy:
    def __init__(self, max_retries: int = 2):
        self.max_retries = max(0, max_retries)

    def decide(self, failure_kind: str, retryable: bool, attempts: int) -> Decision:
        if retryable and attempts <= self.max_retries:
            return Decision("retry", f"可恢复失败（{failure_kind}），第 {attempts} 次重试")
        if failure_kind == "input":
            return Decision("skip", "输入类错误，自动重试无意义，记录后交人工修正")
        if failure_kind == "permanent":
            return Decision("skip", "能力边界内的永久失败，跳过并记录")
        return Decision("escalate", "未识别失败，保留现场交人工判断")


class ApprovalPolicy:
    """Generation is automatic; anything deployable stops for a human."""

    def __init__(self, mode: str = "strict"):
        if mode not in ("strict", "report"):
            raise ValueError("approval mode must be strict or report")
        self.mode = mode

    def requires_approval(self, deployable: bool | None) -> bool:
        return self.mode == "strict" and bool(deployable)


class LLMAdvisor:
    """Optional OpenAI-compatible advisor; disabled unless configured."""

    def __init__(self, base_url: str | None, api_key: str | None, model: str | None):
        self.base_url = base_url
        self.api_key = api_key
        self.model = model

    @classmethod
    def from_env(cls, model: str | None = None) -> "LLMAdvisor":
        return cls(
            os.environ.get("PG_AGENT_LLM_BASE_URL"),
            os.environ.get("PG_AGENT_LLM_API_KEY"),
            model or os.environ.get("PG_AGENT_LLM_MODEL"),
        )

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model)

    def review(self, summary: JsonDict) -> str | None:
        """Return an operator-facing note, or None when disabled/unavailable."""
        if not self.enabled:
            return None
        base_url = self.base_url or ""
        model = self.model or ""
        try:
            import httpx

            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            prompt = (
                "你是临时防护配置交付的审核助手。下面是一次批量运行或交付包检查的结构化结果。"
                "请用中文给出 3 条以内的审核提示：哪些条目需要人工绑定、哪些失败需要上游修正、"
                "是否存在不应自动部署的条目。不要编造结果中没有的信息。\n\n"
                + str(summary)[:12000]
            )
            url = base_url.rstrip("/")
            if not url.endswith("/chat/completions"):
                url += "/chat/completions"
            response = httpx.post(
                url,
                headers=headers,
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0,
                },
                timeout=60.0,
            )
            response.raise_for_status()
            data = response.json()
            content = data["choices"][0]["message"]["content"]
            if not isinstance(content, str):
                return None
            return content
        except Exception as exc:
            logger.warning("LLM advisor request failed: %s", exc)
            return None
