"""Error types and failure taxonomy shared by the client and orchestrator."""

from __future__ import annotations


class PolicyGuardError(Exception):
    """An HTTP-level rejection from PolicyGuard (or a transport failure)."""

    def __init__(self, status: int | None, message: str, body: object = None):
        self.status = status
        self.message = message
        self.body = body
        super().__init__(f"HTTP {status}: {message}" if status else message)

    @property
    def retryable(self) -> bool:
        return self.status is None or self.status in (408, 425, 429, 500, 502, 503, 504)


class TransportError(PolicyGuardError):
    def __init__(self, message: str):
        super().__init__(None, message)


# Failure message prefixes emitted by PolicyGuard (see app/core/defect_adapter.py).
PERMANENT_CODES = {
    "UNSUPPORTED_LANGUAGE",
    "UNSUPPORTED_DEFECT_TYPE",
    "SOURCE_FILE_TOO_LARGE",
    "SOURCE_ENCODING_ERROR",
    "INVALID_PROJECT_BINDING",
}
RETRYABLE_CODES = {
    "EXECUTION_TIMEOUT",
    "EXECUTION_INTERRUPTED",
}
INPUT_CODES = {
    "INVALID_SOURCE_PATH",
    "SOURCE_FILE_NOT_FOUND",
    "SOURCE_LINE_OUT_OF_RANGE",
}

SUGGESTIONS = {
    "UNSUPPORTED_LANGUAGE": "该语言暂无经过验证的生成支持，跳过并记录，不要重试。",
    "UNSUPPORTED_DEFECT_TYPE": "缺陷类型没有有效策略映射，补充 cweId 或更换缺陷来源；不要重试。",
    "SOURCE_FILE_TOO_LARGE": "单文件超过 2 MiB，缩小目标文件或拆分，交人工处理。",
    "SOURCE_ENCODING_ERROR": "源文件必须是 UTF-8，转换编码后重试一次。",
    "INVALID_SOURCE_PATH": "filePath 必须是相对 ZIP 根目录的 / 分隔路径，可由 agent 规范化后重试。",
    "SOURCE_FILE_NOT_FOUND": "ZIP 中找不到该路径，核对源码包与缺陷来源是否一致。",
    "SOURCE_LINE_OUT_OF_RANGE": "行号超出文件范围，需上游重新定位行号。",
    "INVALID_PROJECT_BINDING": "服务端 bindings.json 配置无效，交运维修正。",
    "EXECUTION_TIMEOUT": "任务超时，属可恢复错误，退避后重建任务。",
    "EXECUTION_INTERRUPTED": "服务重启打断了任务，退避后重建任务。",
}


def classify_failure(message: str) -> tuple[str, bool, str]:
    """Return (kind, retryable, suggestion) for a FAILED task message."""
    text = (message or "").strip()
    code = text.split(":", 1)[0].strip().upper()
    if code in RETRYABLE_CODES:
        return "transient", True, SUGGESTIONS.get(code, "可重试。")
    if code in PERMANENT_CODES:
        return "permanent", False, SUGGESTIONS.get(code, "不要重试。")
    if code in INPUT_CODES:
        return "input", False, SUGGESTIONS.get(code, "需要修正输入。")
    if text:
        return "unknown", False, "未识别的失败原因，记录后交人工判断。"
    return "unknown", False, "任务失败但没有返回原因，交人工判断。"
