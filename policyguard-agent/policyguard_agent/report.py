"""Run reports: machine-readable JSON plus an operator-facing Markdown summary."""

from __future__ import annotations

import json
from pathlib import Path

from .models import RunSummary, TaskOutcome


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _status_note(outcome: TaskOutcome) -> str:
    if outcome.status == "AWAITING_APPROVAL":
        return "可部署包已生成，等待人工审批；agent 不会自动下发。"
    if outcome.status == "TEMPLATE":
        missing = ", ".join(outcome.missing_fields) or "targetBaseUrl/targetPath"
        return f"待绑定模板，缺少 {missing}。"
    if outcome.status == "FAILED":
        if outcome.error_message and outcome.suggestion:
            return f"{outcome.error_message}；建议：{outcome.suggestion}"
        return outcome.error_message or outcome.suggestion
    if outcome.status == "TIMEOUT":
        return "客户端轮询超时，已尝试取消任务。"
    if outcome.status == "CANCELED":
        return "任务被取消。"
    if outcome.status == "ERROR":
        return outcome.error_message or "未预期错误。"
    if outcome.reused:
        return "复用此前成功结果（幂等账本命中）。"
    return ""


def write_report(summary: RunSummary, run_dir: str | Path, advisor_note: str | None = None) -> tuple[Path, Path]:
    root = Path(run_dir)
    root.mkdir(parents=True, exist_ok=True)

    payload = summary.to_dict()
    if advisor_note:
        payload["advisorNote"] = advisor_note
    json_path = root / "run_summary.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    counts = summary.counts
    lines = [
        "# PolicyGuard Agent 运行报告",
        "",
        f"- 运行 ID：`{summary.run_id}`",
        f"- 项目：`{summary.project_id}`",
        f"- 服务地址：`{summary.base_url}`",
        f"- 源码 ZIP：`{summary.source_zip}`",
        f"- 源码 SHA-256：`{summary.source_sha256}`",
        f"- 开始 / 结束：{summary.started_at} / {summary.finished_at}",
        f"- 配置：workers={summary.config.get('workers')}，approval={summary.config.get('approval')}，"
        f"task_timeout={summary.config.get('taskTimeout')}s，retries={summary.config.get('retries')}",
        "",
        "## 结果总览",
        "",
        "| 状态 | 数量 |",
        "| --- | ---: |",
    ]
    order = ["SUCCESS", "AWAITING_APPROVAL", "TEMPLATE", "FAILED", "TIMEOUT", "CANCELED", "ERROR", "total", "reused"]
    labels = {
        "SUCCESS": "成功（无需审批）",
        "AWAITING_APPROVAL": "成功待审批",
        "TEMPLATE": "待绑定模板",
        "FAILED": "失败",
        "TIMEOUT": "超时",
        "CANCELED": "取消",
        "ERROR": "错误",
        "total": "合计",
        "reused": "其中复用",
    }
    for key in order:
        if key in counts:
            lines.append(f"| {labels[key]} | {counts[key]} |")
    lines += [
        "",
        "## 逐条结果",
        "",
        "| 缺陷 | 文件 | 行 | 状态 | taskId | 可部署 | 说明 |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for item in summary.outcomes:
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(item.defect.defect_id),
                    _cell(item.defect.file_path),
                    str(item.defect.line_num),
                    _cell(item.status),
                    _cell(item.task_id or "-"),
                    "-" if item.deployable is None else ("是" if item.deployable else "否"),
                    _cell(_status_note(item)),
                ]
            )
            + " |"
        )

    attention = [o for o in summary.outcomes if o.status in ("AWAITING_APPROVAL", "TEMPLATE", "FAILED", "TIMEOUT", "ERROR")]
    lines += ["", "## 需要人工处理", ""]
    if attention:
        for item in attention:
            lines.append(
                f"- **{item.defect.defect_id}**（{item.status}）：{_status_note(item)}"
                + (f" 包目录：`{item.package_dir}`" if item.package_dir else "")
            )
    else:
        lines.append("- 无。")

    lines += [
        "",
        "## 产物",
        "",
        f"- 机器可读结果：`{json_path.name}`",
        "- 幂等账本：`ledger.sqlite`",
        "- 交付包：`packages/<defectId>/`（每条成功任务）",
        "- 可视化报告：`packages/<defectId>/防护报告.html`（PPT 风格单页 HTML，含思考过程）",
        "- 原生 PDF 报告：`packages/<defectId>/防护报告.pdf`（Agent 直接生成，可在 harness 内打开/下载，无需浏览器打印）",
        "",
        "## 安全声明",
        "",
        "- Agent 只生成临时防护配置与报告，**不自动连接或下发任何生产设备**。",
        "- `AWAITING_APPROVAL` 表示绑定信息齐全、包可交付，但加载、拦截效果与合法业务验证仍需人工完成。",
        "- `TEMPLATE` 表示缺少真实目标地址或路由，agent 不会猜测或伪造绑定信息。",
        "- 失败原因与建议逐条保留，可追溯；静态生成不等于漏洞可利用性证明。",
        "",
    ]
    if advisor_note:
        lines += ["## 模型审核提示", "", advisor_note, ""]

    md_path = root / "run_summary.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path
