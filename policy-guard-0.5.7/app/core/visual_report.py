"""PPT-style printable HTML visual report (self-contained, zero dependencies).

Renders one slide per finding: source excerpt, strategy-analysis result
(Harness + agent thinking trace), propagation path / PoC, WAF/API-gateway/RASP
defense cards, Policy IR rule table and rule-engine baseline vs agent
comparison. The page carries ``@page`` landscape print CSS and a print button
so the browser's print dialog exports a PDF copy without extra libraries.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any

VISUAL_REPORT_FILENAME = "防护报告.html"
VISUAL_REPORT_TITLE = "临时防护策略生成工具 · 防护分析报告"

VULNERABILITY_NAMES = {
    "sql_injection": "SQL注入", "xss": "跨站脚本", "rce": "远程代码执行",
    "ssrf": "服务端请求伪造", "path_traversal": "路径遍历", "file_upload": "任意文件上传",
    "csrf": "跨站请求伪造", "idor": "越权访问", "xxe": "XML外部实体注入",
    "ssti": "服务端模板注入", "nosql_injection": "NoSQL注入", "ldap_injection": "LDAP注入",
    "xpath_injection": "XPath注入", "crlf_injection": "回车换行注入",
    "open_redirect": "开放重定向", "clickjacking": "点击劫持", "deserialization": "不安全反序列化",
    "prototype_pollution": "原型链污染", "unauthorized_access": "未授权访问",
    "uninitialized_memory": "未初始化内存使用", "use_after_free": "释放后使用",
    "buffer_overflow": "缓冲区溢出",
    "integer_overflow": "整数溢出", "session_fixation": "会话固定",
    "sensitive_data_exposure": "敏感信息泄露", "weak_randomness": "弱随机数",
    "postmessage_origin": "postMessage来源校验缺失", "insecure_tls": "不安全TLS配置",
    "business_logic": "业务逻辑漏洞", "race_condition": "竞态条件",
    "redos": "正则表达式拒绝服务",
    "weak_authentication": "弱认证与会话校验", "weak_crypto": "弱密码学算法",
    "resource_exhaustion": "资源耗尽与异常恢复",
}
SEVERITY_NAMES = {
    "critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示",
    "informational": "提示",
}
SEVERITY_CLASSES = {
    "critical": "sev-critical", "high": "sev-high", "medium": "sev-medium",
    "low": "sev-low", "info": "sev-info", "informational": "sev-info",
}
STRATEGY_TYPE_LABELS = {
    "block_ip": "IP 封禁", "block_uri": "URI 阻断", "param_validate": "参数校验",
    "header_validate": "请求头校验", "rate_limit": "速率限制", "rasp_hook": "RASP 检测点",
    "response_filter": "响应处理", "allowlist": "访问鉴权",
}
ACTION_LABELS = {
    "deny": "拦截 deny", "allow": "放行 allow", "log": "仅记录 log", "sanitize": "净化 sanitize",
}
PRODUCT_SHORT = {"waf": "WAF", "rasp": "RASP", "api_gateway": "API 网关"}
STAGE_LABELS = {"request": "请求阶段", "response": "响应阶段", "runtime": "运行时"}
GENERATION_STATUS_LABELS = {"success": "已生成配置", "template": "待绑定模板", "failed": "生成失败"}
ANALYSIS_MODE_LABELS = {
    "engine": "规则基线（未调用 LLM）",
    "llm": "LLM 策略提案",
    "llm-explanation": "LLM 解释（策略沿用基线）",
    "engine-fallback": "回退引擎基线（LLM 不可用或提案未通过）",
}
POLICY_SOURCE_LABELS = {
    "engine-baseline": "0.5.7 规则引擎基线",
    "llm-proposal": "LLM 提案",
    "llm-majority": "LLM 多轮多数",
}
FALLBACK_REASON_LABELS = {
    "llm-error": "LLM 调用失败",
    "invalid-proposals": "LLM 提案未通过校验",
}
THINKING_ACTOR_LABELS = {"harness": "Harness", "agent": "智能体"}
THINKING_STATUS_LABELS = {"ok": "完成", "warn": "警告", "error": "失败", "info": "提示"}
PRODUCT_CARDS: tuple[tuple[str, str, str, str], ...] = (
    ("modsecurity", "waf", "WAF · ModSecurity", "请求入口拦截（SecRule）"),
    ("apisix", "api_gateway", "API 网关 · APISIX", "路由层隔离（插件 JSON）"),
    ("openrasp", "rasp", "RASP · OpenRASP", "运行时检测点（JS 插件）"),
)
_LINE_RE = re.compile(r"^\s*(\d+):\s?(.*)$")

_CSS = """
:root{color-scheme:light;--ink:#162338;--muted:#5f6f85;--line:#d9e3f0;--blue:#2856d9;--card:#fff;--agent:#1f7a5c}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:#e9eef6;color:var(--ink);font:12px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei","Noto Sans CJK SC",sans-serif;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.report{max-width:1180px;margin:0 auto;padding:24px 20px 32px}
.print-button{flex:0 0 auto;padding:6px 12px;border:0;border-radius:8px;background:var(--blue);color:#fff;font-weight:700;font-size:11.5px;cursor:pointer;box-shadow:0 3px 10px rgba(40,86,217,.25)}
.report-nav{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;padding:8px 18px;background:rgba(255,255,255,.94);border-bottom:1px solid #d7e2f0;backdrop-filter:blur(8px);box-shadow:0 2px 10px rgba(41,70,101,.06)}
.report-nav .nav-brand{font-weight:800;font-size:12.5px;color:#1f3656;white-space:nowrap}
.report-nav .nav-links{display:flex;gap:4px;overflow-x:auto;flex:1 1 auto;scrollbar-width:none}
.report-nav .nav-links a{padding:4px 9px;border-radius:999px;color:#48607f;text-decoration:none;font-size:11px;white-space:nowrap}
.report-nav .nav-links a:hover{background:#eef4ff;color:#2856b5}
.report-nav .nav-links a.active{background:#e3ecfb;color:#1f4fae;font-weight:700}
.report-overview{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:14px;box-shadow:0 6px 18px rgba(41,70,101,.06)}
.verdict-banner{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:4px}
.verdict-badge{display:inline-flex;align-items:center;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:800;letter-spacing:.2px}
.verdict-badge.ok{background:#e6f5ec;color:#1f6b49}
.verdict-badge.warn{background:#fff3df;color:#93600d}
.verdict-badge.error{background:#ffecee;color:#a92935}
.verdict-summary{margin:0;color:#2b415f;font-size:11.5px;line-height:1.7;overflow-wrap:anywhere}
.overview-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:6px;margin-top:9px}
.chapter-no{display:inline-flex;align-items:center;justify-content:center;min-width:22px;height:20px;padding:0 6px;border-radius:6px;background:#1f3656;color:#fff;font-size:10px;font-weight:800;letter-spacing:.4px}
.section-title{display:flex;align-items:center;gap:8px;margin:0 0 8px;font-size:13.5px;color:#1f3656}
.cite{display:inline-flex;margin-left:6px;padding:0 6px;border:1px solid #cfe0f5;border-radius:999px;background:#f3f8ff;color:#2558b0;font-size:9.5px;font-weight:700;text-decoration:none;vertical-align:1px;cursor:pointer}
.cite:hover{background:#e3eefc}
.copy-wrap{position:relative}
.copy-wrap .actions{position:absolute;top:5px;right:5px;z-index:2;display:flex;gap:3px}
.copy-btn,.expand-btn{padding:2px 7px;border:1px solid #d5e0ee;border-radius:6px;background:rgba(255,255,255,.92);color:#3f5a7c;font-size:9.5px;font-weight:700;cursor:pointer}
.copy-wrap pre.config-excerpt{padding-right:86px}
.copy-btn:hover,.expand-btn:hover{background:#eef4ff;color:#2558b0}
.copy-btn.done{background:#e6f5ec;color:#1f6b49;border-color:#bfe3cf}
.hash-chip{display:inline-block;margin-left:5px;padding:0 5px;border-radius:4px;background:#eef2f7;color:#5d6c81;font:9px ui-monospace,SFMono-Regular,Consolas,monospace}
pre[data-lang] .tok-k{color:#b52b46;font-weight:700}
pre[data-lang] .tok-s{color:#0a6e4a}
pre[data-lang] .tok-c{color:#7d8a9d;font-style:italic}
pre[data-lang] .tok-n{color:#2856d9}
pre[data-lang] .tok-v{color:#7a3db8}
.manifest-table{width:100%;border-collapse:collapse;font-size:10px}
.manifest-table th{padding:5px 6px;text-align:left;background:#f1f5fb;color:var(--muted);font-size:9.5px}
.manifest-table td{padding:5px 6px;border-top:1px solid #e6ecf4;vertical-align:top;overflow-wrap:anywhere}
.manifest-table code{font:9.5px ui-monospace,SFMono-Regular,Consolas,monospace;color:#2c4666}
.state-chip{display:inline-flex;padding:1px 6px;border-radius:5px;font-size:9.5px;font-weight:700}
.state-chip.frozen{background:#e6f5ec;color:#1f6b49}
.state-chip.packaged{background:#e7f1ff;color:#2358b0}
.state-chip.truncated{background:#fff3df;color:#83530d}
.report-manifest{margin-bottom:12px}
dialog#config-dialog{max-width:min(920px,92vw);width:100%;border:1px solid #cfdaea;border-radius:12px;padding:0;box-shadow:0 20px 60px rgba(20,40,80,.28)}
dialog#config-dialog::backdrop{background:rgba(22,35,56,.45)}
.dialog-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 12px;border-bottom:1px solid #e1e9f3;background:#f7f9fd}
.dialog-head strong{font-size:12px}
.dialog-close{padding:3px 9px;border:1px solid #d5e0ee;border-radius:6px;background:#fff;color:#3f5a7c;font-size:10px;font-weight:700;cursor:pointer}
.dialog-body{margin:0;padding:12px;max-height:70vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:10.5px/1.6 ui-monospace,SFMono-Regular,Consolas,monospace;color:#2c4666;background:#f6f9fc}
.report-header{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:14px}
.eyebrow{margin:0 0 3px;color:var(--blue);font-size:10px;font-weight:700;letter-spacing:1px}
.report-header h1{margin:0;font-size:22px;line-height:1.3;letter-spacing:-.3px}
.revision{margin-left:10px;font-size:12px;font-weight:600;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.meta{margin:4px 0 0;color:var(--muted);font-size:11px}
.badge-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.badge{display:inline-flex;align-items:center;padding:2px 8px;border-radius:20px;font-size:10px;font-weight:700;white-space:nowrap;background:#eef2f7;color:#5d6c81}
.badge.agent{background:#e7f1ff;color:#2358b0}
.badge.builtin{background:#eef2f7;color:#5d6c81}
.badge.fallback,.badge.warn,.badge.status-template{background:#fff3df;color:#93600d}
.badge.ok,.badge.status-success{background:#e6f5ec;color:#23684a}
.badge.error,.badge.status-failed{background:#ffecee;color:#a92935}
.slide{background:#f7f9fd;border:1px solid #d7e2f0;border-radius:14px;padding:14px;margin-bottom:16px;box-shadow:0 6px 18px rgba(41,70,101,.07)}
.slide-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.slide-index{padding:2px 8px;border-radius:6px;background:#e3ecfb;color:#2856b5;font-size:10px;font-weight:700}
.slide-title{margin:0;font-size:15px;line-height:1.4}
.severity{display:inline-block;margin-left:4px;padding:1px 7px;border-radius:5px;font-size:10px;font-weight:700;vertical-align:1px}
.severity.sev-critical,.severity.sev-high{background:#ffecee;color:#ad3944}
.severity.sev-medium{background:#fff3df;color:#93600d}
.severity.sev-low{background:#e9f1ff;color:#3968ad}
.severity.sev-info{background:#eef2f7;color:#5a6a7f}
.slide-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:11px 12px;min-width:0}
.width-2{grid-column:1/-1}
.card h2{margin:0;font-size:12.5px;color:#1f3656}
.card h3{margin:0;font-size:12px;color:#1f3656}
.card-heading{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:7px}
.card-sub{display:block;margin-top:2px;color:var(--muted);font-size:10px;font-weight:500;overflow-wrap:anywhere}
.card-note{margin:0 0 7px;color:var(--muted);font-size:10.5px;overflow-wrap:anywhere}
.code-block{padding:8px 0;border:1px solid #dde6f1;border-radius:8px;background:#f6f9fc;overflow:hidden}
.code-line{display:flex;align-items:baseline;gap:8px;padding:0 9px;font:11px/1.7 ui-monospace,SFMono-Regular,Consolas,monospace;color:#2c3e55;white-space:pre-wrap;overflow-wrap:anywhere}
.code-line .ln{flex:0 0 30px;text-align:right;color:#93a1b4;user-select:none}
.code-line code{flex:1 1 auto;min-width:0;font:inherit}
.code-line.hit{background:#fff0f1;box-shadow:inset 3px 0 0 #d64553}
.code-line.sink{background:#fff8e8;box-shadow:inset 3px 0 0 #d19a2c}
.line-tag{flex:0 0 auto;padding:0 5px;border-radius:4px;font:9px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;font-weight:700}
.hit-tag{background:#f8d7db;color:#a92935}
.sink-tag{background:#f6e3bd;color:#83530d}
.fact-list{margin:8px 0 0;padding-left:16px;font-size:11px;color:#3d516b}
.fact-list li{margin:2px 0;overflow-wrap:anywhere}
.fact-list code,.poc-box code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.fact-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:6px;margin:6px 0 8px}
.fact{padding:6px 8px;border:1px solid #e3eaf4;border-radius:7px;background:#f8fafd}
.fact span{display:block;color:var(--muted);font-size:9.5px}
.fact strong{display:block;font-size:10.5px;color:#2b415f;overflow-wrap:anywhere}
.explanation{margin:7px 0;padding:8px 10px;border:1px dashed #c9d8ef;border-radius:8px;background:#f5f9ff}
.explanation span{display:block;margin-bottom:2px;color:#4d6a96;font-size:9.5px;font-weight:700}
.explanation p{margin:0;font-size:11px;line-height:1.7;color:#2b415f;white-space:pre-wrap;overflow-wrap:anywhere}
.thinking-block{margin-top:9px}
.thinking-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;font-size:11px;color:#35578c}
.thinking-head span{color:var(--muted);font-size:10px;font-weight:500}
.thinking-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:5px}
.thinking-step{padding:6px 8px;border:1px solid #e1e9f3;border-left:3px solid #8fa8dc;border-radius:6px;background:#f8fafd}
.thinking-step.agent{border-left-color:var(--agent);background:#f5fbf8}
.thinking-step.warn{border-left-color:#d19a2c;background:#fffaf1}
.thinking-step.error{border-left-color:#c04552;background:#fff6f6}
.thinking-step-head{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.actor{display:inline-flex;padding:0 6px;border-radius:20px;font-size:9px;font-weight:700;background:#e7eefb;color:#2856b5}
.actor.agent{background:#e1f3e9;color:#22684a}
.thinking-step-head strong{font-size:10.5px;color:#2b415f}
.step-meta{color:#7b8798;font-size:9.5px}
.step-status{margin-left:auto;font-size:9.5px;font-weight:700;color:#55708f}
.step-status.ok{color:#28613f}
.step-status.warn{color:#93600d}
.step-status.error{color:#a92935}
.step-detail{margin:3px 0 0;font-size:10.5px;line-height:1.6;color:#41546f;overflow-wrap:anywhere}
.step-output{margin:4px 0 0;padding:6px 7px;border:1px solid #e1e8f0;border-radius:5px;background:#fff;white-space:pre-wrap;overflow-wrap:anywhere;font:9.5px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;color:#35506c;max-height:140px;overflow:auto}
.step-reasoning{margin:4px 0 0;font-size:9.5px}
.step-reasoning summary{cursor:pointer;color:#315b9d;font-weight:600}
.step-reasoning pre{margin:4px 0 0;padding:6px 7px;border:1px solid #e1e8f0;border-radius:5px;background:#fff;white-space:pre-wrap;overflow-wrap:anywhere;font:9.5px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;color:#4c5f78;max-height:180px;overflow:auto}
.empty-note{padding:8px 10px;border-radius:7px;background:#f3f6fa;color:var(--muted);font-size:10.5px}
.notice{margin-top:7px;padding:7px 9px;border-radius:7px;font-size:10.5px;line-height:1.65;overflow-wrap:anywhere}
.notice.ok{background:#eaf7ef;color:#28613f}
.notice.warn{background:#fff5e6;color:#83530d}
.notice.error{background:#ffecee;color:#a92935}
.notice.info{background:#edf4ff;color:#315b9d}
.flow-line{display:flex;align-items:flex-start;gap:8px;margin-bottom:7px}
.flow-label{flex:0 0 auto;padding:1px 7px;border-radius:5px;background:#e3ecfb;color:#2856b5;font-size:10px;font-weight:700}
.flow-steps{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.flow-step{padding:1px 6px;border:1px solid #d8e3f2;border-radius:5px;background:#f8fbff;font-size:10px;color:#2c4666;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
.flow-arrow{color:#7f93ad;font-weight:700}
.related-list{list-style:none;margin:0 0 7px;padding:0;display:flex;flex-wrap:wrap;gap:5px}
.related-list li{display:flex;align-items:center;gap:5px;font-size:10px}
.role-chip{padding:1px 6px;border-radius:5px;background:#fff3df;color:#83530d;font-size:9.5px;font-weight:700}
.poc-box{padding:8px 10px;border:1px solid #dde6f1;border-radius:8px;background:#f8fafd}
.sub-head{margin-bottom:4px;color:#4d6a96;font-size:10px;font-weight:700}
.poc-row{display:flex;gap:8px;margin:2px 0;font-size:10.5px;overflow-wrap:anywhere}
.poc-row>span:first-child{flex:0 0 66px;color:var(--muted);font-weight:600}
.poc-row code{font-size:10px;color:#2c4666;white-space:pre-wrap;overflow-wrap:anywhere}
.products-row{grid-column:1/-1;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.product-card{display:flex;flex-direction:column}
.product-rules{list-style:none;margin:0 0 6px;padding:0;display:flex;flex-direction:column;gap:5px}
.product-rules li{padding:6px 8px;border:1px solid #e3eaf4;border-radius:7px;background:#f8fafd}
.rule-line{display:flex;align-items:center;gap:5px;flex-wrap:wrap}
.rule-line strong{font-size:10px;overflow-wrap:anywhere}
.rule-cond{margin-top:3px;font:9.5px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;color:#4c5f78;overflow-wrap:anywhere}
.type-chip{display:inline-flex;padding:1px 6px;border-radius:5px;background:#e7f1ff;color:#2358b0;font-size:9.5px;font-weight:700;white-space:nowrap}
.action-chip{display:inline-flex;padding:1px 6px;border-radius:5px;font-size:9.5px;font-weight:700;white-space:nowrap;background:#eef2f7;color:#50617a}
.action-chip.deny{background:#ffecee;color:#a92935}
.action-chip.allow{background:#eaf7ef;color:#28613f}
.action-chip.sanitize{background:#fff3df;color:#83530d}
.config-excerpt{margin:4px 0 0;padding:7px 8px;border:1px solid #dde6f1;border-radius:7px;background:#f6f9fc;white-space:pre-wrap;overflow-wrap:anywhere;font:9.5px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;color:#2c4666;max-height:168px;overflow:auto}
.note-list{margin:0 0 5px;padding-left:15px;font-size:10px;color:#3d516b}
.rules-table{width:100%;border-collapse:collapse;font-size:10px}
.rules-table th{padding:5px 6px;text-align:left;background:#f1f5fb;color:var(--muted);font-size:9.5px;font-weight:700}
.rules-table td{padding:5px 6px;border-top:1px solid #e6ecf4;vertical-align:top;overflow-wrap:anywhere}
.rules-table td code{font:9.5px ui-monospace,SFMono-Regular,Consolas,monospace;color:#2c4666}
.rules-table th.col-priority,.rules-table td.col-priority{white-space:nowrap;text-align:right}
.raw-code{display:block;margin-top:1px;color:#8a97a8;font:9px ui-monospace,SFMono-Regular,Consolas,monospace}
.issue-list{margin:6px 0 0;padding-left:16px;font-size:10px;color:#8c5223}
.compare-row{grid-column:1/-1;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.compare-card.baseline{border-top:3px solid #8fa4c4}
.compare-card.agent{border-top:3px solid var(--agent)}
.error-card{border-color:#f0c6cd;background:#fff8f8}
.report-footer{margin-top:12px;color:#7d8a9d;font-size:10px;text-align:center}
.warnings-card{margin-bottom:12px}
@media(max-width:760px){.slide-grid,.products-row,.compare-row{grid-template-columns:1fr}}
@media print{
@page{size:A4 landscape;margin:9mm}
body{background:#fff;font-size:9.5pt}
.report{max-width:none;padding:0}
.no-print{display:none!important}
.slide{background:#fff;box-shadow:none;border-color:#cfd9e8;break-inside:avoid;page-break-inside:avoid;page-break-after:always;margin-bottom:0}
.slide:last-of-type{page-break-after:auto}
.card{break-inside:avoid;page-break-inside:avoid}
.step-output,.step-reasoning pre,.config-excerpt{max-height:none;overflow:visible}
}
"""


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _clip(value: object, limit: int) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _vuln_type(item: dict[str, Any], finding: dict[str, Any]) -> object:
    policy = _as_dict(item.get("policy"))
    return policy.get("vuln_type") or finding.get("vuln_type") or ""


def _severity_raw(finding: dict[str, Any]) -> object:
    vuln = _as_dict(finding.get("vuln"))
    return finding.get("severity") or vuln.get("severity") or ""


def _vuln_label(value: object) -> str:
    return VULNERABILITY_NAMES.get(str(value or ""), "未分类")


def _engine_info(item: dict[str, Any]) -> tuple[str, str, str]:
    """Return ``(css_kind, label, detail)`` mirroring the web UI ``engineInfo``."""
    analysis = item.get("strategy_analysis")
    if not isinstance(analysis, dict) or not analysis:
        return "builtin", "内置规则引擎", "本次未使用智能体核心算法"
    error = _as_dict(analysis.get("error"))
    if analysis.get("used") is False:
        message = str(error.get("message") or "智能体不可用，已回退内置算法")
        code = str(error.get("code") or "")
        return "fallback", "智能体回退 · 内置", f"{code}：{message}" if code else message
    mode = str(analysis.get("mode") or "engine")
    labels = {
        "llm": "智能体 · LLM 提案", "llm-explanation": "智能体 · LLM 解释",
        "engine": "智能体 · 规则基线", "engine-fallback": "智能体 · 回退基线",
    }
    parts: list[str] = []
    if analysis.get("model"):
        parts.append(f"模型 {analysis['model']}")
    if analysis.get("rounds"):
        parts.append(f"{analysis['rounds']} 轮（有效 {analysis.get('valid_rounds') or 0}，"
                     f"一致 {analysis.get('agreement') or 0}）")
    source = analysis.get("policy_source")
    if source:
        parts.append(f"来源 {POLICY_SOURCE_LABELS.get(str(source), str(source))}")
    if analysis.get("generic_baseline") is True:
        parts.append("通用 draft 基线（无专门映射）")
    reason = analysis.get("fallback_reason")
    if reason:
        parts.append(f"回退原因 {FALLBACK_REASON_LABELS.get(str(reason), str(reason))}")
    kind = "fallback" if mode == "engine-fallback" else "agent"
    return kind, labels.get(mode, "智能体分析"), "；".join(parts) or "智能体策略分析"


def _sink_lines(finding: dict[str, Any]) -> set[int]:
    lines: set[int] = set()
    own_file = finding.get("file")
    for location in _as_list(finding.get("related_locations")):
        if not isinstance(location, dict):
            continue
        if location.get("file") not in (None, "", own_file):
            continue
        raw_line = location.get("line")
        if raw_line is None or isinstance(raw_line, bool):
            continue
        try:
            lines.add(int(str(raw_line)))
        except ValueError:
            continue
    return lines


def _source_card(item: dict[str, Any], finding: dict[str, Any], index: int = 1) -> str:
    vuln_label = _vuln_label(_vuln_type(item, finding))
    severity_key = str(_severity_raw(finding) or "").strip().lower()
    severity = SEVERITY_NAMES.get(severity_key, "未评级")
    file_name = str(finding.get("file") or "未知文件")
    line_no = finding.get("line")
    ctx = _as_dict(finding.get("source_context"))
    code = ctx.get("code")
    has_code = isinstance(code, str) and bool(code.strip())
    cite = f'<a class="cite" href="#ev-{index}-source" title="定位到证据清单">证据</a>' if has_code else ""
    parts = ['<section class="card source-card">']
    parts.append(
        '<h2>源码节选' + cite +
        f'<span class="card-sub">{_esc(file_name)}:{_esc(line_no if line_no is not None else "?")} · '
        f'{_esc(vuln_label)} · {_esc(severity)}</span></h2>'
    )
    if isinstance(code, str) and code.strip():
        start, end = ctx.get("start_line"), ctx.get("end_line")
        span = f"行 {start}-{end}" if start and end else ""
        location_note = f"代码块 {file_name}: {line_no}" + (f"（{span}，保留原行号；…为省略）" if span else "（保留原行号；…为省略）")
        parts.append(f'<p class="card-note">{_esc(location_note)}</p>')
        sink = _sink_lines(finding)
        rows: list[str] = []
        matched = False
        for raw_line in code.splitlines():
            match = _LINE_RE.match(raw_line)
            if not match:
                rows.append(f'<div class="code-line"><span class="ln">·</span><code>{_esc(raw_line)}</code></div>')
                continue
            number = int(match.group(1))
            text = match.group(2)
            if line_no == number:
                matched = True
                rows.append(f'<div class="code-line hit"><span class="ln">{number}</span>'
                            f'<code>{_esc(text)}</code><span class="line-tag hit-tag">命中行</span></div>')
            elif number in sink:
                rows.append(f'<div class="code-line sink"><span class="ln">{number}</span>'
                            f'<code>{_esc(text)}</code><span class="line-tag sink-tag">sink</span></div>')
            else:
                rows.append(f'<div class="code-line"><span class="ln">{number}</span>'
                            f'<code>{_esc(text)}</code></div>')
        if not matched and line_no is not None:
            parts.append('<p class="card-note">命中行不在节选范围内，请结合完整源码核对。</p>')
        parts.append(f'<div class="code-block" id="ev-{index}-source">' + "".join(rows) + "</div>")
    else:
        parts.append('<div class="empty-note">未附带源码上下文（仅使用漏洞 JSON 输入或未启用源码片段增强时出现）。</div>')
    bullets: list[str] = []
    if finding.get("message"):
        bullets.append(f"<li><strong>问题描述：</strong>{_esc(finding.get('message'))}</li>")
    if finding.get("rule_id"):
        bullets.append(f"<li><strong>命中规则：</strong>{_esc(finding.get('rule_id'))}</li>")
    bullets.append(
        f"<li><strong>问题位置：</strong><code>{_esc(file_name)}:"
        f"{_esc(line_no if line_no is not None else '?')}</code></li>"
    )
    if finding.get("route"):
        bullets.append(
            f"<li><strong>受影响接口：</strong><code>{_esc(finding.get('method') or '*')} "
            f"{_esc(finding.get('route'))}</code></li>"
        )
    for location in _as_list(finding.get("related_locations"))[:6]:
        if isinstance(location, dict):
            bullets.append(
                f"<li><strong>{_esc(location.get('role') or '关联位置')}：</strong>"
                f"<code>{_esc(location.get('file') or '')}:{_esc(location.get('line') or '')}</code></li>"
            )
    parts.append('<ul class="fact-list">' + "".join(bullets) + "</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _thinking_html(analysis: dict[str, Any]) -> str:
    steps = [step for step in _as_list(analysis.get("thinking")) if isinstance(step, dict)]
    if not steps:
        return ""
    harness = sum(1 for step in steps if step.get("actor") == "harness")
    agent = sum(1 for step in steps if step.get("actor") == "agent")
    out = [
        '<div class="thinking-block"><div class="thinking-head"><strong>思考过程</strong>'
        f'<span>Harness 编排 {harness} 步 · 智能体推理 {agent} 步</span></div><ol class="thinking-list">'
    ]
    for step in steps:
        actor = "agent" if step.get("actor") == "agent" else "harness"
        status = str(step.get("status") or "info")
        if status not in {"ok", "warn", "error", "info"}:
            status = "info"
        meta: list[str] = []
        if step.get("model"):
            meta.append(str(step["model"]))
        duration = step.get("duration_ms")
        if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
            meta.append(f"{duration} ms")
        out.append(
            f'<li class="thinking-step {actor} {status}"><div class="thinking-step-head">'
            f'<span class="actor {actor}">{_esc(THINKING_ACTOR_LABELS.get(actor, actor))}</span>'
            f'<strong>{_esc(step.get("title") or "步骤")}</strong>'
            f'<span class="step-meta">{_esc(" · ".join(meta))}</span>'
            f'<span class="step-status {status}">{_esc(THINKING_STATUS_LABELS.get(status, status))}</span></div>'
        )
        if step.get("detail"):
            out.append(f'<p class="step-detail">{_esc(step["detail"])}</p>')
        if step.get("output"):
            out.append(f'<pre class="step-output">{_esc(step["output"])}</pre>')
        if step.get("reasoning"):
            out.append(f'<details class="step-reasoning"><summary>模型推理节选</summary>'
                       f'<pre>{_esc(step["reasoning"])}</pre></details>')
        out.append("</li>")
    out.append("</ol></div>")
    return "".join(out)


def _analysis_card(item: dict[str, Any]) -> str:
    kind, label, detail = _engine_info(item)
    analysis = item.get("strategy_analysis")
    parts = ['<section class="card analysis-card">',
             f'<div class="card-heading"><h2>综合分析结果</h2><span class="badge {kind}">{_esc(label)}</span></div>']
    if not isinstance(analysis, dict) or not analysis:
        parts.append('<div class="empty-note">本次使用内置规则引擎（未启用智能体核心算法）；'
                     '配置由 0.5.7 规则引擎直接生成并完成校验。</div>')
        validation = _as_dict(item.get("validation"))
        if validation:
            parts.append(
                '<div class="badge-row" style="margin-top:7px">'
                f'<span class="badge {"ok" if validation.get("integrity_passed") else "error"}">'
                f'完整性{"通过" if validation.get("integrity_passed") else "未通过或待检查"}</span>'
                f'<span class="badge {"ok" if validation.get("conflict_free") else "error"}">'
                f'{"未发现规则冲突" if validation.get("conflict_free") else "存在冲突或待检查"}</span>'
                '</div>'
            )
        parts.append("</section>")
        return "\n".join(parts)
    if detail:
        parts.append(f'<p class="card-note">{_esc(detail)}</p>')
    grid: list[str] = []

    def add_fact(name: str, value: object) -> None:
        if value is None or value == "":
            return
        grid.append(f'<div class="fact"><span>{_esc(name)}</span><strong>{_esc(value)}</strong></div>')

    mode = analysis.get("mode")
    if mode:
        add_fact("分析模式", ANALYSIS_MODE_LABELS.get(str(mode), str(mode)))
    source = analysis.get("policy_source")
    if source:
        add_fact("策略来源", POLICY_SOURCE_LABELS.get(str(source), str(source)))
    if analysis.get("generic_baseline") is True:
        add_fact("基线类型", "通用 draft（无专门映射）")
    add_fact("模型", analysis.get("model"))
    if mode in {"llm", "llm-explanation", "engine-fallback"} and analysis.get("rounds") is not None:
        stable = "稳定" if analysis.get("stable") else "未达严格过半"
        add_fact("多轮结果", f"{analysis.get('rounds')} 轮 · 有效 {analysis.get('valid_rounds') or 0} · "
                            f"一致 {analysis.get('agreement') or 0} · {stable}")
    reason = analysis.get("fallback_reason")
    if reason:
        add_fact("回退原因", FALLBACK_REASON_LABELS.get(str(reason), str(reason)))
    error = _as_dict(analysis.get("error"))
    if error:
        add_fact("回退错误", f"{error.get('code') or 'ERROR'}：{error.get('message') or '已回退内置算法'}")
    round_errors = _as_list(analysis.get("round_errors"))
    if round_errors:
        add_fact("逐轮问题", "、".join(str(code) for code in round_errors))
    if grid:
        parts.append('<div class="fact-grid">' + "".join(grid) + "</div>")
    explanation = analysis.get("explanation")
    if isinstance(explanation, str) and explanation.strip():
        parts.append(f'<div class="explanation"><span>策略解释</span><p>{_esc(explanation.strip())}</p></div>')
    parts.append(_thinking_html(analysis))
    parts.append("</section>")
    return "\n".join(parts)


def _propagation_card(finding: dict[str, Any]) -> str:
    parts = ['<section class="card width-2 propagation-card">', "<h2>问题传播路径与 PoC</h2>"]
    trace = finding.get("summary_trace")
    related = finding.get("related_locations")
    vuln = finding.get("vuln") if isinstance(finding.get("vuln"), dict) else None
    has_any = False
    if isinstance(trace, list) and trace:
        has_any = True
        steps = [str(step) for step in trace[:8]]
        flow = '<span class="flow-arrow">→</span>'.join(
            f'<span class="flow-step">{_esc(step)}</span>' for step in steps
        )
        parts.append(f'<div class="flow-line"><span class="flow-label">传播路径</span>'
                     f'<div class="flow-steps">{flow}</div></div>')
    if isinstance(related, list) and related:
        items = []
        for location in related[:6]:
            if isinstance(location, dict):
                items.append(
                    f'<li><span class="role-chip">{_esc(location.get("role") or "位置")}</span>'
                    f'<code>{_esc(location.get("file") or "")}:{_esc(location.get("line") or "")}</code></li>'
                )
        if items:
            has_any = True
            parts.append('<ul class="related-list">' + "".join(items) + "</ul>")
    if vuln:
        poc = _as_dict(vuln.get("poc"))
        rows: list[str] = []
        if poc.get("method") or poc.get("uri"):
            rows.append(f'<div class="poc-row"><span>请求</span><code>{_esc(poc.get("method") or "*")} '
                        f'{_esc(poc.get("uri") or "")}</code></div>')
        if poc.get("query"):
            rows.append(f'<div class="poc-row"><span>Query</span><code>{_esc(_clip(poc.get("query"), 300))}</code></div>')
        if poc.get("body"):
            rows.append(f'<div class="poc-row"><span>Body</span><code>{_esc(_clip(poc.get("body"), 300))}</code></div>')
        if vuln.get("title"):
            rows.append(f'<div class="poc-row"><span>漏洞标题</span><span>{_esc(vuln.get("title"))}</span></div>')
        if vuln.get("description"):
            rows.append(f'<div class="poc-row"><span>漏洞描述</span><span>{_esc(_clip(vuln.get("description"), 300))}</span></div>')
        if rows:
            has_any = True
            parts.append('<div class="poc-box"><div class="sub-head">PoC 示例（已确认漏洞输入）</div>'
                         + "".join(rows) + "</div>")
    if not has_any:
        parts.append('<div class="empty-note">静态候选发现：未提供调用链与已确认 PoC；'
                     '请结合代码上下文与接口重放进行人工核对。</div>')
    parts.append("</section>")
    return "\n".join(parts)


def _condition_text(condition: object) -> str:
    if not isinstance(condition, dict):
        return str(condition)
    field = str(condition.get("field") or "")
    op = str(condition.get("op") or "")
    value = _clip(condition.get("value"), 120)
    return f"{field} {op} {value}".strip()


def _rule_conditions(rule: dict[str, Any]) -> str:
    items = [_esc(_condition_text(condition)) for condition in _as_list(rule.get("conditions"))]
    return " 且 ".join(items) or "—"


def _excerpt_block(title: str, lang: str, text: str, evidence_id: str = "") -> str:
    ident = f' id="{_esc(evidence_id)}"' if evidence_id else ""
    cite = f'<a class="cite" href="#{_esc(evidence_id)}" title="定位到证据清单">证据</a>' if evidence_id else ""
    return (
        f'<div class="sub-head">{_esc(title)}{cite}</div>'
        f'<div class="copy-wrap"{ident}><div class="actions">'
        f'<button class="copy-btn no-print" type="button" data-title="{_esc(title)}">复制</button>'
        f'<button class="expand-btn no-print" type="button" data-title="{_esc(title)}">放大</button></div>'
        f'<pre class="config-excerpt" data-lang="{_esc(lang)}">{_esc(text)}</pre></div>'
    )


def _rendered_excerpt(rendered_key: str, value: object, evidence_id: str = "") -> str:
    if rendered_key == "modsecurity" and isinstance(value, str) and value.strip():
        lines = [line for line in value.splitlines() if line.startswith("SecRule ")] or value.splitlines()
        text = "\n".join(lines)[:1400]
        return _excerpt_block("ModSecurity 规则节选", "modsecurity", text, evidence_id)
    if rendered_key == "apisix" and isinstance(value, dict) and value:
        text = json.dumps(value, ensure_ascii=False, indent=2)[:1400]
        return _excerpt_block("APISIX 路由插件节选", "json", text, evidence_id)
    if rendered_key == "openrasp" and isinstance(value, dict) and value:
        parts: list[str] = []
        notes = [str(note) for note in _as_list(value.get("notes")) if note]
        if notes:
            parts.append('<ul class="note-list">' + "".join(f"<li>{_esc(note)}</li>" for note in notes[:4]) + "</ul>")
        if value.get("plugin_filename"):
            plugin = str(value.get("plugin_source") or "")
            line = f'<p class="card-note">插件文件：{_esc(value.get("plugin_filename"))}'
            if plugin:
                line += f"（{len(plugin)} 字符，随配置包下发）"
            line += "</p>"
            parts.append(line)
            if plugin:
                parts.append(_excerpt_block("OpenRASP 插件源码", "js", plugin[:1200], evidence_id))
        return "".join(parts)
    return ""


def _product_card(item: dict[str, Any], rendered_key: str, product_key: str,
                  title: str, subtitle: str, index: int = 1) -> str:
    policy = _as_dict(item.get("policy"))
    rules = [rule for rule in _as_list(policy.get("rules"))
             if isinstance(rule, dict) and product_key in _as_list(rule.get("products"))]
    rendered = _as_dict(item.get("rendered"))
    outcome = _as_dict(_as_dict(item.get("product_results")).get(product_key))
    status = str(outcome.get("status") or "")
    if status == "generated":
        badge_class, badge_label = "ok", "已生成配置"
    elif status:
        badge_class, badge_label = "warn", "未生成"
    else:
        badge_class, badge_label = "neutral", f"规则 {len(rules)} 条"
    parts = [
        '<section class="card product-card">',
        f'<div class="card-heading"><h3>{_esc(title)}<span class="card-sub">{_esc(subtitle)}</span></h3>'
        f'<span class="badge {badge_class}">{_esc(badge_label)}</span></div>',
    ]
    if rules:
        items = []
        for rule in rules:
            rule_type = str(rule.get("type") or "")
            action = str(rule.get("action") or "")
            items.append(
                '<li>'
                f'<div class="rule-line"><strong>{_esc(rule.get("rule_id") or "规则")}</strong>'
                f'<span class="type-chip">{_esc(STRATEGY_TYPE_LABELS.get(rule_type, rule_type))}</span>'
                f'<span class="action-chip {_esc(action)}">{_esc(ACTION_LABELS.get(action, action))}</span></div>'
                f'<div class="rule-cond">{_rule_conditions(rule)}</div>'
                '</li>'
            )
        parts.append('<ul class="product-rules">' + "".join(items) + "</ul>")
    evidence_id = {"modsecurity": f"ev-{index}-waf", "apisix": f"ev-{index}-apisix",
                   "openrasp": f"ev-{index}-rasp"}.get(rendered_key, "")
    excerpt = _rendered_excerpt(rendered_key, rendered.get(rendered_key), evidence_id)
    if excerpt:
        parts.append(excerpt)
    elif not rules:
        parts.append('<div class="empty-note">该漏洞类型未生成此产品的防护配置。</div>')
    parts.append("</section>")
    return "\n".join(parts)


def _products_row(item: dict[str, Any], index: int = 1) -> str:
    cards = [_product_card(item, *spec, index=index) for spec in PRODUCT_CARDS]
    return '<div class="products-row">' + "\n".join(cards) + "</div>"


def _rules_card(item: dict[str, Any], index: int = 1) -> str:
    policy = _as_dict(item.get("policy"))
    rules = [rule for rule in _as_list(policy.get("rules")) if isinstance(rule, dict)]
    validation = _as_dict(item.get("validation"))
    integrity = bool(validation.get("integrity_passed"))
    conflict_free = bool(validation.get("conflict_free"))
    cite = f'<a class="cite" href="#ev-{index}-policy" title="定位到证据清单">证据</a>' if rules else ""
    parts = [
        '<section class="card width-2 rules-card">',
        f'<div class="card-heading"><h2>防护策略（Policy IR）{cite}</h2><div class="badge-row">'
        f'<span class="badge {"ok" if integrity else "error"}">完整性{"通过" if integrity else "未通过或待检查"}</span>'
        f'<span class="badge {"ok" if conflict_free else "error"}">'
        f'{"未发现规则冲突" if conflict_free else "存在冲突或待检查"}</span>'
        '</div></div>',
    ]
    summary = (
        f"策略标识 {policy.get('policy_id') or '—'} · 目标 {policy.get('target_host') or '待绑定'} · "
        f"接口 {policy.get('target_method') or '*'} {policy.get('target_path') or '待补充'} · "
        f"有效期 {policy.get('ttl_hours') or 72} 小时 · {len(rules)} 条规则"
    )
    parts.append(f'<p class="card-note">{_esc(summary)}</p>')
    if item.get("generation_status") == "template":
        parts.append('<div class="empty-note">待绑定模板：补齐真实目标地址或接口路径后重新生成即可得到可部署配置。</div>')
    for pending in _as_list(item.get("missing_fields")):
        parts.append(f'<p class="card-note">待补字段：{_esc(pending)}</p>')
    if rules:
        rows = []
        for rule in rules:
            rule_type = str(rule.get("type") or "")
            action = str(rule.get("action") or "")
            products = " / ".join(PRODUCT_SHORT.get(str(p), str(p)) for p in _as_list(rule.get("products")))
            stage = STAGE_LABELS.get(str(rule.get("stage") or ""), str(rule.get("stage") or ""))
            priority = rule.get("priority") if rule.get("priority") is not None else "—"
            rows.append(
                "<tr>"
                f'<td><code>{_esc(rule.get("rule_id") or "—")}</code></td>'
                f'<td><span class="type-chip">{_esc(STRATEGY_TYPE_LABELS.get(rule_type, rule_type))}</span>'
                f'<span class="raw-code">{_esc(rule_type)}</span></td>'
                f"<td>{_rule_conditions(rule)}</td>"
                f"<td>{_esc(ACTION_LABELS.get(action, action))}</td>"
                f'<td>{_esc(products or "—")}</td>'
                f"<td>{_esc(stage)}</td>"
                f'<td class="col-priority">{_esc(priority)}</td>'
                f"<td>{_esc(rule.get('note') or '—')}</td>"
                "</tr>"
            )
        parts.append(
            f'<div id="ev-{index}-policy"><table class="rules-table"><thead><tr><th>规则 ID</th><th>类型</th><th>条件</th><th>动作</th>'
            "<th>适用产品</th><th>阶段</th><th class=\"col-priority\">优先级</th><th>备注</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table></div>"
        )
    else:
        parts.append('<div class="empty-note">未生成策略规则。</div>')
    issues = [*_as_list(validation.get("integrity_issues")), *_as_list(validation.get("conflict_issues"))]
    items = []
    for issue in issues[:8]:
        if isinstance(issue, dict):
            items.append(f"<li>{_esc(issue.get('code') or '问题')}：{_esc(issue.get('message') or '请核对该规则')}</li>")
    if items:
        parts.append('<ul class="issue-list">' + "".join(items) + "</ul>")
    parts.append("</section>")
    return "\n".join(parts)


def _compare_row(item: dict[str, Any]) -> str:
    policy = _as_dict(item.get("policy"))
    finding = _as_dict(item.get("finding"))
    rules = [rule for rule in _as_list(policy.get("rules")) if isinstance(rule, dict)]
    analysis = item.get("strategy_analysis") if isinstance(item.get("strategy_analysis"), dict) else None
    types = list(dict.fromkeys(str(rule.get("type") or "") for rule in rules if rule.get("type")))
    type_labels = "、".join(STRATEGY_TYPE_LABELS.get(kind, kind) for kind in types) or "无"
    generic = isinstance(analysis, dict) and analysis.get("generic_baseline") is True
    baseline: list[str] = [
        '<section class="card compare-card baseline">',
        "<h2>规则引擎基线（0.5.7）</h2>",
        '<ul class="fact-list">'
        f"<li><strong>确定性基线：</strong>{_esc(_vuln_label(_vuln_type(item, finding)))} → "
        f"{len(rules)} 条规则（{_esc(type_labels)}）</li>"
        "<li><strong>作为约束：</strong>身份、接口范围与 TTL 由基线锁定，智能体提案也需对齐后再通过校验门</li>"
        "</ul>",
    ]
    if generic:
        baseline.append('<div class="notice warn">该漏洞类型无专门策略映射：基线为通用 draft 隔离策略'
                        "（block_uri 路由隔离 + rasp_hook 检测点），并非类型专用防护。</div>")
    else:
        baseline.append('<div class="notice ok">基线策略来自漏洞类型映射规则，已通过完整性与冲突校验。</div>')
    baseline.append("</section>")
    agent: list[str] = ['<section class="card compare-card agent">', "<h2>智能体分析（Harness + LLM）</h2>"]
    if analysis is None:
        agent.append('<div class="empty-note">本次未启用智能体核心算法（内置规则引擎直接生成策略）。</div>')
    elif analysis.get("used") is False:
        error = _as_dict(analysis.get("error"))
        agent.append(f'<div class="notice warn">智能体回退内置算法：{_esc(error.get("code") or "ERROR")} — '
                     f'{_esc(error.get("message") or "智能体不可用")}</div>')
    else:
        mode = str(analysis.get("mode") or "engine")
        facts = [f"分析模式 {ANALYSIS_MODE_LABELS.get(mode, mode)}"]
        if analysis.get("model"):
            facts.append(f"模型 {analysis.get('model')}")
        if mode in {"llm", "llm-explanation", "engine-fallback"} and analysis.get("rounds") is not None:
            facts.append(f"{analysis.get('rounds')} 轮 / 有效 {analysis.get('valid_rounds') or 0} / "
                         f"一致 {analysis.get('agreement') or 0} / "
                         f"{'稳定' if analysis.get('stable') else '未达严格过半'}")
        source_key = analysis.get("policy_source")
        if source_key:
            facts.append(f"策略来源 {POLICY_SOURCE_LABELS.get(str(source_key), str(source_key))}")
        agent.append(f'<p class="card-note">{_esc(" · ".join(facts))}</p>')
        explanation = analysis.get("explanation")
        if isinstance(explanation, str) and explanation.strip():
            agent.append(f'<div class="explanation"><span>结论解释</span><p>{_esc(explanation.strip())}</p></div>')
        steps = [step for step in _as_list(analysis.get("thinking")) if isinstance(step, dict)]
        harness = sum(1 for step in steps if step.get("actor") == "harness")
        agent_steps = sum(1 for step in steps if step.get("actor") == "agent")
        if steps:
            agent.append(f'<p class="card-note">思考过程：Harness 编排 {harness} 步 · 智能体推理 {agent_steps} 步</p>')
        if mode == "engine":
            agent.append('<div class="notice info">未启用 LLM 策略提案，智能体返回规则引擎基线。</div>')
        if analysis.get("fallback_reason"):
            reason_key = str(analysis.get("fallback_reason"))
            agent.append(f'<div class="notice warn">回退：{_esc(FALLBACK_REASON_LABELS.get(reason_key, reason_key))}'
                         f"（{_esc(reason_key)}）</div>")
    agent.append("</section>")
    return '<div class="compare-row">' + "\n".join(baseline + agent) + "</div>"


def _sha256_text(text: str) -> tuple[str, int]:
    payload = text.encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), len(payload)


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


EVIDENCE_STATES = {
    "frozen": ("冻结", "打包时原文哈希，未截断"),
    "packaged": ("打包", "随交付包生成的配置原文哈希"),
    "truncated": ("截断", "节选含省略号，仅对节选内容计算哈希"),
}


def _evidence_items(policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for index, item in enumerate(policies, start=1):
        finding = _as_dict(item.get("finding"))
        file_name = str(finding.get("file") or "未知文件")
        line_no = finding.get("line")
        ctx = _as_dict(finding.get("source_context"))
        code = ctx.get("code")
        if isinstance(code, str) and code.strip():
            digest, size = _sha256_text(code)
            state = "truncated" if "…" in code else "frozen"
            items.append({"id": f"ev-{index}-source", "kind": "源码节选",
                          "name": f"发现 {index} 源码节选 {file_name}:{line_no}",
                          "sha256": digest, "size": size, "state": state})
        rendered = _as_dict(item.get("rendered"))
        modsec = rendered.get("modsecurity")
        if isinstance(modsec, str) and modsec.strip():
            digest, size = _sha256_text(modsec)
            items.append({"id": f"ev-{index}-waf", "kind": "WAF 渲染",
                          "name": f"发现 {index} ModSecurity SecRule",
                          "sha256": digest, "size": size, "state": "packaged"})
        apisix = rendered.get("apisix")
        if isinstance(apisix, dict) and apisix:
            digest, size = _sha256_text(_canonical_json(apisix))
            items.append({"id": f"ev-{index}-apisix", "kind": "网关渲染",
                          "name": f"发现 {index} APISIX 配置",
                          "sha256": digest, "size": size, "state": "packaged"})
        openrasp = rendered.get("openrasp")
        if isinstance(openrasp, dict) and openrasp:
            plugin = openrasp.get("plugin_source")
            text = plugin if isinstance(plugin, str) and plugin.strip() else _canonical_json(openrasp)
            digest, size = _sha256_text(text)
            filename = openrasp.get("plugin_filename")
            name = f"发现 {index} OpenRASP 插件" + (f" {filename}" if filename else "")
            items.append({"id": f"ev-{index}-rasp", "kind": "RASP 渲染", "name": name,
                          "sha256": digest, "size": size, "state": "packaged"})
        policy = _as_dict(item.get("policy"))
        if [rule for rule in _as_list(policy.get("rules")) if isinstance(rule, dict)]:
            digest, size = _sha256_text(_canonical_json(policy))
            items.append({"id": f"ev-{index}-policy", "kind": "防护策略 IR",
                          "name": f"发现 {index} 防护策略（Policy IR）",
                          "sha256": digest, "size": size, "state": "packaged"})
    return items


def _overall_verdict(policies: list[dict[str, Any]]) -> tuple[str, str, str]:
    statuses = [str(item.get("generation_status") or "success") for item in policies]
    total = len(policies)
    if not total:
        return "neutral", "无策略条目", "本次结果没有可展示的策略条目。"
    failed = statuses.count("failed")
    template = statuses.count("template")
    success = statuses.count("success")
    if failed == total:
        return "error", "全部生成失败", f"共 {total} 项发现，全部生成失败，请查看各项错误信息。"
    if template == total:
        return "warn", "待绑定模板", (
            f"共 {total} 项发现，均为待绑定模板（缺少目标地址或接口路径），补齐绑定后可生成可部署配置。")
    counts: list[str] = []
    if success:
        counts.append(f"{success} 项已生成配置")
    if template:
        counts.append(f"{template} 项待绑定模板")
    if failed:
        counts.append(f"{failed} 项生成失败")
    if failed == 0 and template == 0:
        return "ok", "已生成配置", f"共 {total} 项发现：" + "，".join(counts) + "。"
    if failed == 0:
        return "warn", "部分待绑定", f"共 {total} 项发现：" + "，".join(counts) + "。"
    return "error", "存在失败项", f"共 {total} 项发现：" + "，".join(counts) + "。"


def _overview_section(result: dict[str, Any], policies: list[dict[str, Any]],
                      evidence: list[dict[str, Any]],
                      verdict: tuple[str, str, str]) -> str:
    css, label, summary = verdict
    combined = _as_dict(result.get("combined_validation"))
    kinds = list(dict.fromkeys(
        str(_vuln_type(item, _as_dict(item.get("finding")))) for item in policies))
    kind_labels = "、".join(VULNERABILITY_NAMES.get(kind, kind) for kind in kinds if kind) or "无"
    targets: list[str] = []
    for item in policies:
        policy = _as_dict(item.get("policy"))
        host, path = policy.get("target_host"), policy.get("target_path")
        if host or path:
            method = str(policy.get("target_method") or "*")
            target = f"{method} {host or '待绑定'}{path or ''}"
            if target not in targets:
                targets.append(target)
    facts: list[tuple[str, str]] = [("发现条目", f"{len(policies)} 项"), ("漏洞类型", kind_labels)]
    if combined:
        facts.append(("组合校验", f"完整性{'通过' if combined.get('integrity_passed') else '未通过'} · "
                                   f"{'无冲突' if combined.get('conflict_free') else '有冲突'}"))
    facts.append(("证据条目", f"{len(evidence)} 项"))
    facts.append(("验证层级", "结构完整性与冲突校验（不含动态复验）"))
    if targets:
        facts.append(("目标入口", "；".join(targets[:3]) + (" 等" if len(targets) > 3 else "")))
    cells = "".join(
        f'<div class="fact"><span>{_esc(name)}</span><strong>{_esc(value)}</strong></div>'
        for name, value in facts)
    return (
        '<section class="report-overview" id="overview">'
        '<h2 class="section-title"><span class="chapter-no">01</span>报告概要</h2>'
        f'<div class="verdict-banner"><span class="verdict-badge {css}">判定 · {_esc(label)}</span>'
        f'<p class="verdict-summary">{_esc(summary)}</p></div>'
        f'<div class="overview-grid">{cells}</div></section>'
    )


def _manifest_section(evidence: list[dict[str, Any]], chapter_no: int) -> str:
    if not evidence:
        return ""
    rows: list[str] = []
    for entry in evidence:
        state = str(entry["state"])
        state_label, state_tip = EVIDENCE_STATES.get(state, (state, ""))
        rows.append(
            "<tr>"
            f'<td><a class="cite" href="#{_esc(entry["id"])}">{_esc(entry["id"])}</a></td>'
            f'<td>{_esc(entry["kind"])}</td>'
            f'<td>{_esc(entry["name"])}</td>'
            f'<td><span class="state-chip {_esc(state)}" title="{_esc(state_tip)}">{_esc(state_label)}</span></td>'
            f'<td>{_esc(entry["size"])}</td>'
            f'<td><code title="{_esc(entry["sha256"])}">{_esc(str(entry["sha256"])[:16])}…</code>'
            f'<span class="hash-chip" title="完整 SHA-256">{_esc(entry["sha256"])}</span></td>'
            "</tr>"
        )
    return (
        '<section class="card report-manifest" id="evidence-manifest">'
        f'<h2 class="section-title"><span class="chapter-no">{chapter_no:02d}</span>证据与清单</h2>'
        '<p class="card-note">SHA-256 由报告生成时对包内对应内容计算；点击证据编号可跳转到正文对应块。'
        '状态：冻结=原文未截断，截断=节选含省略号仅对节选计算，打包=随交付包生成的配置原文。</p>'
        '<table class="manifest-table"><thead><tr><th>证据</th><th>类别</th><th>名称</th><th>状态</th>'
        '<th>字节</th><th>SHA-256</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></section>"
    )


def _nav(policies: list[dict[str, Any]], has_manifest: bool) -> str:
    links = ['<a href="#overview">01 概要</a>']
    for index, item in enumerate(policies, start=1):
        finding = _as_dict(item.get("finding"))
        file_name = str(finding.get("file") or "未知文件")
        line_no = finding.get("line")
        label = f"{index + 1:02d} {_clip(file_name, 22)}:{line_no if line_no is not None else '?'}"
        links.append(f'<a href="#finding-{index}">{_esc(label)}</a>')
    if has_manifest:
        links.append('<a href="#evidence-manifest">证据清单</a>')
    return (
        '<nav class="report-nav no-print" aria-label="报告目录"><span class="nav-brand">防护分析报告</span>'
        '<div class="nav-links">' + "".join(links) + '</div>'
        '<button class="print-button" type="button" onclick="window.print()">打印 / 导出 PDF</button></nav>'
    )


def _report_data(result: dict[str, Any], policies: list[dict[str, Any]],
                 evidence: list[dict[str, Any]],
                 verdict: tuple[str, str, str]) -> str:
    css, label, summary = verdict
    findings: list[dict[str, Any]] = []
    for index, item in enumerate(policies, start=1):
        finding = _as_dict(item.get("finding"))
        policy = _as_dict(item.get("policy"))
        kind, engine_label, _ = _engine_info(item)
        findings.append({
            "index": index,
            "findingId": item.get("finding_id"),
            "file": finding.get("file"),
            "line": finding.get("line"),
            "vulnType": _vuln_type(item, finding),
            "severity": _severity_raw(finding),
            "generationStatus": str(item.get("generation_status") or "success"),
            "engine": kind,
            "engineLabel": engine_label,
            "policyId": policy.get("policy_id"),
            "ruleCount": len([r for r in _as_list(policy.get("rules")) if isinstance(r, dict)]),
        })
    data = {
        "schema": "policyguard-report-v1",
        "title": VISUAL_REPORT_TITLE,
        "project": result.get("project_name") or "",
        "revision": result.get("revision") or "",
        "createdAt": result.get("created_at") or "",
        "findingsCount": len(policies),
        "verdict": {"state": css, "label": label, "summary": summary},
        "combinedValidation": _as_dict(result.get("combined_validation")),
        "warnings": [str(note) for note in _as_list(result.get("warnings")) if note],
        "findings": findings,
        "evidence": evidence,
    }
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


_DIALOG_HTML = (
    '<dialog id="config-dialog" class="no-print"><div class="dialog-head">'
    '<strong id="config-dialog-title">配置原文</strong>'
    '<button class="dialog-close" type="button" data-dialog-close>关闭</button></div>'
    '<pre class="dialog-body" id="config-dialog-body"></pre></dialog>'
)

_JS = r'''
(function(){
  'use strict';
  function tokensFor(lang){
    if(lang==='json') return /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\b\d+(?:\.\d+)?\b)|\b(true|false|null)\b/g;
    if(lang==='js') return /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(var|function|return|if|else|for|while|new|true|false|null|this|typeof|RASP)\b|\b(\d+(?:\.\d+)?)\b/g;
    return /(#[^\n]*)|("(?:[^"\\]|\\.)*")|(@rx|@streq|@eq|@gt|@ipMatch|!@streq|SecRule|SecAction|Include|chain|deny|pass|log|status:\d+|phase:\d+|id:\d+|msg:|t:none|nolog)|(REQUEST_[A-Z_]+|&REQUEST_[A-Z_]+|ARGS:[A-Za-z0-9_]+)/g;
  }
  function paint(el){
    if(!el || el.getAttribute('data-painted')) return;
    var lang=el.getAttribute('data-lang')||'text';
    var re=tokensFor(lang); var text=el.textContent||'';
    var frag=document.createDocumentFragment(); var last=0; var m;
    while((m=re.exec(text))){
      if(m.index>last){ frag.appendChild(document.createTextNode(text.slice(last,m.index))); }
      var cls;
      if(lang==='json'){ cls=m[1]?(m[2]?'tok-k':'tok-s'):(m[3]?'tok-n':'tok-v'); }
      else if(lang==='js'){ cls=m[1]?'tok-c':m[2]?'tok-s':m[3]?'tok-k':'tok-n'; }
      else { cls=m[1]?'tok-c':m[2]?'tok-s':m[3]?'tok-k':'tok-v'; }
      var span=document.createElement('span'); span.className=cls; span.textContent=m[0]; frag.appendChild(span);
      last=re.lastIndex;
    }
    if(last<text.length){ frag.appendChild(document.createTextNode(text.slice(last))); }
    el.textContent=''; el.appendChild(frag); el.setAttribute('data-painted','1');
  }
  function fallbackCopy(text){
    var ta=document.createElement('textarea'); ta.value=text; ta.style.position='fixed'; ta.style.opacity='0';
    document.body.appendChild(ta); ta.select(); var ok=false;
    try{ ok=document.execCommand('copy'); }catch(e){ ok=false; }
    document.body.removeChild(ta); return ok;
  }
  function copyText(text, done){
    if(navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(function(){ done(true); }, function(){ done(fallbackCopy(text)); });
      return;
    }
    done(fallbackCopy(text));
  }
  function initToc(){
    var links=Array.prototype.slice.call(document.querySelectorAll('.report-nav .nav-links a'));
    if(!links.length || !('IntersectionObserver' in window)) return;
    var map={};
    links.forEach(function(a){
      var href=a.getAttribute('href')||''; if(href.charAt(0)!=='#') return;
      var el=document.getElementById(href.slice(1)); if(el) map[href.slice(1)]=a;
    });
    var setActive=function(id){
      links.forEach(function(a){ a.classList.remove('active'); a.removeAttribute('aria-current'); });
      var target=map[id]; if(target){ target.classList.add('active'); target.setAttribute('aria-current','true'); }
    };
    var obs=new IntersectionObserver(function(entries){
      entries.forEach(function(entry){ if(entry.isIntersecting) setActive(entry.target.id); });
    }, {rootMargin:'-35% 0px -55% 0px', threshold:0});
    Object.keys(map).forEach(function(id){ obs.observe(document.getElementById(id)); });
    if(map.overview) setActive('overview');
  }
  document.addEventListener('click', function(ev){
    var target=ev.target; if(!target || !target.closest) return;
    var copyBtn=target.closest('.copy-btn');
    if(copyBtn){
      var wrap=copyBtn.closest('.copy-wrap'); var pre=wrap?wrap.querySelector('pre,code'):null;
      var text=pre?(pre.textContent||''):'';
      copyText(text, function(ok){
        copyBtn.textContent=ok?'已复制':'复制失败'; copyBtn.classList.toggle('done', ok);
        window.setTimeout(function(){ copyBtn.textContent='复制'; copyBtn.classList.remove('done'); }, 1400);
      });
      return;
    }
    var expandBtn=target.closest('.expand-btn');
    if(expandBtn){
      var box=expandBtn.closest('.copy-wrap'); var code=box?box.querySelector('pre,code'):null;
      var dlg=document.getElementById('config-dialog');
      if(code && dlg && dlg.showModal){
        var body=document.getElementById('config-dialog-body'); if(body) body.textContent=code.textContent||'';
        var title=document.getElementById('config-dialog-title');
        if(title) title.textContent=expandBtn.getAttribute('data-title')||'配置原文';
        dlg.showModal();
      }
      return;
    }
    if(target.closest('[data-dialog-close]')){
      var d=document.getElementById('config-dialog'); if(d && d.close) d.close(); return;
    }
    var dialog=document.getElementById('config-dialog');
    if(dialog && dialog.open && target===dialog && dialog.close){ dialog.close(); }
  });
  function init(){
    Array.prototype.forEach.call(document.querySelectorAll('pre[data-lang]'), paint);
    initToc();
  }
  if(document.readyState==='loading'){ document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
'''


def _slide(item: dict[str, Any], index: int, total: int) -> str:
    finding = _as_dict(item.get("finding"))
    vuln_label = _vuln_label(_vuln_type(item, finding))
    severity_raw = _severity_raw(finding)
    severity_key = str(severity_raw or "").strip().lower()
    severity = SEVERITY_NAMES.get(severity_key, "未评级")
    severity_class = SEVERITY_CLASSES.get(severity_key, "sev-info")
    status = str(item.get("generation_status") or "success")
    file_name = str(finding.get("file") or item.get("finding_id") or "未知文件")
    line_no = finding.get("line")
    engine_kind, engine_label, _ = _engine_info(item)
    parts = [
        f'<article class="slide" id="finding-{index}">', '<div class="slide-head">',
        f'<span class="chapter-no">{index + 1:02d}</span>',
        f'<span class="slide-index">发现 {index}/{total}</span>',
        f'<h2 class="slide-title">{_esc(file_name)}:{_esc(line_no if line_no is not None else "?")} · '
        f'{_esc(vuln_label)} <span class="severity {severity_class}">{_esc(severity)}</span></h2>',
        f'<span class="badge status-{status}">{_esc(GENERATION_STATUS_LABELS.get(status, status))}</span>',
        f'<span class="badge {engine_kind}">{_esc(engine_label)}</span>',
        "</div>", '<div class="slide-grid">',
        _source_card(item, finding, index),
        _analysis_card(item),
    ]
    if status == "failed":
        error = _as_dict(item.get("error"))
        parts.append('<section class="card width-2 error-card"><h2>生成失败</h2>'
                     f'<div class="notice error">{_esc(error.get("code") or "GENERATION_FAILED")}：'
                     f'{_esc(error.get("message") or "策略生成失败")}</div></section>')
    else:
        parts.append(_propagation_card(finding))
        parts.append(_products_row(item, index))
        parts.append(_rules_card(item, index))
        parts.append(_compare_row(item))
    parts.append("</div></article>")
    return "\n".join(parts)


def _header(result: dict[str, Any], policies: list[dict[str, Any]]) -> str:
    combined = _as_dict(result.get("combined_validation"))
    badges: list[str] = []
    for item in policies:
        status = str(item.get("generation_status") or "success")
        badges.append(f'<span class="badge status-{status}">{_esc(GENERATION_STATUS_LABELS.get(status, status))}</span>')
    if combined:
        badges.append(f'<span class="badge {"ok" if combined.get("integrity_passed") else "error"}">'
                      f'组合完整性{"通过" if combined.get("integrity_passed") else "未通过"}</span>')
        badges.append(f'<span class="badge {"ok" if combined.get("conflict_free") else "error"}">'
                      f'组合{"无冲突" if combined.get("conflict_free") else "有冲突"}</span>')
    kinds = list(dict.fromkeys(str(_vuln_type(item, _as_dict(item.get("finding")))) for item in policies))
    kind_labels = "、".join(VULNERABILITY_NAMES.get(kind, kind) for kind in kinds if kind in VULNERABILITY_NAMES) or "无"
    created = str(result.get("created_at") or "")
    return (
        '<header class="report-header"><div>'
        f'<p class="eyebrow">{_esc(VISUAL_REPORT_TITLE)}</p>'
        f'<h1>{_esc(result.get("project_name") or "未命名项目")}'
        f'<span class="revision">{_esc(result.get("revision") or "")}</span></h1>'
        f'<p class="meta">生成时间 {_esc(created)} · 共 {len(policies)} 项发现 · 漏洞类型 {_esc(kind_labels)}</p>'
        '</div><div class="badge-row">' + "".join(badges) + "</div></header>"
    )


def visual_report_html(result: dict[str, Any], item: dict[str, Any] | None = None) -> str:
    """Render the self-contained printable HTML visual report."""
    if item is not None:
        result = {**result, "policies": [item], "findings_count": 1}
    policies = [entry for entry in _as_list(result.get("policies")) if isinstance(entry, dict)]
    evidence = _evidence_items(policies)
    verdict = _overall_verdict(policies)
    slides = [_slide(entry, index, len(policies)) for index, entry in enumerate(policies, start=1)]
    if not slides:
        slides.append('<article class="slide"><div class="empty-note">本次结果没有可展示的策略条目。</div></article>')
    warnings = [str(note) for note in _as_list(result.get("warnings")) if note]
    warning_html = ""
    if warnings:
        warning_html = (
            '<section class="card width-2 warnings-card"><h2>使用提醒与验证边界</h2><ul class="fact-list">'
            + "".join(f"<li>{_esc(note)}</li>" for note in warnings) + "</ul></section>"
        )
    title = f"防护分析报告 · {result.get('project_name') or '未命名项目'} · {result.get('revision') or ''}"
    return (
        '<!doctype html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; '
        'style-src \'unsafe-inline\'; img-src data:">\n'
        f"<title>{_esc(title)}</title>\n<style>\n{_CSS}\n</style>\n</head>\n<body>\n"
        + _nav(policies, bool(evidence)) + "\n"
        + '<main class="report">\n'
        + _header(result, policies) + "\n"
        + _overview_section(result, policies, evidence, verdict) + "\n"
        + "\n".join(slides) + "\n"
        + warning_html + "\n"
        + _manifest_section(evidence, 2 + len(policies)) + "\n"
        + '<footer class="report-footer">本报告由临时防护策略生成工具在本地生成，可在浏览器中“打印 → 另存为 PDF”。'
          "部署前应验证产品兼容性、漏洞拦截效果和正常业务影响。</footer>\n</main>\n"
        + _DIALOG_HTML + "\n"
        + '<script type="application/json" id="report-data">' + _report_data(result, policies, evidence, verdict)
        + "</script>\n<script>\n" + _JS + "\n</script>\n</body>\n</html>\n"
    )
