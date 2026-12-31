"""Agent-native PDF rendering of the PPT-style visual report (report_pdf)."""

from __future__ import annotations

import re

from policyguard_agent.report_pdf import (
    PDF_MEDIA_TYPE,
    VISUAL_REPORT_PDF_FILENAME,
    _clip_text,
    _pre_line,
    _split_spec,
    visual_report_pdf,
)


def _pages(pdf: bytes) -> int:
    match = re.search(rb"/Count (\d+)", pdf)
    assert match is not None
    return int(match.group(1))


def _assert_pdf(pdf: bytes, *, min_pages: int, min_bytes: int = 8000) -> None:
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert len(pdf) > min_bytes
    assert b"/MediaBox [ 0 0 841.8898 595.2756 ]" in pdf
    assert _pages(pdf) >= min_pages


def _rich_finding() -> dict:
    lines: list[str] = []
    for number in range(1, 31):
        if number == 18:
            text = "q = request.args.get('q')  # <script> & ' OR 1=1--"
        elif number == 16:
            text = "row = db.execute(\"SELECT * FROM users WHERE name = '%s'\" % q)"
        elif number == 20:
            text = "x = '" + "A" * 260 + "'"
        else:
            text = f"value_{number} = compute({number})"
        lines.append(f"{number}: {text}")
    return {
        "file": "app/web/search.py",
        "line": 18,
        "vuln_type": "sql_injection",
        "severity": "high",
        "message": "用户输入直接拼接 SQL <unsafe> & 未参数化",
        "rule_id": "py/sql-injection",
        "route": "/search",
        "method": "GET",
        "source_context": {"code": "\n".join(lines), "start_line": 1, "end_line": 30},
        "related_locations": [
            {"role": "sql_sink", "file": "app/web/search.py", "line": 16},
            {"role": "bad", "file": "app/web/search.py", "line": True},
            {"role": "bad", "file": "app/web/search.py", "line": "abc"},
            {"role": "other", "file": "other.py", "line": 3},
            {"role": "入口", "file": "app/web/search.py", "line": "18"},
        ],
        "summary_trace": ["request.args.get('q')", "db.execute(query)", "响应返回用户数据"],
        "vuln": {
            "title": "SQL 注入",
            "description": "攻击者可通过 q 参数注入任意 SQL。",
            "poc": {"method": "GET", "uri": "/search", "query": "q=' OR 1=1--", "body": "q=test"},
        },
    }


def _rich_item() -> dict:
    rules = [
        {
            "rule_id": "R-1", "type": "block_uri", "action": "deny", "stage": "request", "priority": 10,
            "products": ["waf", "api_gateway"],
            "conditions": [{"field": "path", "op": "equals", "value": "/search"}], "note": "隔离 /search",
        },
        {
            "rule_id": "R-2", "type": "param_validate", "action": "deny", "stage": "request", "priority": 20,
            "products": ["waf", "api_gateway", "rasp"],
            "conditions": [{"field": "query.q", "op": "regex", "value": "(?i)(union\\s+select|or\\s+1=1)"}],
            "note": "拦截常见 SQL 注入载荷",
        },
        {
            "rule_id": "R-3", "type": "rasp_hook", "action": "deny", "stage": "runtime", "priority": None,
            "products": ["rasp"],
            "conditions": ["sql", {"field": "query", "op": "tainted", "value": "true"}],
            "note": "SQL 查询检测点",
        },
        {
            "rule_id": "R-4", "type": "rate_limit", "action": "log", "stage": "request", "priority": 30,
            "products": ["waf"], "conditions": [{"field": "client_ip", "op": "rate", "value": "60/60s"}],
            "note": "限速观察",
        },
        {
            "rule_id": "R-5", "type": "header_validate", "action": "sanitize", "stage": "response", "priority": 40,
            "products": ["api_gateway"], "conditions": [{"field": "header.x-test", "op": "exists", "value": "*"}],
            "note": "响应头净化",
        },
        {
            "rule_id": "R-6", "type": "allowlist", "action": "allow", "stage": "request", "priority": 5,
            "products": ["waf", "api_gateway"],
            "conditions": [{"field": "client_ip", "op": "in", "value": "10.0.0.0/8"}],
            "note": "内网放行",
        },
        {
            "rule_id": "R-7", "type": "response_filter", "action": "deny", "stage": "response", "priority": 50,
            "products": ["waf", "api_gateway", "rasp"],
            "conditions": [{"field": "response.body", "op": "contains", "value": "SQL syntax"}],
            "note": "响应包含数据库报错时拦截 " + "很长的备注" * 50,
        },
    ]
    thinking = [
        {
            "actor": "harness", "stage": "input", "title": "解析漏洞输入", "status": "ok",
            "detail": "读取 finding 字段并校验行号与文件路径。", "duration_ms": 2,
        },
        {
            "actor": "harness", "stage": "facts", "title": "采集上下文事实", "status": "warn",
            "detail": "源码片段较长，已截断展示。",
            "output": "  行 1: x = 1\n    行 2: y = 2\n" + ("宽字符输出 " * 120),
        },
        {
            "actor": "agent", "stage": "propose", "title": "第 1 轮 · 模型 test-model", "status": "error",
            "detail": "首轮返回 JSON 不符合策略约束。", "model": "test-model", "duration_ms": 1200,
            "reasoning": "先确认漏洞类型与可控参数，再判断哪类规则能最小化误报。" * 40,
        },
        {"actor": "agent", "stage": "decide", "title": "汇总多轮提案", "status": "info", "detail": "多数一致。", "duration_ms": True},
    ]
    return {
        "finding_id": "F-OK",
        "finding": _rich_finding(),
        "generation_status": "success",
        "deployable": True,
        "policy": {
            "policy_id": "POL-OK", "vuln_type": "sql_injection", "target_host": "demo.internal",
            "target_method": "GET", "target_path": "/search", "ttl_hours": 48, "rules": rules,
        },
        "validation": {
            "policy_id": "POL-OK", "integrity_passed": True, "conflict_free": False,
            "integrity_issues": [{"code": "INTEGRITY_1", "message": "缺少优先级"}],
            "conflict_issues": [
                {"code": "CONFLICT_1", "message": "规则 R-1 与 R-6 存在重叠"},
                {"code": "CONFLICT_2", "message": "响应阶段规则与请求阶段冲突"},
            ],
        },
        "rendered": {
            "modsecurity": (
                'SecRule REQUEST_URI "@streq /search" "id:1001,phase:1,deny,status:403"\n'
                'SecRule ARGS:q "@rx (?i)(union\\s+select|or\\s+1=1)" "id:1002,phase:2,deny,status:403"\n'
                "not-a-rule-line\n" + 'SecRule ARGS "' + "x" * 1000 + '" "id:1003,phase:2,pass"\n'
            ),
            "apisix": {"plugins": {"policy-guard": {"action": "deny", "rules": ["R-1", "R-2"]}}, "uri": "/search"},
            "openrasp": {
                "plugin_filename": "policy-guard-f1.js",
                "plugin_source": "plugin.register('sql', function (params) { return params.query; });\n" + "// long\n" * 100,
                "notes": ["检测点：SQL 查询", "检测点：SQL 注入", "检测点：命令执行", "检测点：目录遍历", "第五个备注不展示"],
            },
        },
        "product_results": {
            "modsecurity": {"status": "generated", "message": "已生成配置"},
            "apisix": {"status": "template", "message": "待绑定路由"},
        },
        "strategy_analysis": {
            "engine": "agent", "used": True, "mode": "llm", "policy_source": "llm-majority",
            "generic_baseline": False, "model": "test-model", "rounds": 3, "valid_rounds": 3,
            "agreement": 3, "stable": True, "explanation": "结合参数化查询缺失点生成参数校验与 RASP 检测规则。",
            "fallback_reason": "invalid-proposals",
            "error": {"code": "SCHEMA_INVALID", "message": "首轮提案缺少字段"},
            "round_errors": ["SCHEMA_INVALID", "TIMEOUT"],
            "thinking": thinking,
        },
        "漏洞类型": "SQL 注入",
        "漏洞严重等级": "高危",
    }


def test_helpers_clip_pre_and_spec():
    assert VISUAL_REPORT_PDF_FILENAME == "防护报告.pdf"
    assert PDF_MEDIA_TYPE == "application/pdf"
    assert _clip_text("abcdef", 6) == "abcdef"
    assert _clip_text("abcdef", 4) == "abc…"
    assert _clip_text(None, 4) == ""
    assert _pre_line("  a  b\tc") == "\u00a0\u00a0a\u00a0\u00a0b\u00a0\u00a0\u00a0\u00a0c"
    assert _pre_line("x < y & z") == "x &lt; y &amp; z"
    assert _split_spec("/fonts/a.ttc#2") == ("/fonts/a.ttc", 2)
    assert _split_spec("/fonts/a.ttc") == ("/fonts/a.ttc", 0)
    assert _split_spec("/fonts/a#bold") == ("/fonts/a#bold", 0)


def test_visual_report_pdf_cover_only_when_no_policies():
    pdf = visual_report_pdf({"project_name": "空项目", "policies": []})
    _assert_pdf(pdf, min_pages=1, min_bytes=1500)
    assert _pages(pdf) == 1


def test_visual_report_pdf_rich_success_item():
    item = _rich_item()
    result = {
        "project_name": "演示项目",
        "revision": "r0003-deadbeef",
        "created_at": "2026-12-28T10:00:00+00:00",
        "findings_count": 1,
        "combined_validation": {"integrity_passed": True, "conflict_free": True},
        "warnings": ["部署前需人工验证业务范围与误报影响。", "临时策略默认有效期 72 小时。"],
        "policies": [item],
    }
    pdf = visual_report_pdf(result)
    _assert_pdf(pdf, min_pages=2, min_bytes=20000)
    again = visual_report_pdf(result)
    _assert_pdf(again, min_pages=2, min_bytes=20000)
    assert _pages(again) == _pages(pdf)

    single = visual_report_pdf(result, item=item)
    _assert_pdf(single, min_pages=2, min_bytes=20000)
    assert _pages(single) == _pages(pdf)


def test_visual_report_pdf_handles_failed_template_and_fallback_items():
    failed = {
        "finding_id": "F-FAIL",
        "finding": {
            "file": "app/upload.py", "line": 9, "vuln_type": "file_upload", "severity": "critical",
            "message": "文件名未校验",
        },
        "generation_status": "failed",
        "deployable": False,
        "error": {"code": "UNSUPPORTED_PRODUCT", "message": "目标产品不支持该策略类型"},
        "policy": {},
        "validation": {"integrity_passed": False, "conflict_free": False},
        "rendered": {},
        "product_results": {},
    }
    template = {
        "finding_id": "F-TPL",
        "finding": {
            "file": "app/items.py", "line": 9, "vuln_type": "idor", "severity": "medium",
            "message": "缺少资源归属校验 <b>注意</b>",
            "source_context": {"code": "   8: a = load()\n   9: return item\n  10: end", "start_line": 8, "end_line": 10},
        },
        "generation_status": "template",
        "deployable": False,
        "missing_fields": ["target_base_url", "target_path"],
        "policy": {
            "policy_id": "POL-TPL", "vuln_type": "idor", "target_host": "", "target_method": "",
            "target_path": "", "ttl_hours": 72, "rules": [],
        },
        "validation": {"integrity_passed": False, "conflict_free": False, "integrity_issues": [], "conflict_issues": []},
        "rendered": {},
        "product_results": {},
        "strategy_analysis": {
            "engine": "agent", "used": False,
            "error": {"code": "LLM_NOT_CONFIGURED", "message": "未配置 LLM"},
        },
    }
    engine_mode = {
        "finding_id": "F-ENGINE",
        "finding": {
            "file": "app/comment.py", "line": 4, "vuln_type": "xss", "severity": "low",
            "message": "评论未转义",
        },
        "generation_status": "success",
        "deployable": True,
        "policy": {
            "policy_id": "POL-ENGINE", "vuln_type": "xss", "target_host": "demo.internal",
            "target_method": "POST", "target_path": "/comments", "ttl_hours": None,
            "rules": [{
                "rule_id": "R-X", "type": "param_validate", "action": "sanitize", "stage": "request",
                "priority": None, "products": ["waf"],
                "conditions": [{"field": "body.comment", "op": "regex", "value": "<[^>]+>"}],
                "note": "净化评论内容",
            }],
        },
        "validation": {"integrity_passed": True, "conflict_free": True},
        "rendered": {},
        "product_results": {"modsecurity": {"status": "generated"}},
        "strategy_analysis": {
            "engine": "agent", "used": True, "mode": "engine", "policy_source": "engine-baseline",
            "thinking": [{"actor": "harness", "title": "生成基线", "status": "ok"}],
        },
    }
    generic = {
        "finding_id": "F-GENERIC",
        "finding": {"file": "app/math.py", "line": 12, "vuln_type": "integer_overflow", "severity": "medium"},
        "generation_status": "success",
        "deployable": True,
        "policy": {
            "policy_id": "POL-GENERIC", "vuln_type": "integer_overflow", "target_host": "demo.internal",
            "target_method": "*", "target_path": "/calc", "ttl_hours": 24,
            "rules": [{
                "rule_id": "R-G1", "type": "rasp_hook", "action": "deny", "stage": "runtime",
                "priority": 10, "products": ["rasp"], "conditions": [],
                "note": "通用 draft 隔离",
            }],
        },
        "validation": {"integrity_passed": True, "conflict_free": True},
        "rendered": {"openrasp": {"notes": ["通用 draft 检测点"]}},
        "product_results": {"openrasp": {"status": "generated"}},
        "strategy_analysis": {
            "engine": "agent", "used": True, "mode": "llm-explanation", "model": "test-model",
            "rounds": 1, "valid_rounds": 0, "agreement": 0, "stable": False,
            "generic_baseline": True, "fallback_reason": "llm-error", "explanation": "无专门映射，沿用通用基线。",
            "thinking": [{"actor": "agent", "title": "第 1 轮", "status": "warn", "model": "test-model", "duration_ms": 5}],
        },
    }
    minimal = {
        "finding_id": "F-MIN",
        "finding": {
            "vuln_type": "unknown_kind", "summary_trace": "not-a-list", "vuln": "oops",
            "related_locations": ["bad", {"role": "入口", "file": "y.py", "line": 2}],
        },
        "generation_status": "success",
        "deployable": True,
        "policy": {
            "policy_id": "POL-MIN", "rules": [{
                "rule_id": "R-M1", "type": "zzz_unknown", "action": "block", "stage": "custom",
                "priority": 1, "products": [], "conditions": [], "note": "",
            }],
        },
        "validation": {},
        "rendered": {},
        "product_results": {},
    }
    result = {
        "project_name": "混合结果",
        "findings_count": 5,
        "combined_validation": {"integrity_passed": False, "conflict_free": False},
        "warnings": ["存在生成失败或待绑定条目，请勿直接下发。"],
        "policies": [failed, template, engine_mode, generic, minimal],
    }
    pdf = visual_report_pdf(result)
    _assert_pdf(pdf, min_pages=6, min_bytes=20000)

    single_generic = visual_report_pdf(result, item=generic)
    _assert_pdf(single_generic, min_pages=2, min_bytes=8000)
    assert _pages(single_generic) < _pages(pdf)


def test_visual_report_pdf_includes_overview_and_evidence_manifest_sections():
    item = _rich_item()
    result = {
        "project_name": "对齐验证项目",
        "revision": "r0004-cafebabe",
        "created_at": "2026-12-28T10:00:00+00:00",
        "findings_count": 1,
        "combined_validation": {"integrity_passed": True, "conflict_free": True},
        "warnings": ["部署前需人工验证业务范围与误报影响。"],
        "policies": [item],
    }
    pdf = visual_report_pdf(result)
    _assert_pdf(pdf, min_pages=3, min_bytes=20000)
    failed = {
        "finding_id": "F-FAIL",
        "finding": {"file": "app/a.py", "line": 1, "vuln_type": "xss", "severity": "low"},
        "generation_status": "failed",
        "policy": {},
        "rendered": {},
        "validation": {},
    }
    failed_pdf = visual_report_pdf({"project_name": "失败", "policies": [failed]})
    _assert_pdf(failed_pdf, min_pages=2, min_bytes=8000)
    assert _pages(failed_pdf) == 2
    assert _pages(pdf) >= _pages(failed_pdf) + 2
