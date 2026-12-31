"""Native PDF rendering of the PPT-style visual report.

Renders the same slide content as ``policyguard_engine.core.visual_report``
using reportlab (A4 landscape: one cover page plus one section per finding) so
the Agent emits a real PDF on its own, without asking the browser to print the
HTML copy. reportlab is imported lazily; a CJK TrueType font is discovered from
the host (override with ``PG_AGENT_PDF_FONT`` / ``PG_AGENT_PDF_FONT_BOLD`` in
``path`` or ``path#ttcIndex`` form) and falls back to the built-in
``STSong-Light`` CID font when no usable file exists.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from policyguard_engine.core import visual_report as vr

VISUAL_REPORT_PDF_FILENAME = "防护报告.pdf"
PDF_MEDIA_TYPE = "application/pdf"

_INK = "#162338"
_MUTED = "#5f6f85"
_LINE = "#d9e3f0"
_BLUE = "#2856d9"
_AGENT = "#1f7a5c"

_MAX_SOURCE_LINES = 22
_MAX_CODE_LINE_CHARS = 200
_MAX_EXCERPT_CHARS = 900
_MAX_OUTPUT_CHARS = 700
_MAX_REASONING_CHARS = 800

_REGULAR_FONT_NAME = "PolicyGuardCJK"
_BOLD_FONT_NAME = "PolicyGuardCJKBold"
_FALLBACK_FONT_NAME = "STSong-Light"

_RENDER_LOCK = threading.Lock()
_FONT_LOCK = threading.Lock()
_FONT_PAIR: tuple[str, str] | None = None

_CHIP_OK = ("#23684a", "#e6f5ec")
_CHIP_WARN = ("#93600d", "#fff3df")
_CHIP_ERROR = ("#a92935", "#ffecee")
_CHIP_INFO = ("#2358b0", "#e7f1ff")
_CHIP_NEUTRAL = ("#5d6c81", "#eef2f7")

_STATUS_CHIP = {"success": _CHIP_OK, "template": _CHIP_WARN, "failed": _CHIP_ERROR}
_ENGINE_CHIP = {"agent": _CHIP_INFO, "fallback": _CHIP_WARN, "builtin": _CHIP_NEUTRAL}
_SEVERITY_CHIP = {
    "critical": ("#ad3944", "#ffecee"), "high": ("#ad3944", "#ffecee"),
    "medium": ("#93600d", "#fff3df"), "low": ("#3968ad", "#e9f1ff"),
    "info": ("#5a6a7f", "#eef2f7"), "informational": ("#5a6a7f", "#eef2f7"),
}
_ACTION_CHIP = {
    "deny": ("#a92935", "#ffecee"), "allow": ("#28613f", "#eaf7ef"), "sanitize": ("#83530d", "#fff3df"),
}
_THINK_STATUS_CHIP = {
    "ok": ("#28613f", "#e6f5ec"), "warn": ("#93600d", "#fff3df"),
    "error": ("#a92935", "#ffecee"), "info": ("#55708f", "#eef2f7"),
}
_NOTICE_COLORS = {
    "ok": ("#28613f", "#eaf7ef"), "warn": ("#83530d", "#fff5e6"),
    "error": ("#a92935", "#ffecee"), "info": ("#315b9d", "#edf4ff"),
}

_DARWIN_FONTS: tuple[tuple[str, str | None], ...] = (
    ("/System/Library/Fonts/STHeiti Light.ttc#1", "/System/Library/Fonts/STHeiti Medium.ttc#1"),
    ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", None),
    ("/Library/Fonts/Arial Unicode.ttf", None),
    ("/System/Library/Fonts/Hiragino Sans GB.ttc#0", None),
)
_WINDOWS_FONTS: tuple[tuple[str, str | None], ...] = (
    ("C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/msyhbd.ttc"),
    ("C:/Windows/Fonts/msyh.ttf", "C:/Windows/Fonts/msyhbd.ttf"),
    ("C:/Windows/Fonts/simhei.ttf", None),
    ("C:/Windows/Fonts/simsun.ttc", None),
    ("C:/Windows/Fonts/Deng.ttf", "C:/Windows/Fonts/Dengb.ttf"),
)
_LINUX_FONTS: tuple[tuple[str, str | None], ...] = (
    ("/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf", None),
    ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", None),
    ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", None),
    ("/usr/share/fonts/truetype/arphic/uming.ttc", None),
    ("/usr/share/fonts/truetype/arphic/ukai.ttc", None),
)


def _esc(value: object) -> str:
    return _xml_escape(str(value if value is not None else ""))


def _multiline(value: object) -> str:
    return _esc(value).replace("\r\n", "\n").replace("\n", "<br/>")


_SPACE_RUN_RE = re.compile(r"^ +| {2,}")


def _pre_line(text: str) -> str:
    escaped = _esc(text).replace("\t", "    ")
    return _SPACE_RUN_RE.sub(lambda match: "\u00a0" * len(match.group(0)), escaped)


def _pre(text: str) -> str:
    lines = text.replace("\r\n", "\n").split("\n")
    return "<br/>".join(_pre_line(line) if line else " " for line in lines)


def _clip_text(value: object, limit: int) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _chip(label: object, fg: str, bg: str) -> str:
    return f'<font backColor="{bg}" color="{fg}"> {_esc(label)} </font>'


def _split_spec(spec: str) -> tuple[str, int]:
    path, sep, index = spec.rpartition("#")
    if sep and index.isdigit():
        return path, int(index)
    return spec, 0


def _platform_fonts() -> tuple[tuple[str, str | None], ...]:
    if sys.platform == "darwin":
        return _DARWIN_FONTS
    if os.name == "nt":
        return _WINDOWS_FONTS
    return _LINUX_FONTS


def _fontconfig_candidates() -> list[str]:
    executable = shutil.which("fc-match")
    if executable is None:
        return []
    try:
        completed = subprocess.run(
            [executable, "-f", "%{file}\n", "sans-serif:lang=zh-cn"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in completed.stdout.splitlines() if line.strip()][:3]


def _font_preferences() -> list[tuple[str, str | None]]:
    preferences: list[tuple[str, str | None]] = []
    override = os.environ.get("PG_AGENT_PDF_FONT", "").strip()
    if override:
        bold_override = os.environ.get("PG_AGENT_PDF_FONT_BOLD", "").strip() or override
        preferences.append((override, bold_override))
    preferences.extend(_platform_fonts())
    preferences.extend((path, None) for path in _fontconfig_candidates())
    return preferences


def _register_ttf(name: str, spec: str) -> bool:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    path, index = _split_spec(spec)
    if not Path(path).is_file():
        return False
    try:
        pdfmetrics.registerFont(TTFont(name, path, subfontIndex=index))
    except Exception:
        return False
    return True


def _ensure_fonts() -> tuple[str, str]:
    global _FONT_PAIR
    with _FONT_LOCK:
        if _FONT_PAIR is not None:
            return _FONT_PAIR
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont

        for regular_spec, bold_spec in _font_preferences():
            if not _register_ttf(_REGULAR_FONT_NAME, regular_spec):
                continue
            bold_registered = (
                isinstance(bold_spec, str) and bool(bold_spec) and bold_spec != regular_spec
                and _register_ttf(_BOLD_FONT_NAME, bold_spec)
            )
            bold_name = _BOLD_FONT_NAME if bold_registered else _REGULAR_FONT_NAME
            pdfmetrics.registerFontFamily(
                _REGULAR_FONT_NAME, normal=_REGULAR_FONT_NAME, bold=bold_name,
                italic=_REGULAR_FONT_NAME, boldItalic=bold_name,
            )
            _FONT_PAIR = (_REGULAR_FONT_NAME, bold_name)
            return _FONT_PAIR
        pdfmetrics.registerFont(UnicodeCIDFont(_FALLBACK_FONT_NAME))
        pdfmetrics.registerFontFamily(
            _FALLBACK_FONT_NAME, normal=_FALLBACK_FONT_NAME, bold=_FALLBACK_FONT_NAME,
            italic=_FALLBACK_FONT_NAME, boldItalic=_FALLBACK_FONT_NAME,
        )
        _FONT_PAIR = (_FALLBACK_FONT_NAME, _FALLBACK_FONT_NAME)
        return _FONT_PAIR


@lru_cache(maxsize=None)
def _color(value: str) -> Any:
    from reportlab.lib import colors

    return colors.HexColor(value)


def _p(markup: str, styles: dict[str, Any], key: str) -> Any:
    from reportlab.platypus import Paragraph

    return Paragraph(markup, styles[key])


def _build_styles(regular: str, bold: str) -> dict[str, Any]:
    from reportlab.lib.styles import ParagraphStyle

    def style(name: str, **overrides: Any) -> Any:
        base: dict[str, Any] = {
            "fontName": regular, "fontSize": 8.4, "leading": 12.0,
            "textColor": _INK, "wordWrap": "CJK",
        }
        base.update(overrides)
        return ParagraphStyle(name, **base)

    return {
        "title": style("title", fontName=bold, fontSize=19, leading=25),
        "eyebrow": style("eyebrow", fontSize=7.4, leading=10, textColor=_BLUE),
        "meta": style("meta", fontSize=8.2, leading=12, textColor=_MUTED),
        "h1": style("h1", fontName=bold, fontSize=11, leading=15),
        "h2": style("h2", fontName=bold, fontSize=9.6, leading=13.5),
        "body": style("body"),
        "note": style("note", fontSize=7.8, leading=11, textColor=_MUTED),
        "bullet": style("bullet", fontSize=8.0, leading=11.5, leftIndent=9, firstLineIndent=-9, spaceBefore=1.6),
        "mono_block": style("mono_block", fontSize=6.9, leading=9.4, textColor="#2c4666"),
        "label": style("label", fontName=bold, fontSize=7.0, leading=9.4, textColor="#4d6a96"),
        "th": style("th", fontName=bold, fontSize=7.2, leading=9.6, textColor=_MUTED),
        "td": style("td", fontSize=7.2, leading=9.8),
        "step_title": style("step_title", fontSize=8.0, leading=11.2),
        "code": style("code", fontSize=7.0, leading=9.8, textColor="#2c3e55"),
        "code_ln": style("code_ln", fontSize=7.0, leading=9.8, textColor="#93a1b4", alignment=2),
        "code_tag": style("code_tag", fontName=bold, fontSize=6.2, leading=8.4),
    }


def _card(
    flowables: list[Any], width: float, *, accent: str | None = None, top: str | None = None,
    background: str = "#ffffff", border: str = _LINE,
    left_pad: float = 9, right_pad: float = 9, top_pad: float = 7, bottom_pad: float = 7,
) -> Any:
    from reportlab.platypus import Table, TableStyle

    table = Table([[flowables]], colWidths=[width], splitInRow=1)
    commands: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, -1), _color(background)),
        ("BOX", (0, 0), (-1, -1), 0.6, _color(border)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), left_pad),
        ("RIGHTPADDING", (0, 0), (-1, -1), right_pad),
        ("TOPPADDING", (0, 0), (-1, -1), top_pad),
        ("BOTTOMPADDING", (0, 0), (-1, -1), bottom_pad),
    ]
    if accent:
        commands.append(("LINEBEFORE", (0, 0), (0, -1), 2.2, _color(accent)))
    if top:
        commands.append(("LINEABOVE", (0, 0), (-1, 0), 2.4, _color(top)))
    table.setStyle(TableStyle(commands))
    return table


def _columns(cells: list[Any], sizes: list[float], gap: float) -> Any:
    from reportlab.platypus import Table, TableStyle

    table = Table([cells], colWidths=sizes, splitInRow=1)
    commands: list[tuple[Any, ...]] = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]
    last = len(cells) - 1
    for index in range(len(cells)):
        commands.append(("LEFTPADDING", (index, 0), (index, 0), 0.0 if index == 0 else gap / 2))
        commands.append(("RIGHTPADDING", (index, 0), (index, 0), 0.0 if index == last else gap / 2))
    table.setStyle(TableStyle(commands))
    return table


def _boxed(flowables: list[Any], width: float, *, background: str, border: str, left_pad: float = 7) -> Any:
    from reportlab.platypus import Table, TableStyle

    table = Table([[flowables]], colWidths=[width], splitInRow=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), _color(background)),
        ("BOX", (0, 0), (-1, -1), 0.5, _color(border)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), left_pad),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _notice(markup: str, tone: str, styles: dict[str, Any], width: float) -> Any:
    fg, bg = _NOTICE_COLORS.get(tone, _NOTICE_COLORS["info"])
    return _boxed([_p(f'<font color="{fg}">{markup}</font>', styles, "body")], width, background=bg, border=bg)


def _empty_note(text: str, styles: dict[str, Any], width: float) -> Any:
    return _boxed([_p(_esc(text), styles, "note")], width, background="#f3f6fa", border="#f3f6fa")


def _labeled_box(label: str, text: str, styles: dict[str, Any], width: float) -> Any:
    return _boxed(
        [_p(_esc(label), styles, "label"), _p(_multiline(text), styles, "body")],
        width, background="#f5f9ff", border="#c9d8ef",
    )


def _excerpt_block(text: str, styles: dict[str, Any], width: float) -> Any:
    return _boxed([_p(_pre(text), styles, "mono_block")], width, background="#f6f9fc", border="#dde6f1", left_pad=6)


def _validation_chips(validation: dict[str, Any]) -> str:
    integrity = bool(validation.get("integrity_passed"))
    conflict_free = bool(validation.get("conflict_free"))
    first = _chip(f"完整性{'通过' if integrity else '未通过或待检查'}", *(_CHIP_OK if integrity else _CHIP_ERROR))
    second = _chip("未发现规则冲突" if conflict_free else "存在冲突或待检查", *(_CHIP_OK if conflict_free else _CHIP_ERROR))
    return f"{first} {second}"


def _facts_grid(facts: list[tuple[str, str]], styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Table, TableStyle

    cells = [
        _p(f'<font size="6.6" color="{_MUTED}">{_esc(name)}</font><br/><b>{_esc(value)}</b>', styles, "td")
        for name, value in facts
    ]
    if len(cells) % 2:
        cells.append(_p("", styles, "td"))
    rows = [cells[index:index + 2] for index in range(0, len(cells), 2)]
    table = Table(rows, colWidths=[width / 2, width / 2])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), _color("#f8fafd")),
        ("BOX", (0, 0), (-1, -1), 0.5, _color("#e3eaf4")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, _color("#e3eaf4")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def _cover(result: dict[str, Any], policies: list[dict[str, Any]], styles: dict[str, Any], width: float) -> list[Any]:
    from reportlab.platypus import Spacer, Table, TableStyle

    flow: list[Any] = [_p(_esc(vr.VISUAL_REPORT_TITLE), styles, "eyebrow"), Spacer(1, 2)]
    title = _esc(result.get("project_name") or "未命名项目")
    revision = str(result.get("revision") or "")
    if revision:
        title += f'<font size="10" color="{_MUTED}">  {_esc(revision)}</font>'
    flow.append(_p(title, styles, "title"))
    kinds = list(dict.fromkeys(
        str(vr._vuln_type(entry, vr._as_dict(entry.get("finding")))) for entry in policies
    ))
    kind_labels = "、".join(vr.VULNERABILITY_NAMES.get(kind, kind) for kind in kinds if kind in vr.VULNERABILITY_NAMES) or "无"
    created = str(result.get("created_at") or "")
    flow.append(Spacer(1, 3))
    flow.append(_p(_esc(f"生成时间 {created} · 共 {len(policies)} 项发现 · 漏洞类型 {kind_labels}"), styles, "meta"))
    verdict_state, verdict_label, verdict_summary = vr._overall_verdict(policies)
    evidence = vr._evidence_items(policies)
    verdict_colors = {"ok": _CHIP_OK, "warn": _CHIP_WARN, "error": _CHIP_ERROR}.get(verdict_state, _CHIP_NEUTRAL)
    flow.append(Spacer(1, 5))
    flow.append(_p("01 报告概要", styles, "h2"))
    flow.append(Spacer(1, 2))
    flow.append(_p(f"{_chip(f'判定 · {verdict_label}', *verdict_colors)}  {_esc(verdict_summary)}", styles, "body"))
    facts: list[tuple[str, str]] = [("发现条目", f"{len(policies)} 项"), ("漏洞类型", kind_labels)]
    combined = vr._as_dict(result.get("combined_validation"))
    if combined:
        facts.append(("组合校验", f"完整性{'通过' if combined.get('integrity_passed') else '未通过'} · "
                                   f"{'无冲突' if combined.get('conflict_free') else '有冲突'}"))
    facts.append(("证据条目", f"{len(evidence)} 项"))
    facts.append(("验证层级", "结构完整性与冲突校验（不含动态复验）"))
    targets: list[str] = []
    for entry in policies:
        policy = vr._as_dict(entry.get("policy"))
        host, path = policy.get("target_host"), policy.get("target_path")
        if host or path:
            target = f"{policy.get('target_method') or '*'} {host or '待绑定'}{path or ''}"
            if target not in targets:
                targets.append(target)
    if targets:
        facts.append(("目标入口", "；".join(targets[:3]) + (" 等" if len(targets) > 3 else "")))
    flow.append(Spacer(1, 4))
    flow.append(_facts_grid(facts, styles, width))
    badges: list[str] = []
    for entry in policies:
        status = str(entry.get("generation_status") or "success")
        badges.append(_chip(vr.GENERATION_STATUS_LABELS.get(status, status), *_STATUS_CHIP.get(status, _CHIP_OK)))
    combined = vr._as_dict(result.get("combined_validation"))
    if combined:
        passed = bool(combined.get("integrity_passed"))
        badges.append(_chip(f"组合完整性{'通过' if passed else '未通过'}", *(_CHIP_OK if passed else _CHIP_ERROR)))
        free = bool(combined.get("conflict_free"))
        badges.append(_chip(f"组合{'无冲突' if free else '有冲突'}", *(_CHIP_OK if free else _CHIP_ERROR)))
    if badges:
        flow.append(Spacer(1, 4))
        flow.append(_p(" ".join(badges), styles, "body"))
    if not policies:
        flow.append(Spacer(1, 8))
        flow.append(_empty_note("本次结果没有可展示的策略条目。", styles, width))
    else:
        flow.append(Spacer(1, 10))
        flow.append(_p("发现总览", styles, "h2"))
        flow.append(Spacer(1, 3))
        rows: list[list[Any]] = [[
            _p("序号", styles, "th"), _p("位置", styles, "th"), _p("漏洞类型", styles, "th"),
            _p("严重级别", styles, "th"), _p("生成状态", styles, "th"), _p("分析引擎", styles, "th"),
        ]]
        for index, entry in enumerate(policies, start=1):
            finding = vr._as_dict(entry.get("finding"))
            file_name = str(finding.get("file") or entry.get("finding_id") or "未知文件")
            line_no = finding.get("line")
            severity_key = str(vr._severity_raw(finding) or "").strip().lower()
            severity = vr.SEVERITY_NAMES.get(severity_key, "未评级")
            status = str(entry.get("generation_status") or "success")
            _, engine_label, _ = vr._engine_info(entry)
            rows.append([
                _p(str(index), styles, "td"),
                _p(f"{_esc(file_name)}:{_esc(line_no if line_no is not None else '?')}", styles, "td"),
                _p(_esc(vr._vuln_label(vr._vuln_type(entry, finding))), styles, "td"),
                _p(_esc(severity), styles, "td"),
                _p(_esc(vr.GENERATION_STATUS_LABELS.get(status, status)), styles, "td"),
                _p(_esc(engine_label), styles, "td"),
            ])
        fractions = [0.04, 0.44, 0.14, 0.10, 0.12, 0.16]
        agenda = Table(rows, colWidths=[width * fraction for fraction in fractions], repeatRows=1)
        agenda.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _color("#f1f5fb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_color("#ffffff"), _color("#f8fafd")]),
            ("BOX", (0, 0), (-1, -1), 0.6, _color(_LINE)),
            ("LINEBELOW", (0, 0), (-1, 0), 0.6, _color(_LINE)),
            ("LINEBELOW", (0, 1), (-1, -1), 0.4, _color("#e6ecf4")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        flow.append(agenda)
    warnings = [str(note) for note in vr._as_list(result.get("warnings")) if note]
    if warnings:
        flow.append(Spacer(1, 10))
        items: list[Any] = [_p("使用提醒与验证边界", styles, "h1")]
        for note in warnings:
            items.append(_p("• " + _esc(note), styles, "bullet"))
        flow.append(_card(items, width, background="#fffdf7", border="#f0e0bf"))
    flow.append(Spacer(1, 10))
    flow.append(_p(
        "本报告由临时防护策略生成工具在本地直接生成 PDF，可在 harness 中打开或下载，无需浏览器打印。"
        "部署前应验证产品兼容性、漏洞拦截效果与正常业务影响。",
        styles, "note",
    ))
    return flow


def _slide_banner(item: dict[str, Any], index: int, total: int, styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Table, TableStyle

    finding = vr._as_dict(item.get("finding"))
    file_name = str(finding.get("file") or item.get("finding_id") or "未知文件")
    line_no = finding.get("line")
    vuln_label = vr._vuln_label(vr._vuln_type(item, finding))
    severity_key = str(vr._severity_raw(finding) or "").strip().lower()
    severity = vr.SEVERITY_NAMES.get(severity_key, "未评级")
    status = str(item.get("generation_status") or "success")
    engine_kind, engine_label, _ = vr._engine_info(item)
    heading = f"{_esc(file_name)}:{_esc(line_no if line_no is not None else '?')} · {_esc(vuln_label)}"
    markup = (
        f"{_chip(f'{index + 1:02d}', '#ffffff', '#1f3656')} "
        f"{_chip(f'发现 {index}/{total}', '#2856b5', '#e3ecfb')} "
        f"<b>{heading}</b>  "
        f"{_chip(severity, *_SEVERITY_CHIP.get(severity_key, ('#5a6a7f', '#eef2f7')))} "
        f"{_chip(vr.GENERATION_STATUS_LABELS.get(status, status), *_STATUS_CHIP.get(status, _CHIP_OK))} "
        f"{_chip(engine_label, *_ENGINE_CHIP.get(engine_kind, _CHIP_NEUTRAL))}"
    )
    table = Table([[_p(markup, styles, "h1")]], colWidths=[width])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), _color("#eef3fb")),
        ("BOX", (0, 0), (-1, -1), 0.6, _color("#d7e2f0")),
        ("LINEBEFORE", (0, 0), (0, -1), 2.6, _color(_BLUE)),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return table


def _source_card(item: dict[str, Any], finding: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Spacer, Table, TableStyle

    inner = width - 18
    vuln_label = vr._vuln_label(vr._vuln_type(item, finding))
    severity_key = str(vr._severity_raw(finding) or "").strip().lower()
    severity = vr.SEVERITY_NAMES.get(severity_key, "未评级")
    file_name = str(finding.get("file") or "未知文件")
    line_no = finding.get("line")
    content: list[Any] = [
        _p("<b>源码节选</b>", styles, "h1"),
        _p(_esc(f"{file_name}:{line_no if line_no is not None else '?'} · {vuln_label} · {severity}"), styles, "note"),
    ]
    context = vr._as_dict(finding.get("source_context"))
    code = context.get("code")
    if isinstance(code, str) and code.strip():
        start, end = context.get("start_line"), context.get("end_line")
        span = f"行 {start}-{end}" if start and end else ""
        note = f"代码块 {file_name}: {line_no}" + (f"（{span}，保留原行号；…为省略）" if span else "（保留原行号；…为省略）")
        content.append(_p(_esc(note), styles, "note"))
        content.append(Spacer(1, 2))
        sink = vr._sink_lines(finding)
        lines = code.splitlines()
        if len(lines) > _MAX_SOURCE_LINES:
            hit_index: int | None = None
            for position, raw_line in enumerate(lines):
                match = vr._LINE_RE.match(raw_line)
                if match and line_no == int(match.group(1)):
                    hit_index = position
                    break
            window_start = 0 if hit_index is None else max(0, min(hit_index - _MAX_SOURCE_LINES // 2, len(lines) - _MAX_SOURCE_LINES))
            content.append(_p(_esc(f"代码块共 {len(lines)} 行，此处节选其中 {_MAX_SOURCE_LINES} 行展示。"), styles, "note"))
            lines = lines[window_start:window_start + _MAX_SOURCE_LINES]
        rows: list[list[Any]] = []
        hit_rows: list[int] = []
        sink_rows: list[int] = []
        matched = False
        for raw_line in lines:
            match = vr._LINE_RE.match(raw_line)
            if not match:
                rows.append([
                    _p("·", styles, "code_ln"),
                    _p(_pre_line(raw_line[:_MAX_CODE_LINE_CHARS]) or " ", styles, "code"),
                    _p("", styles, "code_tag"),
                ])
                continue
            number = int(match.group(1))
            text = match.group(2)
            if len(text) > _MAX_CODE_LINE_CHARS:
                text = text[:_MAX_CODE_LINE_CHARS - 1] + "…"
            row_index = len(rows)
            if line_no == number:
                matched = True
                hit_rows.append(row_index)
                tag = _chip("命中行", "#a92935", "#f8d7db")
            elif number in sink:
                sink_rows.append(row_index)
                tag = _chip("sink", "#83530d", "#f6e3bd")
            else:
                tag = ""
            rows.append([
                _p(str(number), styles, "code_ln"),
                _p(_pre_line(text) or " ", styles, "code"),
                _p(tag, styles, "code_tag"),
            ])
        if not matched and line_no is not None:
            content.append(_p("命中行不在节选范围内，请结合完整源码核对。", styles, "note"))
        code_table = Table(rows, colWidths=[24, inner - 24 - 34, 34])
        commands: list[tuple[Any, ...]] = [
            ("BACKGROUND", (0, 0), (-1, -1), _color("#f6f9fc")),
            ("BOX", (0, 0), (-1, -1), 0.6, _color("#dde6f1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 1.4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.4),
        ]
        for row_index in hit_rows:
            commands.append(("BACKGROUND", (0, row_index), (-1, row_index), _color("#fff0f1")))
            commands.append(("LINEBEFORE", (0, row_index), (0, row_index), 2, _color("#d64553")))
        for row_index in sink_rows:
            commands.append(("BACKGROUND", (0, row_index), (-1, row_index), _color("#fff8e8")))
            commands.append(("LINEBEFORE", (0, row_index), (0, row_index), 2, _color("#d19a2c")))
        code_table.setStyle(TableStyle(commands))
        content.append(code_table)
    else:
        content.append(_empty_note("未附带源码上下文（仅使用漏洞 JSON 输入或未启用源码片段增强时出现）。", styles, inner))
    bullets: list[str] = []
    if finding.get("message"):
        bullets.append(f"<b>问题描述：</b>{_esc(finding.get('message'))}")
    if finding.get("rule_id"):
        bullets.append(f"<b>命中规则：</b>{_esc(finding.get('rule_id'))}")
    bullets.append(f"<b>问题位置：</b>{_esc(file_name)}:{_esc(line_no if line_no is not None else '?')}")
    if finding.get("route"):
        bullets.append(f"<b>受影响接口：</b>{_esc(finding.get('method') or '*')} {_esc(finding.get('route'))}")
    for location in vr._as_list(finding.get("related_locations"))[:6]:
        if isinstance(location, dict):
            bullets.append(
                f"<b>{_esc(location.get('role') or '关联位置')}：</b>"
                f"{_esc(location.get('file') or '')}:{_esc(location.get('line') or '')}"
            )
    for bullet in bullets:
        content.append(_p("• " + bullet, styles, "bullet"))
    return _card(content, width)


def _thinking_step(step: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    actor = "agent" if step.get("actor") == "agent" else "harness"
    status = str(step.get("status") or "info")
    if status not in {"ok", "warn", "error", "info"}:
        status = "info"
    if status == "warn":
        accent, background = "#d19a2c", "#fffaf1"
    elif status == "error":
        accent, background = "#c04552", "#fff6f6"
    elif actor == "agent":
        accent, background = _AGENT, "#f5fbf8"
    else:
        accent, background = "#8fa8dc", "#f8fafd"
    actor_chip = (
        _chip(vr.THINKING_ACTOR_LABELS.get(actor, actor), "#22684a", "#e1f3e9")
        if actor == "agent"
        else _chip(vr.THINKING_ACTOR_LABELS.get(actor, actor), "#2856b5", "#e7eefb")
    )
    status_chip = _chip(vr.THINKING_STATUS_LABELS.get(status, status), *_THINK_STATUS_CHIP[status])
    meta: list[str] = []
    if step.get("model"):
        meta.append(str(step["model"]))
    duration = step.get("duration_ms")
    if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
        meta.append(f"{duration} ms")
    meta_html = f' <font size="6.8" color="{_MUTED}">{_esc(" · ".join(meta))}</font>' if meta else ""
    head = f"{actor_chip} <b>{_esc(step.get('title') or '步骤')}</b>{meta_html}  {status_chip}"
    inner = width - 16
    content: list[Any] = [_p(head, styles, "step_title")]
    if step.get("detail"):
        content.append(_p(_esc(step["detail"]), styles, "body"))
    if step.get("output"):
        content.append(_excerpt_block(vr._clip(step["output"], _MAX_OUTPUT_CHARS), styles, inner))
    if step.get("reasoning"):
        content.append(_p("模型推理节选", styles, "label"))
        content.append(_excerpt_block(vr._clip(step["reasoning"], _MAX_REASONING_CHARS), styles, inner))
    return _card(
        content, width, accent=accent, background=background, border="#e1e9f3",
        left_pad=8, right_pad=8, top_pad=5, bottom_pad=5,
    )


def _thinking_block(analysis: dict[str, Any], styles: dict[str, Any], width: float) -> list[Any]:
    from reportlab.platypus import Spacer

    steps = [step for step in vr._as_list(analysis.get("thinking")) if isinstance(step, dict)]
    if not steps:
        return []
    harness = sum(1 for step in steps if step.get("actor") == "harness")
    agent = sum(1 for step in steps if step.get("actor") == "agent")
    out: list[Any] = [
        Spacer(1, 5),
        _p(
            f'<b>思考过程</b>  <font size="7" color="{_MUTED}">'
            f"Harness 编排 {harness} 步 · 智能体推理 {agent} 步</font>",
            styles, "h2",
        ),
    ]
    for step in steps:
        out.append(Spacer(1, 3))
        out.append(_thinking_step(step, styles, width))
    return out


def _analysis_card(item: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Spacer

    inner = width - 18
    kind, label, detail = vr._engine_info(item)
    fg, bg = _ENGINE_CHIP.get(kind, _CHIP_NEUTRAL)
    content: list[Any] = [_p(f"<b>综合分析结果</b>  {_chip(label, fg, bg)}", styles, "h1")]
    analysis = item.get("strategy_analysis")
    if not isinstance(analysis, dict) or not analysis:
        content.append(_empty_note(
            "本次使用内置规则引擎（未启用智能体核心算法）；配置由 0.5.7 规则引擎直接生成并完成校验。",
            styles, inner,
        ))
        validation = vr._as_dict(item.get("validation"))
        if validation:
            content.append(Spacer(1, 4))
            content.append(_p(_validation_chips(validation), styles, "body"))
        return _card(content, width)
    if detail:
        content.append(_p(_esc(detail), styles, "note"))
    facts: list[tuple[str, str]] = []
    mode = analysis.get("mode")
    if mode:
        facts.append(("分析模式", vr.ANALYSIS_MODE_LABELS.get(str(mode), str(mode))))
    source = analysis.get("policy_source")
    if source:
        facts.append(("策略来源", vr.POLICY_SOURCE_LABELS.get(str(source), str(source))))
    if analysis.get("generic_baseline") is True:
        facts.append(("基线类型", "通用 draft（无专门映射）"))
    if analysis.get("model"):
        facts.append(("模型", str(analysis.get("model"))))
    if mode in {"llm", "llm-explanation", "engine-fallback"} and analysis.get("rounds") is not None:
        stable = "稳定" if analysis.get("stable") else "未达严格过半"
        facts.append((
            "多轮结果",
            f"{analysis.get('rounds')} 轮 · 有效 {analysis.get('valid_rounds') or 0} · "
            f"一致 {analysis.get('agreement') or 0} · {stable}",
        ))
    reason = analysis.get("fallback_reason")
    if reason:
        facts.append(("回退原因", vr.FALLBACK_REASON_LABELS.get(str(reason), str(reason))))
    error = vr._as_dict(analysis.get("error"))
    if error:
        facts.append(("回退错误", f"{error.get('code') or 'ERROR'}：{error.get('message') or '已回退内置算法'}"))
    round_errors = vr._as_list(analysis.get("round_errors"))
    if round_errors:
        facts.append(("逐轮问题", "、".join(str(code) for code in round_errors)))
    if facts:
        content.append(Spacer(1, 3))
        content.append(_facts_grid(facts, styles, inner))
    explanation = analysis.get("explanation")
    if isinstance(explanation, str) and explanation.strip():
        content.append(Spacer(1, 4))
        content.append(_labeled_box("策略解释", explanation.strip(), styles, inner))
    content.extend(_thinking_block(analysis, styles, inner))
    return _card(content, width)


def _propagation_card(finding: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Spacer

    inner = width - 18
    content: list[Any] = [_p("<b>问题传播路径与 PoC</b>", styles, "h1")]
    trace = finding.get("summary_trace")
    related = finding.get("related_locations")
    vuln = finding.get("vuln") if isinstance(finding.get("vuln"), dict) else None
    has_any = False
    if isinstance(trace, list) and trace:
        has_any = True
        steps = [str(step) for step in trace[:8]]
        flow = ' <font color="#7f93ad"><b>→</b></font> '.join(_chip(step, "#2c4666", "#f0f6ff") for step in steps)
        content.append(Spacer(1, 2))
        content.append(_p(f"{_chip('传播路径', '#2856b5', '#e3ecfb')}  {flow}", styles, "body"))
    if isinstance(related, list) and related:
        for location in related[:6]:
            if isinstance(location, dict):
                has_any = True
                content.append(_p(
                    f"{_chip(location.get('role') or '位置', '#83530d', '#fff3df')}  "
                    f"{_esc(location.get('file') or '')}:{_esc(location.get('line') or '')}",
                    styles, "bullet",
                ))
    if vuln:
        poc = vr._as_dict(vuln.get("poc"))
        rows: list[tuple[str, str]] = []
        if poc.get("method") or poc.get("uri"):
            rows.append(("请求", f"{poc.get('method') or '*'} {poc.get('uri') or ''}"))
        if poc.get("query"):
            rows.append(("Query", str(vr._clip(poc.get("query"), 300))))
        if poc.get("body"):
            rows.append(("Body", str(vr._clip(poc.get("body"), 300))))
        if vuln.get("title"):
            rows.append(("漏洞标题", str(vuln.get("title"))))
        if vuln.get("description"):
            rows.append(("漏洞描述", str(vr._clip(vuln.get("description"), 300))))
        if rows:
            has_any = True
            box_items: list[Any] = [_p("PoC 示例（已确认漏洞输入）", styles, "label")]
            for name, value in rows:
                box_items.append(_p(f"<b>{_esc(name)}：</b>{_esc(value)}", styles, "td"))
            content.append(Spacer(1, 3))
            content.append(_boxed(box_items, inner, background="#f8fafd", border="#dde6f1"))
    if not has_any:
        content.append(_empty_note(
            "静态候选发现：未提供调用链与已确认 PoC；请结合代码上下文与接口重放进行人工核对。",
            styles, inner,
        ))
    return _card(content, width)


def _rendered_excerpt(rendered_key: str, value: object, styles: dict[str, Any], width: float) -> list[Any]:
    out: list[Any] = []
    if rendered_key == "modsecurity" and isinstance(value, str) and value.strip():
        lines = [line for line in value.splitlines() if line.startswith("SecRule ")] or value.splitlines()
        out.append(_p("ModSecurity 规则节选", styles, "label"))
        out.append(_excerpt_block(_clip_text("\n".join(lines), _MAX_EXCERPT_CHARS), styles, width))
    elif rendered_key == "apisix" and isinstance(value, dict) and value:
        text = json.dumps(value, ensure_ascii=False, indent=2)
        out.append(_p("APISIX 路由插件节选", styles, "label"))
        out.append(_excerpt_block(_clip_text(text, _MAX_EXCERPT_CHARS), styles, width))
    elif rendered_key == "openrasp" and isinstance(value, dict) and value:
        notes = [str(note) for note in vr._as_list(value.get("notes")) if note]
        for note in notes[:4]:
            out.append(_p("• " + _esc(note), styles, "bullet"))
        if value.get("plugin_filename"):
            plugin = str(value.get("plugin_source") or "")
            line = f"插件文件：{value.get('plugin_filename')}"
            if plugin:
                line += f"（{len(plugin)} 字符，随配置包下发）"
            out.append(_p(_esc(line), styles, "note"))
            if plugin:
                out.append(_excerpt_block(_clip_text(plugin, _MAX_EXCERPT_CHARS), styles, width))
    return out


def _product_card(
    item: dict[str, Any], rendered_key: str, product_key: str, title: str, subtitle: str,
    styles: dict[str, Any], width: float,
) -> Any:
    from reportlab.platypus import Spacer

    inner = width - 16
    policy = vr._as_dict(item.get("policy"))
    rules = [
        rule for rule in vr._as_list(policy.get("rules"))
        if isinstance(rule, dict) and product_key in vr._as_list(rule.get("products"))
    ]
    rendered = vr._as_dict(item.get("rendered"))
    outcome = vr._as_dict(vr._as_dict(item.get("product_results")).get(product_key))
    status = str(outcome.get("status") or "")
    if status == "generated":
        badge = _chip("已生成配置", *_CHIP_OK)
    elif status:
        badge = _chip("未生成", *_CHIP_WARN)
    else:
        badge = _chip(f"规则 {len(rules)} 条", *_CHIP_NEUTRAL)
    content: list[Any] = [
        _p(f'<b>{_esc(title)}</b> {badge}<br/><font size="6.8" color="{_MUTED}">{_esc(subtitle)}</font>', styles, "h2"),
        Spacer(1, 2),
    ]
    if rules:
        for index, rule in enumerate(rules[:5]):
            if index:
                content.append(Spacer(1, 3))
            rule_type = str(rule.get("type") or "")
            action = str(rule.get("action") or "")
            type_chip = _chip(vr.STRATEGY_TYPE_LABELS.get(rule_type, rule_type), *_CHIP_INFO)
            action_chip = _chip(vr.ACTION_LABELS.get(action, action), *_ACTION_CHIP.get(action, ("#50617a", "#eef2f7")))
            conditions = " 且 ".join(
                _esc(vr._condition_text(condition)) for condition in vr._as_list(rule.get("conditions"))
            ) or "—"
            content.append(_p(
                f"<b>{_esc(rule.get('rule_id') or '规则')}</b> {type_chip} {action_chip}"
                f'<br/><font size="6.8" color="#4c5f78">{conditions}</font>',
                styles, "td",
            ))
        if len(rules) > 5:
            content.append(_p(f"… 其余 {len(rules) - 5} 条规则见 Policy IR 表", styles, "note"))
    excerpt = _rendered_excerpt(rendered_key, rendered.get(rendered_key), styles, inner)
    if excerpt:
        content.extend(excerpt)
    elif not rules:
        content.append(_empty_note("该漏洞类型未生成此产品的防护配置。", styles, inner))
    return _card(content, width, left_pad=8, right_pad=8)


def _products_row(item: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    gap = 8.0
    column = (width - gap * 2) / 3
    cells = [_product_card(item, *spec, styles, column) for spec in vr.PRODUCT_CARDS]
    return _columns(cells, [column, column, column], gap)


def _rules_section(item: dict[str, Any], styles: dict[str, Any], width: float) -> list[Any]:
    from reportlab.platypus import Spacer, Table, TableStyle

    inner = width - 18
    policy = vr._as_dict(item.get("policy"))
    rules = [rule for rule in vr._as_list(policy.get("rules")) if isinstance(rule, dict)]
    validation = vr._as_dict(item.get("validation"))
    content: list[Any] = [
        _p(f"<b>防护策略（Policy IR）</b>  {_validation_chips(validation)}", styles, "h1"),
    ]
    summary = (
        f"策略标识 {policy.get('policy_id') or '—'} · 目标 {policy.get('target_host') or '待绑定'} · "
        f"接口 {policy.get('target_method') or '*'} {policy.get('target_path') or '待补充'} · "
        f"有效期 {policy.get('ttl_hours') or 72} 小时 · {len(rules)} 条规则"
    )
    content.append(_p(_esc(summary), styles, "note"))
    if item.get("generation_status") == "template":
        content.append(_empty_note("待绑定模板：补齐真实目标地址或接口路径后重新生成即可得到可部署配置。", styles, inner))
    for pending in vr._as_list(item.get("missing_fields")):
        content.append(_p(f"待补字段：{_esc(pending)}", styles, "note"))
    if rules:
        header = ["规则 ID", "类型", "条件", "动作", "适用产品", "阶段", "优先级", "备注"]
        rows: list[list[Any]] = [[_p(name, styles, "th") for name in header]]
        for rule in rules:
            rule_type = str(rule.get("type") or "")
            action = str(rule.get("action") or "")
            products = " / ".join(vr.PRODUCT_SHORT.get(str(p), str(p)) for p in vr._as_list(rule.get("products")))
            stage = vr.STAGE_LABELS.get(str(rule.get("stage") or ""), str(rule.get("stage") or ""))
            priority = rule.get("priority") if rule.get("priority") is not None else "—"
            conditions = " 且 ".join(
                _esc(vr._condition_text(condition)) for condition in vr._as_list(rule.get("conditions"))
            ) or "—"
            action_fg, action_bg = _ACTION_CHIP.get(action, ("#50617a", "#eef2f7"))
            rows.append([
                _p(f"<b>{_esc(rule.get('rule_id') or '—')}</b>", styles, "td"),
                _p(
                    f"{_chip(vr.STRATEGY_TYPE_LABELS.get(rule_type, rule_type), *_CHIP_INFO)}"
                    f'<br/><font size="6.2" color="#8a97a8">{_esc(rule_type)}</font>',
                    styles, "td",
                ),
                _p(conditions, styles, "td"),
                _p(
                    f'<font backColor="{action_bg}" color="{action_fg}"> '
                    f"{_esc(vr.ACTION_LABELS.get(action, action))} </font>",
                    styles, "td",
                ),
                _p(_esc(products or "—"), styles, "td"),
                _p(_esc(stage), styles, "td"),
                _p(_esc(priority), styles, "td"),
                _p(_esc(vr._clip(rule.get("note") or "—", 160)), styles, "td"),
            ])
        fractions = [0.135, 0.10, 0.26, 0.095, 0.08, 0.06, 0.045, 0.225]
        table = Table(rows, colWidths=[inner * fraction for fraction in fractions], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _color("#f1f5fb")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_color("#ffffff"), _color("#f8fafd")]),
            ("BOX", (0, 0), (-1, -1), 0.5, _color("#e3eaf4")),
            ("LINEBELOW", (0, 0), (-1, 0), 0.5, _color(_LINE)),
            ("LINEBELOW", (0, 1), (-1, -1), 0.4, _color("#e6ecf4")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        content.append(Spacer(1, 3))
        content.append(table)
    else:
        content.append(_empty_note("未生成策略规则。", styles, inner))
    issues = [*vr._as_list(validation.get("integrity_issues")), *vr._as_list(validation.get("conflict_issues"))]
    for issue in issues[:8]:
        if isinstance(issue, dict):
            line = f"{issue.get('code') or '问题'}：{issue.get('message') or '请核对该规则'}"
            content.append(_p(f"• {_esc(line)}", styles, "bullet"))
    return [_card(content, width)]


def _compare_row(item: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    from reportlab.platypus import Spacer

    gap = 8.0
    column = (width - gap) / 2
    inner = column - 18
    policy = vr._as_dict(item.get("policy"))
    finding = vr._as_dict(item.get("finding"))
    rules = [rule for rule in vr._as_list(policy.get("rules")) if isinstance(rule, dict)]
    analysis = item.get("strategy_analysis") if isinstance(item.get("strategy_analysis"), dict) else None
    types = list(dict.fromkeys(str(rule.get("type") or "") for rule in rules if rule.get("type")))
    type_labels = "、".join(vr.STRATEGY_TYPE_LABELS.get(kind, kind) for kind in types) or "无"
    generic = isinstance(analysis, dict) and analysis.get("generic_baseline") is True
    baseline: list[Any] = [
        _p("<b>规则引擎基线（0.5.7）</b>", styles, "h1"),
        _p(
            f"• <b>确定性基线：</b>{_esc(vr._vuln_label(vr._vuln_type(item, finding)))} → "
            f"{len(rules)} 条规则（{_esc(type_labels)}）",
            styles, "bullet",
        ),
        _p("• <b>作为约束：</b>身份、接口范围与 TTL 由基线锁定，智能体提案也需对齐后再通过校验门", styles, "bullet"),
        Spacer(1, 4),
    ]
    if generic:
        baseline.append(_notice(
            "该漏洞类型无专门策略映射：基线为通用 draft 隔离策略（block_uri 路由隔离 + rasp_hook 检测点），"
            "并非类型专用防护。",
            "warn", styles, inner,
        ))
    else:
        baseline.append(_notice("基线策略来自漏洞类型映射规则，已通过完整性与冲突校验。", "ok", styles, inner))
    baseline_card = _card(baseline, column, top="#8fa4c4")

    agent: list[Any] = [_p("<b>智能体分析（Harness + LLM）</b>", styles, "h1")]
    if analysis is None:
        agent.append(_empty_note("本次未启用智能体核心算法（内置规则引擎直接生成策略）。", styles, inner))
    elif analysis.get("used") is False:
        error = vr._as_dict(analysis.get("error"))
        agent.append(_notice(
            f"智能体回退内置算法：{_esc(error.get('code') or 'ERROR')} — {_esc(error.get('message') or '智能体不可用')}",
            "warn", styles, inner,
        ))
    else:
        mode = str(analysis.get("mode") or "engine")
        facts = [f"分析模式 {vr.ANALYSIS_MODE_LABELS.get(mode, mode)}"]
        if analysis.get("model"):
            facts.append(f"模型 {analysis.get('model')}")
        if mode in {"llm", "llm-explanation", "engine-fallback"} and analysis.get("rounds") is not None:
            facts.append(
                f"{analysis.get('rounds')} 轮 / 有效 {analysis.get('valid_rounds') or 0} / "
                f"一致 {analysis.get('agreement') or 0} / {'稳定' if analysis.get('stable') else '未达严格过半'}"
            )
        source_key = analysis.get("policy_source")
        if source_key:
            facts.append(f"策略来源 {vr.POLICY_SOURCE_LABELS.get(str(source_key), str(source_key))}")
        agent.append(_p(_esc(" · ".join(facts)), styles, "note"))
        explanation = analysis.get("explanation")
        if isinstance(explanation, str) and explanation.strip():
            agent.append(_labeled_box("结论解释", explanation.strip(), styles, inner))
        steps = [step for step in vr._as_list(analysis.get("thinking")) if isinstance(step, dict)]
        harness = sum(1 for step in steps if step.get("actor") == "harness")
        agent_steps = sum(1 for step in steps if step.get("actor") == "agent")
        if steps:
            agent.append(_p(f"思考过程：Harness 编排 {harness} 步 · 智能体推理 {agent_steps} 步", styles, "note"))
        if mode == "engine":
            agent.append(_notice("未启用 LLM 策略提案，智能体返回规则引擎基线。", "info", styles, inner))
        if analysis.get("fallback_reason"):
            reason_key = str(analysis.get("fallback_reason"))
            agent.append(_notice(
                f"回退：{_esc(vr.FALLBACK_REASON_LABELS.get(reason_key, reason_key))}（{_esc(reason_key)}）",
                "warn", styles, inner,
            ))
    agent_card = _card(agent, column, top=_AGENT)
    return _columns([baseline_card, agent_card], [column, column], gap)


def _error_card(item: dict[str, Any], styles: dict[str, Any], width: float) -> Any:
    error = vr._as_dict(item.get("error"))
    inner = width - 18
    content: list[Any] = [
        _p("<b>生成失败</b>", styles, "h1"),
        _notice(
            f"{_esc(error.get('code') or 'GENERATION_FAILED')}：{_esc(error.get('message') or '策略生成失败')}",
            "error", styles, inner,
        ),
    ]
    return _card(content, width, border="#f0c6cd", background="#fff8f8")


def _slide(item: dict[str, Any], index: int, total: int, styles: dict[str, Any], width: float) -> list[Any]:
    from reportlab.platypus import Spacer

    finding = vr._as_dict(item.get("finding"))
    status = str(item.get("generation_status") or "success")
    gap = 8.0
    column = (width - gap) / 2
    flow: list[Any] = [
        _slide_banner(item, index, total, styles, width),
        Spacer(1, 6),
        _columns(
            [_source_card(item, finding, styles, column), _analysis_card(item, styles, column)],
            [column, column], gap,
        ),
    ]
    if status == "failed":
        flow.append(Spacer(1, 6))
        flow.append(_error_card(item, styles, width))
        return flow
    flow.append(Spacer(1, 6))
    flow.append(_propagation_card(finding, styles, width))
    flow.append(Spacer(1, 6))
    flow.append(_products_row(item, styles, width))
    flow.append(Spacer(1, 6))
    flow.extend(_rules_section(item, styles, width))
    flow.append(Spacer(1, 6))
    flow.append(_compare_row(item, styles, width))
    return flow


def _evidence_manifest(policies: list[dict[str, Any]], styles: dict[str, Any], width: float) -> list[Any]:
    from reportlab.platypus import Spacer, Table, TableStyle

    evidence = vr._evidence_items(policies)
    if not evidence:
        return []
    chapter = f"{len(policies) + 2:02d}"
    flow: list[Any] = [
        _p(f"{chapter} 证据与清单", styles, "h1"),
        Spacer(1, 3),
        _p("SHA-256 由报告生成时对包内对应内容计算；状态：冻结=原文未截断，截断=节选含省略号仅对节选计算，"
           "打包=随交付包生成的配置原文。", styles, "note"),
        Spacer(1, 5),
    ]
    rows: list[list[Any]] = [[
        _p("证据", styles, "th"), _p("类别", styles, "th"), _p("名称", styles, "th"),
        _p("状态", styles, "th"), _p("字节", styles, "th"), _p("SHA-256", styles, "th"),
    ]]
    state_colors = {"frozen": _CHIP_OK, "packaged": _CHIP_INFO, "truncated": _CHIP_WARN}
    for entry in evidence:
        state = str(entry.get("state"))
        state_label, _tip = vr.EVIDENCE_STATES.get(state, (state, ""))
        sha = str(entry.get("sha256") or "")
        rows.append([
            _p(_esc(entry.get("id")), styles, "td"),
            _p(_esc(entry.get("kind")), styles, "td"),
            _p(_esc(entry.get("name")), styles, "td"),
            _p(_chip(state_label, *state_colors.get(state, _CHIP_NEUTRAL)), styles, "td"),
            _p(_esc(entry.get("size")), styles, "td"),
            _p(f'<font size="6.6">{_esc(sha)}</font>', styles, "td"),
        ])
    fractions = [0.13, 0.09, 0.30, 0.08, 0.06, 0.34]
    table = Table(rows, colWidths=[width * fraction for fraction in fractions], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _color("#f1f5fb")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_color("#ffffff"), _color("#f8fafd")]),
        ("BOX", (0, 0), (-1, -1), 0.6, _color(_LINE)),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, _color(_LINE)),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, _color("#e6ecf4")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    flow.append(table)
    return flow


def _footer_factory(regular: str, label: str, page_size: tuple[float, float]) -> Any:
    from reportlab.lib.units import mm

    def draw(canvas: Any, document: Any) -> None:
        canvas.saveState()
        page_width = page_size[0]
        y = 7.6 * mm
        canvas.setStrokeColor(_color(_LINE))
        canvas.setLineWidth(0.5)
        canvas.line(16 * mm, y + 4, page_width - 16 * mm, y + 4)
        canvas.setFont(regular, 6.8)
        canvas.setFillColor(_color("#7d8a9d"))
        canvas.drawString(16 * mm, y - 4, label)
        canvas.drawRightString(page_width - 16 * mm, y - 4, f"第 {document.page} 页")
        canvas.restoreState()

    return draw


def visual_report_pdf(result: dict[str, Any], item: dict[str, Any] | None = None) -> bytes:
    """Render the visual report (same content as the HTML slides) as PDF bytes."""
    if item is not None:
        result = {**result, "policies": [item], "findings_count": 1}
    policies = [entry for entry in vr._as_list(result.get("policies")) if isinstance(entry, dict)]
    project_name = str(result.get("project_name") or "未命名项目")
    revision = str(result.get("revision") or "")
    label = f"{vr.VISUAL_REPORT_TITLE} · {project_name}" + (f" · {revision}" if revision else "")

    with _RENDER_LOCK:
        regular, bold = _ensure_fonts()
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.units import mm
        from reportlab.platypus import PageBreak, SimpleDocTemplate

        page_size = landscape(A4)
        styles = _build_styles(regular, bold)
        buffer = io.BytesIO()
        document = SimpleDocTemplate(
            buffer,
            pagesize=page_size,
            leftMargin=16 * mm, rightMargin=16 * mm, topMargin=12 * mm, bottomMargin=13 * mm,
            title=label, author="PolicyGuard Agent", subject=vr.VISUAL_REPORT_TITLE,
        )
        width = float(document.width)
        story: list[Any] = _cover(result, policies, styles, width)
        for index, entry in enumerate(policies, start=1):
            story.append(PageBreak())
            story.extend(_slide(entry, index, len(policies), styles, width))
        manifest = _evidence_manifest(policies, styles, width)
        if manifest:
            story.append(PageBreak())
            story.extend(manifest)
        footer = _footer_factory(regular, label, page_size)
        document.build(story, onFirstPage=footer, onLaterPages=footer)
        return buffer.getvalue()
