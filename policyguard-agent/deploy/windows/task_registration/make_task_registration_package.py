"""Generate Windows scheduled task registration coordination materials."""

from __future__ import annotations

import csv
import os
from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

BASE = Path(__file__).resolve().parent
TODAY = date.today().isoformat()
HOST = os.environ.get("COMPUTERNAME", "LAPTOP-ESHSC0U3")
USER = os.environ.get("USERNAME", "Lenovo")
USER_ID = f"{os.environ.get('USERDOMAIN', HOST)}\\{USER}"
HEADER_FILL = PatternFill("solid", fgColor="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
THIN = Side(style="thin", color="D9D9D9")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def setup_doc():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.2)
    section.right_margin = Cm(2.2)
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    for style in ("Title", "Heading 1", "Heading 2"):
        s = doc.styles[style]
        s.font.name = "Microsoft YaHei"
        s.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    return doc


def shade(cell, color="F2F2F2"):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    tcPr.append(shd)


def template_box(doc, text):
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.cell(0, 0)
    shade(cell)
    cell.text = ""
    first = True
    for line in text.strip("\n").splitlines():
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        p.paragraph_format.space_after = Pt(2)
        p.add_run(line if line else " ").font.size = Pt(9)
    doc.add_paragraph()


def add_table(doc, headers, rows, font=8.5, widths=None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    for i, header in enumerate(headers):
        table.rows[0].cells[i].text = header
        for run in table.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
            run.font.size = Pt(font)
    for values in rows:
        cells = table.add_row().cells
        for i, value in enumerate(values):
            cells[i].text = str(value)
            for p in cells[i].paragraphs:
                for run in p.runs:
                    run.font.size = Pt(font)
    if widths:
        for i, width in enumerate(widths):
            for row in table.rows:
                row.cells[i].width = Cm(width)
    return table


def build_docx():
    doc = setup_doc()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Windows 任务计划注册\n协调材料")
    r.bold = True
    r.font.size = Pt(26)
    r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"{HOST} · 任务名 PolicyGuardAgent · {TODAY}").font.size = Pt(11)
    doc.add_page_break()

    doc.add_heading("一、目标与当前状态", level=1)
    doc.add_paragraph(
        "目标：由 Windows 管理员注册任务计划，让 PolicyGuard 与参考网关在用户登录后自动启动，"
        "并保留人工启停、验证和回滚能力。"
    )
    add_table(
        doc,
        ["项", "当前状态"],
        [
            ["脚本", "install-task.ps1 / verify-task.ps1 / uninstall-task.ps1 已准备并通过 -WhatIf"],
            ["服务", "当前由 start.ps1 手动启动，27080/8443 正常，探针 401/404"],
            ["任务", "未注册；需要管理员权限"],
            ["token", "保存在 deploy/windows/.env，不能写入任务参数或命令行"],
        ],
    )

    doc.add_heading("二、角色与审批", level=1)
    add_table(
        doc,
        ["角色", "职责"],
        [
            ["申请人/服务负责人", "提交注册申请、提供参数、维护窗口、验收"],
            ["Windows 管理员", "执行注册/验证/回滚，导出任务 XML"],
            ["安全/合规", "确认最小权限、token 与证书保护"],
            ["变更管理", "变更单、审批记录、回滚窗口"],
        ],
    )

    doc.add_heading("三、注册参数", level=1)
    add_table(
        doc,
        ["参数", "建议值", "说明"],
        [
            ["任务名", "PolicyGuardAgent", "唯一，不要与已有任务重名"],
            ["运行账户", USER_ID, "默认当前用户登录启动"],
            ["触发器", "At logon + 30 秒延迟", "等待网络/桌面就绪"],
            ["运行级别", "Highest", "无需每次 UAC"],
            ["动作", "powershell.exe -File run-task.ps1", "包装脚本解析 Python 并写日志"],
            ["工作目录", "D:\\monitor\\policyguard-agent\\deploy\\windows", "固定路径"],
            ["设置", "允许多实例=IgnoreNew；失败重启 3 次；无执行时限", "避免重复进程"],
            ["Python", "D:\\Anaconda\\python.exe", "install-task 写入 run\\agent-python.txt"],
            ["开机启动（可选）", "AtStartup + SYSTEM", "需给 .env/tls.key/run/logs 补 SYSTEM ACL，优先用登录启动"],
        ],
        widths=[3.0, 6.5, 7.0],
    )

    doc.add_heading("四、管理员操作步骤", level=1)
    steps = [
        ("1. 前置检查", "管理员 PowerShell；确认 .env、certs\\tls.crt/key、run-task.ps1 存在。"),
        ("2. 预演", "运行 install-task.ps1 -WhatIf，检查任务名、触发器、动作、Python 路径。"),
        ("3. 注册", "运行 install-task.ps1（-DelaySeconds 30；必要时 -PythonPath）。"),
        ("4. 查询", "运行 verify-task.ps1，或 schtasks /Query /TN PolicyGuardAgent /V /FO LIST。"),
        ("5. 自动启动测试", "stop.ps1 停止手动服务，Start-ScheduledTask，等待 10-20 秒。"),
        ("6. 验收", "status.ps1 应为 valid=True、no_token=401、with_token=404。"),
        ("7. 证据", "导出任务 XML、verify/status 输出、logs\\task.log，附变更单。"),
    ]
    for title, text in steps:
        p = doc.add_paragraph()
        p.add_run(title + "：").bold = True
        p.add_run(text)

    doc.add_paragraph("关键命令（管理员 PowerShell）：")
    for line in [
        "cd D:\\monitor\\policyguard-agent\\deploy\\windows",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-task.ps1 -WhatIf",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-task.ps1",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\verify-task.ps1",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\stop.ps1",
        "Start-ScheduledTask -TaskName PolicyGuardAgent",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\status.ps1",
    ]:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.4)
        p.add_run(line).font.name = "Consolas"

    doc.add_heading("五、验收标准", level=1)
    add_table(
        doc,
        ["项", "通过标准"],
        [
            ["任务状态", "Ready；触发器 AtLogOn，延迟 30 秒"],
            ["动作", "powershell.exe 调用 run-task.ps1，工作目录正确"],
            ["自动启动", "停止手动服务后，Start-ScheduledTask 能拉起两个进程"],
            ["端口", "27080、8443 LISTENING"],
            ["探针", "no_token=401，with_token=404"],
            ["日志", "logs\\task.log 有启动记录，无 token"],
            ["权限", ".env 仅授权用户/必要服务账户；任务不含 token"],
            ["回滚", "uninstall-task.ps1 -StopServices 可移除并停止服务"],
        ],
        widths=[3.0, 12.0],
    )

    doc.add_heading("六、回滚", level=1)
    doc.add_paragraph("回滚命令：")
    for line in [
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\uninstall-task.ps1 -StopServices",
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\start.ps1",
    ]:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.4)
        p.add_run(line).font.name = "Consolas"
    doc.add_paragraph("回滚后确认任务不存在、27080/8443 仍可由手动方式启动；记录原因和证据。")

    doc.add_heading("七、安全与边界", level=1)
    for text in [
        "任务只调用 run-task.ps1，不把 token 写进任务参数、XML 或命令行。",
        "不要用共享管理员账号长期运行；默认使用当前用户登录触发。",
        "AtStartup/SYSTEM 仅在有明确运维需求时使用，并复核 ACL。",
        "不要重复注册同名任务；覆盖前先导出旧任务 XML。",
        "任务计划不等于高可用；主机重启/登录失败仍需监控。",
        "8443 默认只监听 127.0.0.1，不要直接暴露公网。",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    doc.add_heading("八、通知模板", level=1)
    template_box(
        doc,
        f"""主题：【变更申请】注册 Windows 任务计划 PolicyGuardAgent（{HOST}）

Windows 管理员好：
请协助在 {HOST} 注册任务计划，用于 PolicyGuard 与网关登录后自动启动。

任务名：PolicyGuardAgent
运行账户：{USER_ID}
触发器：At logon，延迟 30 秒
运行级别：Highest
动作：powershell.exe -NoProfile -ExecutionPolicy Bypass -File "D:\\monitor\\policyguard-agent\\deploy\\windows\\run-task.ps1"
工作目录：D:\\monitor\\policyguard-agent\\deploy\\windows

请先运行 -WhatIf 预览；注册后运行 verify-task.ps1，并按验收标准测试自动启动。
变更单：{{变更单号}}；维护窗口：{{时间}}；回滚联系人：{{联系人}}。

注意：token 在 .env，不写入任务；不要 force/覆盖其他任务。""",
    )
    template_box(
        doc,
        """【IM 简短版】
请协助注册任务计划 PolicyGuardAgent：
登录触发 +30s 延迟，Highest，调用 run-task.ps1；先 -WhatIf，再注册并 verify。
变更单 {{号}}，窗口 {{时间}}，回滚 uninstall-task.ps1 -StopServices。""",
    )
    template_box(
        doc,
        """【注册完成确认】
任务 PolicyGuardAgent 已注册：State={{state}}，LastResult={{result}}。
已执行 stop.ps1 + Start-ScheduledTask，status: no_token=401/with_token=404。
证据：{{任务 XML/verify 输出/task.log}}。""",
    )

    doc.add_heading("九、Checklist", level=1)
    checklist = [
        "管理员权限已确认",
        "任务名 PolicyGuardAgent 未被占用",
        ".env、certs、run-task.ps1 存在",
        "token 不在任务参数/XML/命令行中",
        "Python 路径存在且能 import httpx",
        "install-task.ps1 -WhatIf 已复核",
        "变更单/维护窗口/回滚联系人已确认",
        "任务已注册，State=Ready",
        "触发器/动作/工作目录正确",
        "停止手动服务后任务能拉起两个进程",
        "27080/8443 LISTENING，探针 401/404",
        "logs\\task.log 有记录且无 token",
        "任务 XML 已导出留档",
        "回滚命令已验证或记录",
        "验收结果已回填跟踪表",
    ]
    for i, item in enumerate(checklist, 1):
        doc.add_paragraph(f"☐ {i:02d}. {item}")

    doc.add_heading("十、附件", level=1)
    for text in [
        "deploy/windows/README.md",
        "install-task.ps1 / verify-task.ps1 / uninstall-task.ps1 / run-task.ps1",
        "任务计划注册跟踪表.xlsx",
        "accceptance.md / gateway_e2e_8.md",
    ]:
        doc.add_paragraph(text, style="List Bullet")

    path = BASE / f"Windows任务计划注册协调材料_{TODAY}.docx"
    doc.save(path)
    return path


def build_markdown():
    text = f"""# Windows 任务计划注册协调材料

{HOST} · 任务名 PolicyGuardAgent · {TODAY}

## 目标

由 Windows 管理员注册任务计划，让 PolicyGuard 与网关登录后自动启动，保留验证和回滚能力。

## 当前状态

- 脚本已准备，`install-task.ps1 -WhatIf` 可用；
- 服务当前手动运行，27080/8443 正常，探针 401/404；
- 任务未注册，需要管理员权限；
- token 在 `.env`，不能写入任务参数。

## 注册参数

| 参数 | 值 |
| --- | --- |
| 任务名 | PolicyGuardAgent |
| 运行账户 | {USER_ID} |
| 触发器 | At logon + 30 秒 |
| 运行级别 | Highest |
| 动作 | powershell.exe -File run-task.ps1 |
| 工作目录 | D:\\monitor\\policyguard-agent\\deploy\\windows |
| Python | D:\\Anaconda\\python.exe |

## 管理员步骤

```powershell
cd D:\\monitor\\policyguard-agent\\deploy\\windows
powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-task.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-task.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\\verify-task.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\\stop.ps1
Start-ScheduledTask -TaskName PolicyGuardAgent
powershell -NoProfile -ExecutionPolicy Bypass -File .\\status.ps1
```

## 验收

- 任务 State=Ready，AtLogOn 延迟 30 秒；
- 动作/工作目录正确；
- 停止手动服务后任务能拉起两个进程；
- 27080/8443 LISTENING；
- no_token=401、with_token=404；
- task.log 有记录且无 token；
- 回滚命令可用。

## 回滚

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\\uninstall-task.ps1 -StopServices
powershell -NoProfile -ExecutionPolicy Bypass -File .\\start.ps1
```

## 通知模板

```text
主题：【变更申请】注册 Windows 任务计划 PolicyGuardAgent（{HOST}）
任务名：PolicyGuardAgent；账户：{USER_ID}；触发器：At logon +30s；Highest。
动作：powershell.exe -File run-task.ps1；工作目录 deploy\\windows。
请先 -WhatIf，再注册并 verify；变更单 {{号}}，窗口 {{时间}}。
token 在 .env，不写入任务；回滚 uninstall-task.ps1 -StopServices。
```

## Checklist

- [ ] 管理员权限
- [ ] 任务名唯一
- [ ] .env/certs/run-task.ps1 存在
- [ ] token 不在任务参数
- [ ] Python 路径可用
- [ ] WhatIf 预览
- [ ] 变更单/窗口/回滚人
- [ ] 注册后 State=Ready
- [ ] 自动启动测试
- [ ] 401/404
- [ ] 日志无 token
- [ ] XML 留档
- [ ] 回滚可用
- [ ] 跟踪表回填

## 安全边界

- 不共享管理员账号长期运行；
- AtStartup/SYSTEM 需复核 ACL；
- 不覆盖同名任务；先导出旧 XML；
- 8443 仅回环，不暴露公网。
"""
    path = BASE / f"Windows任务计划注册协调材料_{TODAY}.md"
    path.write_text(text, encoding="utf-8")
    return path


def build_tracker():
    wb = Workbook()
    ws = wb.active
    ws.title = "注册申请"
    headers = ["申请编号", "主机", "任务名", "运行账户", "触发器", "延迟秒", "运行级别",
               "启动动作", "Python 路径", "申请人", "服务负责人", "变更单", "维护窗口",
               "状态", "Windows 管理员", "批准日期", "备注"]
    ws.append(headers)
    for cell in ws[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    ws.append(["REQ-001", HOST, "PolicyGuardAgent", USER_ID, "AtLogon", 30, "Highest",
               "run-task.ps1", "D:\\Anaconda\\python.exe", "", "", "", "", "待提交", "", "", ""])
    widths = [12, 20, 20, 24, 12, 8, 10, 20, 32, 14, 14, 16, 20, 12, 18, 12, 30]
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
    ws.freeze_panes = "A2"
    status = DataValidation(type="list", formula1='"待提交,待审批,已批准,已注册,已验证,已回滚,拒绝"', allow_blank=True)
    ws.add_data_validation(status)
    status.add("N2:N21")

    checklist = wb.create_sheet("Checklist")
    checklist.append(["序号", "检查项", "通过标准", "证据", "勾选"])
    for cell in checklist[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    items = [
        ("管理员权限", "elevated PowerShell", ""),
        ("任务名唯一", "PolicyGuardAgent 未被占用", ""),
        ("文件存在", ".env、certs、run-task.ps1", ""),
        ("token 不在任务", "任务 XML/参数无 token", ""),
        ("Python 可用", "python 路径存在，import httpx", ""),
        ("WhatIf 预览", "触发器/动作/目录正确", ""),
        ("变更单/窗口", "已批准", ""),
        ("任务注册", "State=Ready", ""),
        ("触发器/动作", "AtLogOn、run-task.ps1", ""),
        ("自动启动", "停止手动后能拉起进程", ""),
        ("端口", "27080/8443 LISTENING", ""),
        ("探针", "401/404", ""),
        ("日志", "task.log 正常且无 token", ""),
        ("XML 留档", "已导出", ""),
        ("回滚", "uninstall-task 可用", ""),
    ]
    for i, (item, standard, evidence) in enumerate(items, 1):
        checklist.append([i, item, standard, evidence, "☐"])
    for i, width in enumerate([6, 20, 52, 36, 8], 1):
        checklist.column_dimensions[checklist.cell(row=1, column=i).column_letter].width = width

    verify = wb.create_sheet("验证记录")
    verify.append(["日期", "任务状态", "上次结果", "27080", "8443", "no_token", "with_token",
                   "证据", "验证人", "结论"])
    for cell in verify[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for _ in range(20):
        verify.append([""] * 10)
    for i, width in enumerate([12, 12, 12, 10, 10, 10, 10, 36, 14, 14], 1):
        verify.column_dimensions[verify.cell(row=1, column=i).column_letter].width = width

    rollback = wb.create_sheet("回滚记录")
    rollback.append(["时间", "原因", "操作", "结果", "证据", "操作人"])
    for cell in rollback[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for _ in range(10):
        rollback.append([""] * 6)
    for i, width in enumerate([16, 30, 40, 20, 36, 14], 1):
        rollback.column_dimensions[rollback.cell(row=1, column=i).column_letter].width = width

    params = wb.create_sheet("参数说明")
    params.append(["参数", "值", "说明"])
    for cell in params[1]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
    for row in [
        ("任务名", "PolicyGuardAgent", "唯一"),
        ("运行账户", USER_ID, "默认登录用户"),
        ("触发器", "AtLogOn", "30 秒延迟"),
        ("运行级别", "Highest", "避免 UAC 交互"),
        ("动作", "powershell.exe -File run-task.ps1", "启动包装器"),
        ("工作目录", "D:\\monitor\\policyguard-agent\\deploy\\windows", "固定"),
        ("token", ".env", "不写入任务"),
    ]:
        params.append(row)
    for i, width in enumerate([16, 46, 30], 1):
        params.column_dimensions[params.cell(row=1, column=i).column_letter].width = width

    path = BASE / "任务计划注册跟踪表.xlsx"
    wb.save(path)
    return path


def build_request_csv():
    path = BASE / "task_registration_request_template.csv"
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["request_id", "host", "task_name", "run_as", "trigger", "delay_seconds",
                    "run_level", "action", "python_path", "requester", "service_owner",
                    "change_ticket", "maintenance_window", "status", "admin", "approved_at", "notes"])
        w.writerow(["REQ-001", HOST, "PolicyGuardAgent", USER_ID, "AtLogon", 30, "Highest",
                    "run-task.ps1", "D:\\Anaconda\\python.exe", "", "", "", "", "待提交", "", "", ""])
    return path


def main():
    print("wrote", build_docx())
    print("wrote", build_markdown())
    print("wrote", build_tracker())
    print("wrote", build_request_csv())


if __name__ == "__main__":
    main()
