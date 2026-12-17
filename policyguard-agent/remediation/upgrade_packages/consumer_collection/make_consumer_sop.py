"""Generate the consumer dependency collection SOP (docx + markdown)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

BASE = Path(__file__).resolve().parent
TODAY = date.today().isoformat()
TITLE = "消费方依赖清单采集 SOP"


def setup_doc():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)
    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal.font.size = Pt(10)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    for style in ("Title", "Heading 1", "Heading 2"):
        s = doc.styles[style]
        s.font.name = "Microsoft YaHei"
        s.element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    return doc


def shade(paragraph, color="F2F2F2"):
    pPr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    pPr.append(shd)


def code_block(doc, text):
    for line in text.strip("\n").splitlines():
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Cm(0.4)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(8.5)
        shade(p)
    doc.add_paragraph()


def add_table(doc, headers, rows, widths=None, font=8.5):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        for p in cell.paragraphs:
            for run in p.runs:
                run.bold = True
                run.font.size = Pt(font + 0.5)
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


ROLES = [
    ("执行人（本人）", "维护资产清单、采集 SBOM/lockfile、编写 spec、运行采集与校验", "spec JSON、采集工作簿、报告 CSV"),
    ("复核人（本人）", "核对受影响/待确认条目、目标分支、证据与提交命名", "复核记录、submissions/"),
    ("数据来源", "部署镜像/构建产物/运行环境（SBOM、lockfile、pip list）", "来源路径、commit/tag、采集日期"),
]

FILES = [
    ("输入", "消费方依赖清单模板_132.xlsx", "132 升级包索引 + 消费方资产/依赖包明细表"),
    ("输入", "upgrade_workpackages.csv", "132 工单、目标版本、负责团队"),
    ("工具", "collect_consumer_dependencies.py", "从 SBOM/manifest 提取依赖并回填模板、调用校验器"),
    ("工具", "validate_consumer_dependencies.py", "校验完整性、匹配 132 工单、回填影响结论"),
    ("样例", "local_dev_assets.json", "本机 dev 自扫 spec（非生产）"),
    ("输出", "submissions/<团队>_<系统>_consumer_dependencies.xlsx", "回填影响结论的工作簿"),
    ("输出", "submissions/<团队>_<系统>_consumer_dependency_report.csv", "逐条影响结论报告"),
]

SOURCES = [
    ("cyclonedx", "path", "CycloneDX JSON（syft/trivy/cdxgen 产物）；从 purl 解析生态、坐标、版本"),
    ("pip-list", "python", "对该 Python 解释器执行 pip list --format=json"),
    ("requirements", "path", "requirements.txt；仅解析固定版本，未锁定记“待确认/需补充”"),
    ("csv", "path", "packages CSV，列：package,version,ecosystem（版本为空记未锁定）"),
]

CONCLUSIONS = [
    ("受影响", "当前版本 < 目标分支版本", "进入对应升级工单排期，优先处理生产资产"),
    ("可能已修复", "当前版本 ≥ 目标分支版本（同 major/minor 优先，其次同 major）", "保留证据，升级后用 verify_upgrade.py / 新 SBOM 复验"),
    ("待确认", "未锁定版本、版本无法解析或无有效目标", "补充 lockfile / 构建产物版本后重跑"),
    ("未匹配", "包不在 132 索引或生态填写错误", "核对包名/坐标与生态；手工清单中修正后重跑"),
    ("需补充", "校验状态字段：待确认条目", "补齐证据后再提交"),
]

STEPS = [
    ("4.1 步骤 1：建立资产台账",
     "为每个真实系统/服务分配唯一资产编号（APP-xxx），一行一个资产。同一系统多环境按环境拆行；"
     "记录系统名、负责团队（个人开发填“本人”）、联系人、仓库、部署环境、部署方式、语言/生态、"
     "依赖清单文件、清单版本/commit/tag、证据路径和采集日期。四项必填：系统名、团队、环境、依赖清单文件。"),
    ("4.2 步骤 2：采集真实依赖证据",
     "按可信度从高到低选择：部署镜像/构建产物 SBOM（syft、trivy、cdxgen）→ lockfile（package-lock.json、"
     "poetry.lock、requirements.txt 固定版本）→ 运行环境 pip list / mvn dependency:tree。"
     "必须记录来源文件路径、commit/tag/构建号、采集日期；严禁把目标版本、参考 SBOM 或推测版本写成当前版本。"),
    ("4.3 步骤 3：编写 spec JSON",
     "spec 顶层为 assets 数组；每个资产包含 assetId、name、team、contact、repo、environment、deployType、"
     "stack、pipeline、manifestFile、manifestVersion、evidence、collectedAt、status、note、sources。"
     "sources 支持 cyclonedx、pip-list、requirements、csv 四类；相对路径按 spec 文件所在目录解析。"),
    ("4.4 步骤 4：运行采集与校验",
     "执行 collect_consumer_dependencies.py，采集器只保留命中 132 索引的包，写入模板后调用 "
     "validate_consumer_dependencies.py，生成回填工作簿与报告 CSV。"
     "输出行格式：collected assets=<n> components=<n> matched_rows=<n> 与 "
     "assets=<n> matched=<n> affected=<n> fixed=<n> unmatched=<n> errors=<n>。"),
    ("4.5 步骤 5：复核影响结论",
     "逐条核对“受影响/可能已修复/待确认/未匹配”。重点检查：版本是否来自真实制品或 lockfile；"
     "Maven 家族匹配（同 group 的 artifact 前缀）只作线索，升级前按部署分支复核；"
     "多分支目标按当前 major/minor 选择目标分支；未锁定条目补齐版本；"
     "“可能已修复”不等于漏洞闭环，需在升级后用前后 SBOM 复验。"),
    ("4.6 步骤 6：归档提交",
     "把回填工作簿、报告 CSV 和 spec 放入 submissions/，命名 <团队>_<系统>_consumer_dependencies.xlsx、"
     "<团队>_<系统>_consumer_dependency_report.csv、<团队>_<系统>_assets.json。"
     "不要提交 token、密码、私钥、源码或完整构建日志；仅提交依赖清单、spec 与必要证据。"),
    ("4.7 步骤 7：处置与回填",
     "“受影响”条目对应到 132 升级工单并按优先级排期（生产优先）；"
     "“可能已修复”的升级后用 verify_upgrade.py 或升级后 SBOM 再次校验；"
     "“待确认”回退补 lockfile；“未匹配”核对包名与生态；结果汇总到个人跟踪表并保留报告。"),
    ("4.8 步骤 8：复采与留痕",
     "系统升级、依赖变更或重新发布后重新采集并保留历史版本；每条记录保留采集日期、commit/tag、"
     "来源路径与报告文件名，确保结论可追溯、可复现。"),
]

FAILURES = [
    ("ERROR: asset #N: missing assetId/name/team/environment/manifestFile", "spec 必填字段缺失", "补齐字段后重跑；退出码 2"),
    ("ERROR: asset #N: no sources", "资产没有配置来源", "至少添加一个 sources 条目"),
    ("duplicate assetId", "资产编号重复", "合并或重新分配 APP-xxx 编号"),
    ("FileNotFoundError: ... not found", "相对路径不是相对 spec 目录或文件不存在", "改为绝对路径或修正相对路径"),
    ("pip list failed for <python>", "解释器路径错误或该环境无 pip", "改为正确的 python.exe / venv 路径"),
    ("ERROR: dependency row references unknown asset", "依赖行资产编号不在资产表", "修正资产编号（采集器正常不会产生）"),
    ("errors=1 且 问题 工作表有内容", "资产必填或依赖行不完整", "按“问题”表修正后重跑"),
    ("matched=0 / 匹配结果为空", "包不在 132 索引、生态写错或名称差异", "核对 132 升级包索引；确认生态（PyPI/Maven/npm/Packagist）"),
    ("unsupported source type", "sources.type 拼写错误", "仅用 cyclonedx / pip-list / requirements / csv"),
    ("全部为“可能已修复”但线上仍报漏洞", "版本取自错误环境或传递依赖未锁定", "回到制品 SBOM/lockfile 核对，检查多版本共存"),
]

CHECKLIST = [
    ("1", "资产编号唯一，系统名/团队/环境/依赖清单文件四项非空", "校验输出 errors=0"),
    ("2", "当前版本来自真实制品、lockfile 或运行环境，不是目标版本/参考版本", "来源路径、commit/tag、日期齐全"),
    ("3", "spec 中 sources 与资产实际生态一致（pypi/maven/npm/packagist）", "采集日志 matched_rows 与预期一致"),
    ("4", "采集器退出码为 0，输出 assets/matched/affected/fixed/unmatched/errors", "errors=0；无未解释的 unmatched"),
    ("5", "“受影响”条目已核对版本与目标分支", "复核记录/备注"),
    ("6", "“待确认”条目已补 lockfile 或有明确说明", "报告 CSV 校验状态列"),
    ("7", "提交文件按命名规范放入 submissions/", "xlsx + report.csv + spec"),
    ("8", "未提交 token、密码、私钥、源码或完整构建日志", "人工检查"),
    ("9", "生产与 dev 自扫分开标注，不把本地自扫写成生产消费方", "environment=production/dev 区分"),
    ("10", "结论只用于影响判断，未宣称“已修复”", "升级后复验记录"),
]


def add_para_list(doc, items):
    for text in items:
        doc.add_paragraph(text, style="List Bullet")


def build_docx():
    doc = setup_doc()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(TITLE)
    r.bold = True
    r.font.size = Pt(24)
    r.font.color.rgb = RGBColor(0x1F, 0x38, 0x64)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub = p.add_run("PolicyGuard 132 升级工单 · 消费方依赖数据采集与校验标准流程")
    sub.font.size = Pt(12)
    sub.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(f"版本 v1.0 · 日期 {TODAY} · 适用范围：个人开发与真实消费方资产采集").font.size = Pt(9.5)
    doc.add_page_break()

    doc.add_heading("1. 目的与范围", level=1)
    doc.add_paragraph(
        "为 132 个升级工单收集消费方资产实际使用的依赖版本，识别受影响资产并为升级排期提供证据。"
        "消费方依赖清单回答两个问题：哪些系统/服务使用了 132 索引中的包；它们当前实际版本是否低于目标版本。"
    )
    add_para_list(doc, [
        "范围：使用 132 索引（Maven/Gradle 60、npm 45、pip 24、composer 3）中包的内部系统、服务与运行环境。",
        "输入：真实制品/运行环境产生的 SBOM、lockfile、requirements 或 pip list 等证据。",
        "输出：消费方资产表、依赖包明细、影响结论（受影响/可能已修复/待确认）、报告 CSV 与 spec。",
        "不在范围：不自动升级、不修改目标版本；本地 dev 自扫只作链路验证，不代表生产消费方；"
        "任何结论在升级并复验前都不等于“已修复”。",
    ])

    doc.add_heading("2. 角色与职责", level=1)
    add_table(doc, ["角色", "职责", "输出/留痕"], ROLES, widths=[3.2, 8.8, 5.0])

    doc.add_heading("3. 输入、输出与工具", level=1)
    add_table(doc, ["类别", "文件/工具", "说明"], FILES, widths=[1.6, 7.4, 8.0])

    doc.add_heading("4. 标准操作流程", level=1)
    doc.add_paragraph("全流程 8 步：建台账 → 采证据 → 写 spec → 采集校验 → 复核结论 → 归档提交 → 处置回填 → 复采留痕。")
    for heading, body in STEPS:
        doc.add_heading(heading, level=2)
        doc.add_paragraph(body)
        if heading.startswith("4.3"):
            code_block(doc, """
{
  "assets": [
    {
      "assetId": "APP-001",
      "name": "order-service",
      "team": "本人",
      "environment": "production",
      "manifestFile": "sbom.cdx.json",
      "manifestVersion": "v1.0.0",
      "collectedAt": "2026-12-14",
      "sources": [{"type": "cyclonedx", "path": "sbom.cdx.json"}]
    }
  ]
}
""")
            add_table(doc, ["source.type", "参数", "说明"], SOURCES, widths=[2.4, 2.0, 12.6])
        if heading.startswith("4.4"):
            code_block(doc, """
python collect_consumer_dependencies.py --spec <assets.json> `
  --output submissions/<团队>_<系统>_consumer_dependencies.xlsx `
  --report submissions/<团队>_<系统>_consumer_dependency_report.csv
# 可选：--raw-output input.xlsx 保留校验前工作簿；--template 指定其他模板
""")
            doc.add_paragraph("退出码：0=校验通过；1=校验错误（见“问题”工作表与 errors 计数）；2=spec 检查失败。")

    doc.add_heading("5. 判定规则与口径", level=1)
    add_table(doc, ["结论", "规则", "处理"], CONCLUSIONS, widths=[2.2, 7.4, 7.4])
    add_para_list(doc, [
        "版本比较：目标版本可含多个分支（分号分隔），按当前版本同 major/minor 选目标；否则同 major；否则取最大目标。当前版本 ≥ 目标 → 可能已修复，< 目标 → 受影响。",
        "未锁定（locked=否）、无有效版本或无有效目标 → 待确认；“未匹配”只表示不在 132 索引或生态不符。",
        "索引包名用分号分隔多个坐标（如 tika-core / tika-parser-miscoffice-module）时逐个匹配；支持 pkg:* purl 与作用域 npm 包（如 @curveball/a12n-server）。",
        "Maven 同 group 的家族前缀匹配只作线索，升级前需按实际部署分支和依赖树复核。",
        "采集器只保留命中 132 索引的组件；手工模板中保留未匹配行时由校验器记为“未匹配”。",
    ])

    doc.add_heading("6. 质量门与 Checklist", level=1)
    add_table(doc, ["序号", "检查项", "通过标准"], CHECKLIST, widths=[1.0, 9.0, 7.0])

    doc.add_heading("7. 常见失败与处理", level=1)
    add_table(doc, ["现象", "原因", "处理"], FAILURES, widths=[5.0, 5.0, 7.0])

    doc.add_heading("8. 安全与合规", level=1)
    add_para_list(doc, [
        "不提交 token、密码、私钥、cookie 或完整构建日志；只提交依赖清单、spec 与必要证据（路径、hash、行号）。",
        "SBOM/清单可能包含内部组件名与版本，按内部资料管理，不对外发布。",
        "不得伪造版本、不得把目标版本当成当前版本、不得把本地 dev 自扫写成生产消费方。",
        "“可能已修复”不等于漏洞闭环：需在升级后用 verify_upgrade.py 或升级后 SBOM 复验并保留记录。",
    ])

    doc.add_heading("9. 当前状态与本地自扫样例", level=1)
    add_table(doc, ["项", "结果"], [
        ("132 索引", "132 包：Maven 60 / npm 45 / pip 24 / composer 3；6 条应用自身不参与包匹配"),
        ("采集器", "collect_consumer_dependencies.py（cyclonedx / pip-list / requirements / csv）"),
        ("本地自扫", "2 个 dev 资产（Anaconda 405 + PolicyGuard venv 36 = 441 组件）"),
        ("命中结果", "3 条均“可能已修复”：cookiecutter 2.6.0、GitPython 3.1.37、numexpr 2.8.7"),
        ("受影响/错误", "受影响 0、校验错误 0；输出 local-dev_workstation_consumer_dependencies.xlsx + 报告 CSV"),
        ("生产消费方", "真实生产提交仍为 0；需按本 SOP 为每个真实系统建 spec 后采集"),
    ], widths=[3.4, 13.6])

    doc.add_heading("10. 附录", level=1)
    doc.add_heading("A. 命令速查", level=2)
    code_block(doc, """
# 1) 采集 + 校验（推荐）
python collect_consumer_dependencies.py --spec assets.json `
  --output submissions/<团队>_<系统>_consumer_dependencies.xlsx `
  --report submissions/<团队>_<系统>_consumer_dependency_report.csv

# 2) 仅校验手工填写的工作簿
python validate_consumer_dependencies.py `
  --input 消费方依赖清单模板_132.xlsx `
  --output consumer_dependency_filled.xlsx `
  --report consumer_dependency_report.csv

# 3) 重新生成 132 模板/owner 索引
python make_consumer_template.py
""")
    doc.add_heading("B. spec 资产字段", level=2)
    add_table(doc, ["字段", "必填", "说明"], [
        ("assetId", "是", "唯一资产编号，如 APP-001"),
        ("name", "是", "系统/服务名称"),
        ("team", "是", "负责团队；个人开发填“本人”"),
        ("contact", "否", "联系人"),
        ("repo", "否", "仓库/代码地址"),
        ("environment", "是", "部署环境：production / staging / dev 等"),
        ("deployType", "否", "部署方式：container / host / workstation 等"),
        ("stack", "否", "主要语言/生态"),
        ("pipeline", "否", "构建/发布流水线"),
        ("manifestFile", "是", "依赖清单文件（来源）"),
        ("manifestVersion", "否", "清单版本/commit/tag/构建号"),
        ("evidence", "否", "证据路径或流水线号"),
        ("collectedAt", "否", "采集日期，默认当天"),
        ("status", "否", "状态，默认“已采集”"),
        ("note", "否", "备注"),
        ("sources", "是", "至少一个来源：cyclonedx / pip-list / requirements / csv"),
    ], widths=[3.2, 1.2, 12.6])
    doc.add_heading("C. 目录结构", level=2)
    code_block(doc, """
remediation/upgrade_packages/consumer_collection/
  消费方依赖清单模板_132.xlsx        # 132 索引 + 资产/依赖明细
  collect_consumer_dependencies.py    # 自动采集器
  validate_consumer_dependencies.py   # 校验与结论回填
  local_dev_assets.json               # 本机 dev 自扫 spec（非生产）
  submissions/                        # 提交：xlsx + report.csv + spec
  by_owner/                           # 132 包按负责团队索引
  communications/                     # 通知模板/分发跟踪（个人 SOP 参考）
""")

    path = BASE / f"{TITLE.replace(' ', '')}_{TODAY}.docx"
    doc.save(path)
    return path


def build_markdown():
    lines = [
        f"# {TITLE}", "",
        f"PolicyGuard 132 升级工单 · 消费方依赖数据采集与校验标准流程", "",
        f"版本 v1.0 · 日期 {TODAY} · 适用范围：个人开发与真实消费方资产采集", "",
        "## 1. 目的与范围", "",
        "为 132 个升级工单收集消费方资产实际使用的依赖版本，识别受影响资产并为升级排期提供证据。",
        "消费方依赖清单回答两个问题：哪些系统/服务使用了 132 索引中的包；它们当前实际版本是否低于目标版本。", "",
        "- 范围：使用 132 索引（Maven/Gradle 60、npm 45、pip 24、composer 3）中包的内部系统、服务与运行环境。",
        "- 输入：真实制品/运行环境产生的 SBOM、lockfile、requirements 或 pip list 等证据。",
        "- 输出：消费方资产表、依赖包明细、影响结论（受影响/可能已修复/待确认）、报告 CSV 与 spec。",
        "- 不在范围：不自动升级、不修改目标版本；本地 dev 自扫只作链路验证，不代表生产消费方；任何结论在升级并复验前都不等于“已修复”。", "",
        "## 2. 角色与职责", "", "| 角色 | 职责 | 输出/留痕 |", "| --- | --- | --- |",
    ]
    for row in ROLES:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")
    lines += ["", "## 3. 输入、输出与工具", "", "| 类别 | 文件/工具 | 说明 |", "| --- | --- | --- |"]
    for row in FILES:
        lines.append(f"| {row[0]} | `{row[1]}` | {row[2]} |")

    lines += ["", "## 4. 标准操作流程", "",
              "全流程 8 步：建台账 → 采证据 → 写 spec → 采集校验 → 复核结论 → 归档提交 → 处置回填 → 复采留痕。", ""]
    for heading, body in STEPS:
        lines += [f"### {heading}", "", body, ""]
        if heading.startswith("4.3"):
            lines += ["```json", "{", '  "assets": [', "    {", '      "assetId": "APP-001",',
                      '      "name": "order-service",', '      "team": "本人",',
                      '      "environment": "production",', '      "manifestFile": "sbom.cdx.json",',
                      '      "manifestVersion": "v1.0.0",', '      "collectedAt": "2026-12-14",',
                      '      "sources": [{"type": "cyclonedx", "path": "sbom.cdx.json"}]',
                      "    }", "  ]", "}", "```", "",
                      "| source.type | 参数 | 说明 |", "| --- | --- | --- |"]
            for row in SOURCES:
                lines.append(f"| `{row[0]}` | `{row[1]}` | {row[2]} |")
            lines.append("")
        if heading.startswith("4.4"):
            lines += ["```powershell",
                      "python collect_consumer_dependencies.py --spec <assets.json> `",
                      "  --output submissions/<团队>_<系统>_consumer_dependencies.xlsx `",
                      "  --report submissions/<团队>_<系统>_consumer_dependency_report.csv",
                      "# 可选：--raw-output input.xlsx 保留校验前工作簿；--template 指定其他模板",
                      "```", "",
                      "退出码：0=校验通过；1=校验错误（见“问题”工作表与 errors 计数）；2=spec 检查失败。", ""]

    lines += ["## 5. 判定规则与口径", "", "| 结论 | 规则 | 处理 |", "| --- | --- | --- |"]
    for row in CONCLUSIONS:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")
    lines += ["",
              "- 版本比较：目标版本可含多个分支（分号分隔），按当前版本同 major/minor 选目标；否则同 major；否则取最大目标。当前版本 ≥ 目标 → 可能已修复，< 目标 → 受影响。",
              "- 未锁定（locked=否）、无有效版本或无有效目标 → 待确认；“未匹配”只表示不在 132 索引或生态不符。",
              "- 索引包名用分号分隔多个坐标（如 tika-core / tika-parser-miscoffice-module）时逐个匹配；支持 pkg:* purl 与作用域 npm 包（如 @curveball/a12n-server）。",
              "- Maven 同 group 的家族前缀匹配只作线索，升级前需按实际部署分支和依赖树复核。",
              "- 采集器只保留命中 132 索引的组件；手工模板中保留未匹配行时由校验器记为“未匹配”。", "",
              "## 6. 质量门与 Checklist", "", "| 序号 | 检查项 | 通过标准 |", "| --- | --- | --- |"]
    for row in CHECKLIST:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")

    lines += ["", "## 7. 常见失败与处理", "", "| 现象 | 原因 | 处理 |", "| --- | --- | --- |"]
    for row in FAILURES:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} |")

    lines += ["", "## 8. 安全与合规", "",
              "- 不提交 token、密码、私钥、cookie 或完整构建日志；只提交依赖清单、spec 与必要证据（路径、hash、行号）。",
              "- SBOM/清单可能包含内部组件名与版本，按内部资料管理，不对外发布。",
              "- 不得伪造版本、不得把目标版本当成当前版本、不得把本地 dev 自扫写成生产消费方。",
              "- “可能已修复”不等于漏洞闭环：需在升级后用 verify_upgrade.py 或升级后 SBOM 复验并保留记录。", "",
              "## 9. 当前状态与本地自扫样例", "", "| 项 | 结果 |", "| --- | --- |",
              "| 132 索引 | 132 包：Maven 60 / npm 45 / pip 24 / composer 3；6 条应用自身不参与包匹配 |",
              "| 采集器 | `collect_consumer_dependencies.py`（cyclonedx / pip-list / requirements / csv） |",
              "| 本地自扫 | 2 个 dev 资产（Anaconda 405 + PolicyGuard venv 36 = 441 组件） |",
              "| 命中结果 | 3 条均“可能已修复”：cookiecutter 2.6.0、GitPython 3.1.37、numexpr 2.8.7 |",
              "| 受影响/错误 | 受影响 0、校验错误 0；输出 `local-dev_workstation_consumer_dependencies.xlsx` + 报告 CSV |",
              "| 生产消费方 | 真实生产提交仍为 0；需按本 SOP 为每个真实系统建 spec 后采集 |", "",
              "## 10. 附录", "", "### A. 命令速查", "",
              "```powershell",
              "# 1) 采集 + 校验（推荐）",
              "python collect_consumer_dependencies.py --spec assets.json `",
              "  --output submissions/<团队>_<系统>_consumer_dependencies.xlsx `",
              "  --report submissions/<团队>_<系统>_consumer_dependency_report.csv", "",
              "# 2) 仅校验手工填写的工作簿",
              "python validate_consumer_dependencies.py `",
              "  --input 消费方依赖清单模板_132.xlsx `",
              "  --output consumer_dependency_filled.xlsx `",
              "  --report consumer_dependency_report.csv", "",
              "# 3) 重新生成 132 模板/owner 索引",
              "python make_consumer_template.py",
              "```", "",
              "### B. spec 资产字段", "", "| 字段 | 必填 | 说明 |", "| --- | --- | --- |",
              "| assetId | 是 | 唯一资产编号，如 APP-001 |",
              "| name | 是 | 系统/服务名称 |",
              "| team | 是 | 负责团队；个人开发填“本人” |",
              "| contact | 否 | 联系人 |",
              "| repo | 否 | 仓库/代码地址 |",
              "| environment | 是 | 部署环境：production / staging / dev 等 |",
              "| deployType | 否 | 部署方式：container / host / workstation 等 |",
              "| stack | 否 | 主要语言/生态 |",
              "| pipeline | 否 | 构建/发布流水线 |",
              "| manifestFile | 是 | 依赖清单文件（来源） |",
              "| manifestVersion | 否 | 清单版本/commit/tag/构建号 |",
              "| evidence | 否 | 证据路径或流水线号 |",
              "| collectedAt | 否 | 采集日期，默认当天 |",
              "| status | 否 | 状态，默认“已采集” |",
              "| note | 否 | 备注 |",
              "| sources | 是 | 至少一个来源：cyclonedx / pip-list / requirements / csv |", "",
              "### C. 目录结构", "", "```text",
              "remediation/upgrade_packages/consumer_collection/",
              "  消费方依赖清单模板_132.xlsx        # 132 索引 + 资产/依赖明细",
              "  collect_consumer_dependencies.py    # 自动采集器",
              "  validate_consumer_dependencies.py   # 校验与结论回填",
              "  local_dev_assets.json               # 本机 dev 自扫 spec（非生产）",
              "  submissions/                        # 提交：xlsx + report.csv + spec",
              "  by_owner/                           # 132 包按负责团队索引",
              "  communications/                     # 通知模板/分发跟踪（个人 SOP 参考）",
              "```", ""]
    path = BASE / f"{TITLE.replace(' ', '')}_{TODAY}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def main():
    print("wrote", build_docx())
    print("wrote", build_markdown())


if __name__ == "__main__":
    main()
