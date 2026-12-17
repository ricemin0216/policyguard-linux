# 消费方依赖清单收集（132 个升级包）

标准流程见 [消费方依赖清单采集SOP_2026-12-14.md](消费方依赖清单采集SOP_2026-12-14.md)（同名 docx 可分发）。

## 文件

- `消费方依赖清单采集SOP_2026-12-14.md` / `.docx`：8 步采集与校验 SOP（判定口径、质量门 Checklist、常见失败、安全合规）；生成脚本 `make_consumer_sop.py`。
- `消费方依赖清单模板_132.xlsx`：主模板，含填写说明、消费方资产、依赖包明细、132 升级包索引、字段说明、汇总、示例。
- `by_owner/*_包索引.csv`：按升级负责团队拆分的 132 包索引，便于分发参考。
- `validate_consumer_dependencies.py`：校验填写完整性，匹配 132 工单并回填影响结论。
- `collect_consumer_dependencies.py`：自动采集器，从 CycloneDX、`pip list --format=json`、requirements.txt 或 packages CSV 提取依赖，回填模板后调用校验器。
- `local_dev_assets.json`：本机开发环境自扫描 spec（Anaconda + PolicyGuard venv，非生产）。
- `submissions/local-dev_workstation_consumer_dependencies.xlsx`、`submissions/local-dev_workstation_consumer_dependency_report.csv`：本机自扫结果。
- `make_consumer_template.py`：重新生成模板和 owner 索引。
- `submissions/`：消费方填好的清单提交目录。
- `communications/`：通知模板、分发计划、分发跟踪表。

## 填写

1. 在“消费方资产”为每个系统/服务建一行：资产编号、系统名、团队、环境、仓库、依赖清单文件。
2. 在“依赖包明细”按实际使用的包逐行填写：资产编号、包名、当前版本、生态、来源文件、是否锁定。
3. 只填实际版本；优先使用 lockfile、构建产物或 `dependency:tree`，不要填目标版本。
4. 保存为新文件，运行校验：

```powershell
python validate_consumer_dependencies.py `
  --input 消费方依赖清单模板_132.xlsx `
  --output consumer_dependency_filled.xlsx `
  --report consumer_dependency_report.csv
```

5. 把填写后的清单和报告提交到 `submissions/`。

## 自动采集（2026-12-14）

spec JSON 列出资产与来源（相对路径按 spec 文件目录解析）：

```json
{"assets": [{"assetId": "APP-001", "name": "order-service", "team": "本人",
  "environment": "production", "manifestFile": "sbom.cdx.json",
  "sources": [{"type": "cyclonedx", "path": "sbom.cdx.json"}]}]}
```

支持的来源：`cyclonedx`（JSON）、`pip-list`（`python` 路径）、`requirements`（只解析固定版本；未锁定记“待确认/需补充”）、`csv`（`package,version,ecosystem`）。采集器只保留命中 132 索引的包，随后调用 `validate_consumer_dependencies.py` 生成回填工作簿和报告：

```powershell
python collect_consumer_dependencies.py --spec local_dev_assets.json `
  --output submissions/<资产>_consumer_dependencies.xlsx `
  --report submissions/<资产>_consumer_dependency_report.csv
```

本机自扫结果（`local_dev_assets.json`，环境=dev/本人，非生产提交）：2 个资产（Anaconda 405 个发行包 + PolicyGuard venv 36 个，共 441 组件），命中 132 索引 3 条，均为“可能已修复”（cookiecutter 2.6.0、GitPython 3.1.37、numexpr 2.8.7），受影响 0、校验错误 0。

## 校验规则

- 资产必填：名称、团队、环境、依赖清单文件；
- 依赖必填：资产编号、包名、当前版本、生态；
- 资产编号必须存在于“消费方资产”；
- 按包名/坐标匹配 132 工单；Maven 支持同 group 家族匹配；索引包名用 `;` 分隔的多个坐标（如 tika-core / tika-parser-...）逐个匹配，支持 `pkg:*` purl 与作用域 npm 包；
- 版本低于所有目标分支 → 受影响；达到任一分支 → 可能已修复；范围/未锁定 → 需补充。

## 边界

- 清单可自报填写，也可由 `collect_consumer_dependencies.py` 从真实 SBOM/manifest 自动提取；关键资产仍建议附 lockfile 或 SBOM 证据。
- `local-dev` 自扫只是链路验证和个人开发机记录，不代表业务生产消费方；真实资产仍需各自 spec/SBOM 提交。
- 132 包索引只用于匹配，不代表每个消费方都使用全部包。
