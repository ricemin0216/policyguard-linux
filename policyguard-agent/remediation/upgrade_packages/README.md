# 升级执行包（132 组已确认版本）

- `upgrade_plan_waves.xlsx` / `.csv`：132 组下一步升级分批计划（Wave 1 试点 12 / npm 43 / pip 19 / Maven 49 / composer 3 / 应用自身 6）+ 执行门禁、状态说明与跟踪列。
- `UPGRADE_PLAN_2026-12-14.md`：分批执行计划说明（现状、分批总览、门禁 0–7、Wave 1 清单、后续 3 步）。
- `make_upgrade_plan.py`：生成上述分批计划工作簿/CSV/说明（当前版本与执行结果留空，不伪造）。
- `wave1/pilot/`：Wave 1 12 组制品级试点（`run_wave1_pilot.py`、`pilot_results.json`、`WAVE1_PILOT_REPORT.md`、`sboms/`、`verify/`）；12/12 制品级通过，含 markdown-pdf npm 命令冒烟；真实应用升级仍为 0。
- `wave2/pilot/`：Wave 2 npm 43 组制品级试点（`run_wave2_npm_pilot.py`、`pilot_results.json`、`WAVE2_NPM_PILOT_REPORT.md`、`sboms/`）；43/43 通过，86 个 SBOM，1 条映射警告（序号 77 knex/knex 工单包为 @curveball/a12n-server，需核实）；真实应用升级仍为 0。
- `upgrade_workpackages.xlsx`：按仓库+CWE 的升级工单，含目标版本、生态、升级动作、验证清单、OSV 包名/生态/包名来源、备注。
- `package_resolution.md`：23 个原“包名未识别”组的逐条处置结果与证据。
- `resolve_unresolved_packages.py`：包名解析脚本（可重跑，幂等）。
- `asset_inventory_template.xlsx`：旧版 116 组模板；最新清单已移至 `../asset_inventory/`。
- 版本来自 OSV/公告/GitHub Release，升级前仍需核对包管理器/发布物与兼容性。
- 不要直接升级到“最新版”；按目标版本或最低安全版本升级。
- 无可用 tag 的 28 组见 `../internal_patches/`，走内部补丁而不是依赖升级。

## 包名精确化结果

- 126/132 有明确包坐标（109 原有 + 17 新解析）；6 组判定为“应用自身”，无公开库坐标，走源码/内部补丁。
- 原 23 个未定位组已清零：
  - 17 个库包：通过 Maven Central / npm registry / PyPI 实际坐标核对；
  - 6 个应用：GPT Academic、Buck、Calibre、LogisticsPipes、TripleA、MrDoc。
- 目标版本规范化 5 处：solr `4.1 → 4.1.0`、spring-amqp `1.7.4 → 1.7.4.RELEASE`、cyclonedx `11.0.1`、spring-integration `6.1.2`、tensorflow `2.7.0`。
- 2 处制品未在 Maven Central 检索到，已在备注标注并保留源码核对：fusionauth-samlv2 0.5.4、mapfish print-lib 3.25.0。


## 升级前后 SBOM 对比

`verify_upgrade.py` 用升级前后的 CycloneDX SBOM 确认目标组件已经达到修复版本：

```powershell
python verify_upgrade.py --group PG-001 `
  --before before.cdx.json --after after.cdx.json --json result.json
```

判定：after 中每个匹配组件版本都必须 >= 任一目标分支；组件缺失、版本低于目标或目标无法解析都会失败。没有 before 时可加 `--allow-no-before`。该工具只做版本校验，不替代业务回归。

## 下一步升级计划（2026-12-14）

132 组分批：**Wave 1 试点 12**（既有 wave1，目标版本已核验存在）→ **Wave 2 npm 43** → **Wave 3 pip 19** → **Wave 4 Maven/Gradle 49** → **Wave 5 composer 3** → **Wave 6 应用自身 6**（不走依赖升级，按源码/内部补丁）。

- 执行门禁：当前版本采集（SBOM/lockfile/pip list）→ 受影响判定（已是目标版本则关闭，不无效升级）→ 备份 → 升级到目标分支 → 升级前后 SBOM 校验（`verify_upgrade.py`）→ 回归测试 → 回填/关闭；失败回滚。
- 工作簿 `upgrade_plan_waves.xlsx` 含 5 个 sheet：升级批次（132 行，含状态下拉与跟踪列）、批次总览、执行门禁、状态说明、说明。
- 当前实际升级执行仍为 0；当前版本/升级后版本/验证结果列留空，待真实环境采集后回填，不得用目标版本或参考值填充。

## 消费方依赖清单

`consumer_collection/` 提供 132 包消费方收集模板、132 包索引、按 owner 拆分索引和校验器；消费方填写后运行 `validate_consumer_dependencies.py`。
