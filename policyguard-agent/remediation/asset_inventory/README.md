# 116 组资产盘点

- `asset_inventory_116.xlsx`：116 组，已补 owner、包名、生态、采集方式/命令、状态。
  - 90 组 `未开始`（有包坐标，待采集版本），23 组 `内部补丁`（无发布版本），3 组 `不适用`（应用自身），`包名待确认` 清零。
  - 2026-12-10 从升级工单同步 18 组：15 个库包 + 3 个应用自身（Buck/Calibre/MrDoc）。
  - 23 个无发布组按 `internal_patch_classification.md` 统一转内部补丁，不再做版本比较。
- `by_owner_*.csv`：按 8 个建议 owner 拆分的采集清单，可直接发给对应团队。
- `collector.py`：输入 CycloneDX JSON 或 package/version CSV，回填当前版本、写证据并判定影响；自动跳过 `内部补丁/不适用` 行。
- `sbom_collection/`：90 个升级采集组的 SBOM 采集模板、按 owner 拆分表、提交校验器；详见 `sbom_collection/README.md`。
- `testdata/`：合成 SBOM/CSV 样例，用于回归；`tests/test_asset_collector.py` 验证匹配与判定。

## 90 组 SBOM 采集

```powershell
cd sbom_collection
# 模板：sbom_collection_90.xlsx、by_owner/*.csv、submission_manifest.csv
# 业务把 SBOM 放进 submissions/ 后：
python validate_sbom_submissions.py
```

校验器输出 `sbom_collection_90_filled.xlsx` 和 `validation_report.csv`，自动回填版本、匹配状态和影响结论；找不到组件标 `需补充`，不编造版本。合成样例见 `sbom_collection/testdata/`。

## collector 用法

```bash
# CycloneDX（syft/trivy/cdxgen 产物）
python collector.py --cyclonedx sbom.json --output asset_inventory_filled.xlsx

# 包清单 CSV，列：name,group,version,ecosystem（group 可空）
python collector.py --csv packages.csv --output asset_inventory_filled.xlsx
```

匹配顺序：精确坐标（Maven `group:artifact` / npm/PyPI 名称）→ 裸名称 → Maven 同 group 的家族前缀
（如清单 `dolphinscheduler` 命中 SBOM `dolphinscheduler-api`）。证据列 Q 记录来源文件与匹配方式；
家族匹配只作线索，升级前仍需按部署分支核对。

## 判定规则

- 目标为发布版本：当前版本 ≥ 任一目标分支 → `可能已修复（按分支复核）`；低于所有目标 → `受影响`。
- 目标为“修复提交”：不比较版本，标记 `需内部补丁/代码修复后复核`，避免把提交修复误判为已修复。
- 未匹配：保留原状态，不写当前版本；没有真实部署数据时不得用目标版本反推当前版本。
- `内部补丁` / `不适用` 行不参与依赖采集，由 collector 直接跳过。

## 合成样例结果

| 输入 | 组件数 | 匹配 | 受影响 | 达到目标 | 未匹配 | 跳过（内部补丁/应用） |
| --- | --- | --- | --- | --- | --- | --- |
| `testdata/sbom_sample.json` | 6 | 5 | 2 | 3 | 85 | 26 |
| `testdata/packages_sample.csv` | 5 | 4 | 2 | 2 | 86 | 26 |

样例仅验证工具链路，数字不代表真实资产；真实结果需用业务 SBOM 重跑。

## 状态词

未开始 / 收集中 / 已采集 / 已确认 / 不适用 / 内部补丁。
