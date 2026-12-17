# 真实制品 SBOM（90 组参考基线）

对模板中的 90 组按以下优先级采集真实制品：

1. **target**：目标修复版本存在，直接扫描目标制品；
2. **below**：目标版本不可用，扫描目标前最近发布版本；
3. **latest**：没有可用目标前版本，使用最新发布版本并标记。

结果：**90/90 已生成并通过校验**；其中 57 组制品扫描、13 POM、6 pilot、5 源码 manifest、3 镜像、3 WAR/HPI、2 composer、1 源码根。详细覆盖和原因见 [SUMMARY.md](SUMMARY.md)、`missing_groups.csv`。

## 文件

- `submissions/`：90 个 CycloneDX SBOM，文件名 `<组ID>_<仓库>.cdx.json`。
- `provenance_all.csv`：制品/镜像 URL、SHA256、SBOM SHA256、版本策略、质量等级。
- `sbom_collection_90_reference.xlsx`：90 行参考回填。
- `reference_report.csv`：校验结果。
- `artifact_plan.csv`：版本解析计划（68 ready）。
- `artifact_plan_extra.csv`：Jenkins/PyPI 修正坐标。
- `resolve_artifacts.py`、`generate_sboms.py`、`retry_failures.py`、`generate_extra.py`：可重跑流水线。
- `normalize_reference.py`：为 POM-only SBOM 补入根组件。
- `build_provenance.py`：合并 provenance 并重算 SBOM 哈希。

## 边界

- 目标版本 SBOM 只证明“目标制品可被解析”，不证明部署资产已升级。
- below/latest 是候选基线，不代表实际部署版本。
- POM 扫描的依赖树可能不完整；PHP 两组未完成。
- 生产采集仍需业务提供镜像/主机/构建产物和实际版本。
