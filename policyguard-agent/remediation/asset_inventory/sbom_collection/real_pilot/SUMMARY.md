# 真实 SBOM 生成试点

日期：2026-12-13

> 这些 SBOM 由 cdxgen 12.9.3 从真实 PyPI/Maven/npm 制品或源码生成，但仍不是生产部署单元扫描结果；版本结论只用于验证采集链路。

| 组 ID | 仓库 | 目标 | 真实制品版本 | 匹配 | 结论 | 状态 |
| --- | --- | --- | --- | --- | --- | --- |
| PG-001 | apache/tika | 3.3.2 | 3.2.0 | 已匹配 | 受影响 | 已校验 |
| PG-002 | trailofbits/fickling | 0.1.6 | 0.1.5 | 已匹配 | 受影响 | 已校验 |
| PG-005 | alanshaw/markdown-pdf | v9.0.0 | 9.0.0 | 已匹配 | 可能已修复 | 已校验 |
| PG-009 | apache/camel | camel-4.22.0 | 4.20.0 | 已匹配 | 受影响 | 已校验 |
| PG-017 | Automattic/mongoose | 8.8.3 | 8.7.0 | 已匹配 | 受影响 | 已校验 |
| PG-049 | h2database/h2database | 2.0.202 | 2.0.202 | 已匹配 | 可能已修复 | 已校验 |

## 统计

- 已校验：6
- 待采集：84
- 结论：4 受影响、2 可能已修复（仅就所扫描制品版本而言）

## 说明

- Tika/Camel/H2 扫描 Maven Central jar；Fickling 扫描 PyPI sdist；Mongoose/Markdown-pdf 扫描 npm tarball。
- 校验器已支持读取 CycloneDX `metadata.component`，因此源码/包根组件可以被匹配。
- 真实生产采集仍需对镜像/主机/构建产物运行 syft 或 cdxgen，并填写部署环境与采集单元。
- 制品来源、SHA256、SBOM SHA256 见 provenance.csv。
