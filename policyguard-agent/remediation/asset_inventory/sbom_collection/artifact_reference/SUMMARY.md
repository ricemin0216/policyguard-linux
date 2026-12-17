# 真实制品 SBOM 采集结果（90 组）

日期：2026-12-13

> 这里的版本是“制品参考基线”，不是生产部署单元的实际版本。版本策略：目标版本 61 组、目标前最近版本 6 组、最新可用版本 3 组、早期 pilot 6 组。

## 覆盖率

| 项 | 数量 |
| --- | ---: |
| 已生成并校验 | 90 |
| 未生成 | 0 |
| 合计 | 90 |
| 真实制品扫描 | 57 |
| 部署镜像扫描 | 3 |
| WAR/HPI 二进制扫描 | 3 |
| 源码 manifest | 5 |
| composer manifest | 2 |
| 源码根组件 | 1 |
| POM/manifest 扫描 | 13 |
| 早期 pilot | 6 |

90 组中：可能已修复 77、受影响 12、版本方案无法比较 1。

## 覆盖完成

90 组全部有参考 SBOM，`missing_groups.csv` 已清空。剩余质量差异见下：

- `source-manifest`：cwlviewer 1.3.0、emissary 6.6.0、OpenOLAT 21.1.0、umlet 14.3、traccar 4.3（5 组）。
- `source-root`：FusionAuth SAMLv2 0.5.4（Savant 构建，无 pom，仅根组件）。
- `composer-manifest`：Melis CMS/Front 5.0.1（根组件 + composer.json 证据，2 组）。
- `binary-scan`：Jenkins WAR、m2release/perfecto HPI（3 组）。

## 质量说明

- `image-scan`：DataEase v2.3.0、Dogtag pki-ca 11.4、GeoServer 2.26.0（GeoTools 32.0），3 组。
- `binary-scan`：Jenkins WAR 2.526、m2release HPI 0.16.4，2 组。
- `source-manifest`：Traccar v4.3 源码 POM，1 组。
- `artifact-scan`：直接扫描真实 jar/tarball/sdist，质量最高。
- `pom-manifest`：jar 不存在，扫描父 POM；根组件由已核对的坐标补入，依赖树可能不完整。
- 所有 SBOM 都带 `policyguard.reference=true` 或 provenance 标记，不能当作生产资产清单。
- 没有动态复现或漏洞利用验证；版本比较不等于业务回归通过。

## 文件

- `submissions/`：90 个 CycloneDX SBOM。
- `provenance_all.csv`：90 行，含制品/镜像/源码 URL、SHA256、SBOM SHA256、策略和质量。
- `sbom_collection_90_reference.xlsx`：90 行回填结果。
- `reference_report.csv`：逐组校验明细。
- `missing_groups.csv`：已清空（仅表头）。
