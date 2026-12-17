# 90 组 SBOM 采集模板

日期：2026-12-11

范围：`asset_inventory_116.xlsx` 中状态为 `未开始` 的 90 个升级采集组。  
不含：23 个内部补丁组、3 个应用自身组（它们不做依赖版本比较）。

## 文件

| 文件 | 用途 |
| --- | --- |
| `sbom_collection_90.xlsx` | 主模板：采集清单 90 行 + 采集说明 + 字段说明 + 汇总 + 填写示例 |
| `sbom_collection_90.csv` | 同样 90 行的 CSV，便于导入系统 |
| `by_owner/<团队>.csv` | 按 7 个 owner 拆分的认领清单 |
| `submission_manifest.csv` | 90 行提交清单：组 ID、期望文件名、状态 |
| `submissions/` | 提交目录；文件按 `组ID_仓库.cdx.json` 命名 |
| `validate_sbom_submissions.py` | 自动校验提交、回填版本/结论、生成报告 |
| `image_scan/` | 部署镜像扫描：DataEase v2.3.0、Dogtag PKI 11.4；Syft 1.57.2 |
| `ci/` | CI 门禁脚本、GitHub/GitLab 配置；每日定时+变更触发 |
| `business/` | 业务方 Word/Markdown 操作指南 + 90 组提交 Checklist |
| `production_coordination/` | 90 组生产 SBOM 采集协调手册、跟踪表、通知模板 |
| `make_sbom_templates.py` | 重新生成模板（数据源为资产盘点表） |
| `testdata/` | 合成 SBOM 回归样例，不是真实资产 |

## 分布

| 负责团队 | 组数 | 生态 | 组数 |
| --- | ---: | --- | ---: |
| Node/前端组 | 30 | Maven | 43 |
| Java 平台组 | 30 | npm | 30 |
| Python 后端组 | 13 | PyPI | 14 |
| 基础架构/依赖治理组 | 7 | Packagist | 3 |
| DevOps 组 | 5 |  |  |
| 基础架构组 | 3 |  |  |
| 数据平台组 | 2 |  |  |
| **合计** | **90** | **合计** | **90** |

## 填写步骤

1. 按 `by_owner/` 认领；在 `采集清单` 填 `采集单元/系统`、`部署环境`、`部署方式`。
2. 在实际部署单元生成 CycloneDX JSON：

```bash
# 镜像
syft <image> -o cyclonedx-json > PG-001_apache__tika.cdx.json
# 主机目录/构建产物
syft dir:/opt/app -o cyclonedx-json > PG-001_apache__tika.cdx.json
# 其他工具
trivy image --format cyclonedx <image> > PG-001_apache__tika.cdx.json
cdxgen -o PG-001_apache__tika.cdx.json .
```

3. 把文件放入 `submissions/`，文件名前缀必须是预填的组 ID；同一组多个部署单元可加 `__prod`、`__staging` 后缀。
4. 填 `生成工具/版本`、`生成时间`、`SBOM 当前版本`、`匹配状态`、`影响结论`、`证据/备注`，状态改 `已提交`。
5. 运行校验：

```powershell
cd remediation\asset_inventory\sbom_collection
python validate_sbom_submissions.py
```

输出 `sbom_collection_90_filled.xlsx` 和 `validation_report.csv`。校验器只填它能从 SBOM 证明的内容，找不到组件就标 `需补充`，不会编造版本。

## Dry-run

已对 7 个仓库跑过一次采集链路 dry-run（输入为合成 SBOM，不是真实资产）：

| 组 | 仓库 | SBOM 版本 | 结论 |
| --- | --- | --- | --- |
| PG-001 | apache/tika | 3.2.0 | 受影响 |
| PG-009 | apache/camel | 4.20.0 | 受影响 |
| PG-017 | Automattic/mongoose | 8.8.3 / 8.7.0 | 多个版本，受影响 |
| PG-005 | alanshaw/markdown-pdf | 9.0.0 | 可能已修复 |
| PG-008 | apache/airflow | 2.8.0 | 受影响 |
| PG-002 | trailofbits/fickling | 0.1.5 | 受影响 |
| PG-010 | apache/dolphinscheduler | 未找到 | 需补充 |

输出：[dry_run/SUMMARY.md](dry_run/SUMMARY.md)、`dry_run/sbom_collection_90_dryrun.xlsx`、`dry_run/dry_run_report.csv`。  
重跑：`python dry_run/make_dry_run.py`。

## 真实 SBOM 试点

已用 cdxgen 12.9.3 从真实 PyPI/Maven/npm 制品生成 6 个 CycloneDX SBOM，并通过校验器：

- tika 3.2.0、fickling 0.1.5、camel 4.20.0、mongoose 8.7.0 → 受影响；
- markdown-pdf 9.0.0、h2 2.0.202 → 可能已修复。

结果与复现命令见 [real_pilot/README.md](real_pilot/README.md)，制品和 SBOM 的 SHA256 见 `real_pilot/provenance.csv`。这些不是生产部署扫描，不能替代业务资产清单。

## 90 组真实制品参考基线

已对模板 90 组按“目标版本 → 目标前最近版本 → 最新版本”策略采集真实制品，**90/90 已生成并通过校验**：

- 57 组直接扫描真实 jar/sdist/tarball；
- 3 组扫描部署镜像（DataEase v2.3.0、Dogtag pki-ca 11.4、GeoServer 2.26.0）；
- 2 组扫描 WAR/HPI（Jenkins 2.526、m2release 0.16.4）；
- 1 组源码 manifest（Traccar v4.3）；
- 13 组扫描父 POM；
- 6 组为早期 pilot；
- 其余 8 组用源码 manifest / composer manifest / 根组件补齐；`missing_groups.csv` 已清空。

结果和质量分级见 [artifact_reference/SUMMARY.md](artifact_reference/SUMMARY.md) 和 `artifact_reference/missing_groups.csv`。这些同样是参考制品，不是部署资产。

## 生产资产提交

生产 SBOM 必须放在 `submissions/`，同时提供同名 `.meta.json`（资产单元、生产环境、部署方式、采集时间、提交人、工具、证据、SBOM SHA256）。CI 的 `production_gate.py` 会拒绝参考/ dry-run SBOM，并校验组件与版本。

## CI 自动触发

- 仓库根 [.github/workflows/sbom-collection.yml](../../../.github/workflows/sbom-collection.yml)：每日 01:00 UTC、相关路径 push/PR、手动触发。
- GitLab 版本：`ci/gitlab-ci.yml`，复制到仓库根；在 GitLab UI 建 daily schedule。
- 每次运行：重跑 7 组 dry-run 并断言结果；若 `submissions/` 有真实文件，自动校验并把回填工作簿/报告作为 artifact。
- 已提交文件解析失败或组件未匹配会让任务失败，避免“提交了但没采到”被忽略。
- 本地等价命令：`python ci/run_ci_gate.py --check-submissions`。

详见 `ci/README.md`。

## 命名与格式

- 组 ID 已预填，如 `PG-001`；不要改。
- 期望文件名：`PG-001_apache__tika.cdx.json`（见 `submission_manifest.csv`）。
- 接受 CycloneDX JSON 1.4/1.5；SPDX 请先转换为 CycloneDX。
- CSV 兜底需含 `name,group,version,ecosystem`，并在备注说明来源。
- 一个组多份 SBOM 时，校验器会汇总版本；出现多个不同版本标 `多个版本`。

## 判定规则

- 当前版本 ≥ 任一目标分支 → `可能已修复`，仍需按部署分支复核。
- 当前版本低于所有目标 → `受影响`。
- 组件未找到、版本无法解析 → `待确认` / `需补充`。
- 目标版本来自 OSV/公告/GitHub Release，是修复目标，不是当前版本。

## 状态

- `待采集`：还没有 SBOM。
- `已提交`：文件已放入，等待校验。
- `已校验`：组件已匹配，版本和结论已回填。
- `需补充`：文件解析失败、组件未找到或字段缺失。
- `不适用`：确认该组不在实际部署中（需备注原因）。

## 安全

- SBOM 和证据里不要放 token、密码、私钥或完整构建日志。
- 不要用目标版本反推当前版本。
- 未跑完业务回归前，不得把漏洞状态写成“已修复”。
