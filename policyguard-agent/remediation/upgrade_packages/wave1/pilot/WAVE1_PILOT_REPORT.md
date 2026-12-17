# Wave 1 试点执行记录（制品级）

- 开始：2026-12-14T12:14:08+00:00；结束：2026-12-14T12:14:49+00:00
- 范围：对 Wave 1 12 组，从公开 registry 拉取“目标版本”和“低于目标版本的最近发布版本（试点基线）”，生成制品级 CycloneDX SBOM 并校验 before→after；**不是生产资产升级，也没有执行应用构建/回归测试**。
- 基线说明：before 版本是试点选的最近已发布版本（不是真实资产当前版本）；真实资产当前版本仍需按消费方 SOP 采集。

## 汇总

| 指标 | 结果 |
| --- | --- |
| 组数 | 12 |
| 通过 | 12 |
| 失败 | 0 |
| verify_upgrade.py（PG 模板） | 7 |
| 通用版本校验 | 5 |

## 逐组结果

| 序号 | 仓库 | CWE | 包 | 生态 | 试点基线 | 目标 | 制品校验 | 校验方式 | 结果 |
| ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | apache/camel | CWE-502 | `org.apache.camel:camel-core` | Maven | 4.14.5 | 4.14.6 | before/after 已下载并校验名称、版本、SHA256 | generic_version_check | passed |
| 2 | alanshaw/markdown-pdf | CWE-94 | `markdown-pdf` | npm | 8.1.1 | 9.0.0 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-005 | passed |
| 3 | apache/airflow | CWE-94 | `apache-airflow` | PyPI | 2.9.2 | 2.9.3 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-008 | passed |
| 4 | apache/camel | CWE-611 | `org.apache.camel:camel-core` | Maven | 4.21.0 | 4.22.0 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-009 | passed |
| 5 | apache/commons-text | CWE-94 | `org.apache.commons:commons-text` | Maven | 1.9 | 1.10.0 | before/after 已下载并校验名称、版本、SHA256 | generic_version_check | passed |
| 6 | apache/dolphinscheduler | CWE-94 | `org.apache.dolphinscheduler:dolphinscheduler-api` | Maven | 3.2.0 | 3.2.1 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-010 | passed |
| 7 | apache/dubbo | CWE-502 | `org.apache.dubbo:dubbo` | Maven | 2.7.12 | 2.7.13 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-011 | passed |
| 8 | apache/logging-log4j2 | CWE-502 | `org.apache.logging.log4j:log4j-core` | Maven | 2.8.1 | 2.8.2 | before/after 已下载并校验名称、版本、SHA256 | generic_version_check | passed |
| 9 | apache/lucene-solr | CWE-611 | `org.apache.solr:solr-core` | Maven | 4.0.0 | 4.1.0 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-013 | passed |
| 10 | apache/pinot | CWE-94 | `org.apache.pinot:pinot-broker` | Maven | 0.10.0 | 0.11.0 | before/after 已下载并校验名称、版本、SHA256 | verify_upgrade.py:PG-014 | passed |
| 11 | apache/superset | CWE-89 | `apache-superset` | PyPI | 2.1.1 | 2.1.2 | before/after 已下载并校验名称、版本、SHA256 | generic_version_check | passed |
| 12 | strapi/strapi | CWE-89 | `strapi` | npm | 2.0.2 | 3.0.0 | before/after 已下载并校验名称、版本、SHA256 | generic_version_check | passed |

## 证据

- `pilot_results.json`：逐组 registry、下载 URL、SHA256、大小、SBOM 路径、校验结果。
- `sboms/`：24 个制品级 CycloneDX SBOM（before/after）。
- `verify/`：PG 模板组的 verify_upgrade 正向/负向结果 JSON。
- 下载缓存位于 `runs/wave1_pilot/cache`（gitignored，不提交）。

## 命令级冒烟（npm install）

- markdown-pdf：npm install 8.1.1 → 9.0.0；ok=True；installed 8.1.1 → 9.0.0；lockfile=9.0.0。

## 边界与剩余阻塞

- 12/12 制品级通过，仅证明公开 registry 上的目标版本制品存在、SBOM 版本可判、before 低于目标且 after 达到目标。
- 未执行真实应用升级：缺少真实消费方资产/当前版本；本机无 JDK/Maven/Gradle，JVM 组未做构建与回归；未做业务回归。
- 模板差异：PG-097（strapi-monorepo 0.0.2）与升级工单 npm 包 strapi 3.0.0 不一致，本组使用通用版本校验，需后续修正 90 组模板。
- 不得据此把 Wave 1 标为“已修复/已验证”；真实执行仍需按 wave1 门禁在目标环境完成升级、前后 SBOM、回归与回填。
