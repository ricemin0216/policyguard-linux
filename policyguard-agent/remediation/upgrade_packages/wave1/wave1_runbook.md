# wave1 升级执行手册（12 个仓库+CWE 组）

## 执行顺序

1. 先填当前版本/部署产品（见资产盘点表）。
2. 备份/打 tag；在分支上升级；不要直接改生产。
3. 按包管理器升级到目标版本，跑单测/集成/恶意输入回归。
4. 生成 SBOM，确认目标 CVE 消失；灰度发布；回填 tracker。

## 逐组

### 1. apache/camel · CWE-502
- 包：`org.apache.camel:camel-core`（Maven），目标：`4.14.6`，版本存在性：存在
- 样本：10-058, 10-060, 10-144
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.camel:camel-core 升级到 4.14.6；mvn test`
- 备注：多维护分支：4.14.6/4.18.2/4.20.0，按当前分支选
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 2. alanshaw/markdown-pdf · CWE-94
- 包：`markdown-pdf`（npm），目标：`9.0.0`，版本存在性：存在
- 样本：03-106
- 建议 owner：Node/前端组，截止：2026-12-15
- 命令：`npm install markdown-pdf@9.0.0；更新 lockfile；npm test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 3. apache/airflow · CWE-94
- 包：`apache-airflow`（PyPI），目标：`2.9.3`，版本存在性：存在
- 样本：03-059
- 建议 owner：数据平台组，截止：2026-12-15
- 命令：`pip install "apache-airflow>=2.9.3"；更新锁文件；pytest`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 4. apache/camel · CWE-611
- 包：`org.apache.camel:camel-core`（Maven），目标：`4.22.0`，版本存在性：存在
- 样本：10-001
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.camel:camel-core 升级到 4.22.0；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 5. apache/commons-text · CWE-94
- 包：`org.apache.commons:commons-text`（Maven），目标：`1.10.0`，版本存在性：存在
- 样本：03-071
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.commons:commons-text 升级到 1.10.0；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 6. apache/dolphinscheduler · CWE-94
- 包：`org.apache.dolphinscheduler:dolphinscheduler-api`（Maven），目标：`3.2.1`，版本存在性：存在
- 样本：03-132
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.dolphinscheduler:dolphinscheduler-api 升级到 3.2.1；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 7. apache/dubbo · CWE-502
- 包：`org.apache.dubbo:dubbo`（Maven），目标：`2.7.13`，版本存在性：存在
- 样本：10-035
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.dubbo:dubbo 升级到 2.7.13；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 8. apache/logging-log4j2 · CWE-502
- 包：`org.apache.logging.log4j:log4j-core`（Maven），目标：`2.8.2`，版本存在性：存在
- 样本：10-020
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.logging.log4j:log4j-core 升级到 2.8.2；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 9. apache/lucene-solr · CWE-611
- 包：`org.apache.solr:solr-core`（Maven），目标：`4.1.0`，版本存在性：存在
- 样本：10-057
- 建议 owner：基础架构/依赖治理组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.solr:solr-core 升级到 4.1.0；mvn test`
- 备注：公告 4.1，Maven 实际版本为 4.1.0
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 10. apache/pinot · CWE-94
- 包：`org.apache.pinot:pinot-broker`（Maven），目标：`0.11.0`，版本存在性：存在
- 样本：03-139
- 建议 owner：数据平台组，截止：2026-12-15
- 命令：`在 dependencyManagement 中将 org.apache.pinot:pinot-broker 升级到 0.11.0；mvn test`
- 备注：无
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 11. apache/superset · CWE-89
- 包：`apache-superset`（PyPI），目标：`2.1.2`，版本存在性：存在
- 样本：03-055
- 建议 owner：数据平台组，截止：2026-12-15
- 命令：`pip install "apache-superset>=2.1.2"；更新锁文件；pytest`
- 备注：公告另含 3.0.2，按分支选
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

### 12. strapi/strapi · CWE-89
- 包：`strapi`（npm），目标：`3.0.0`，版本存在性：存在
- 样本：03-113
- 建议 owner：Node/前端组，截止：2026-12-15
- 命令：`npm install strapi@3.0.0；更新 lockfile；npm test`
- 备注：Strapi v3 包名；v4+ 为 @strapi/strapi
- 验证：当前版本受影响 → 升级 → 单测/集成/安全用例 → SBOM → 灰度 → 回填。
- 回滚：保留旧镜像/旧依赖锁；失败回退并记录。

## 升级后校验

升级前后各生成一份 SBOM，运行：

```powershell
python ../verify_upgrade.py --group <组ID> --before before.cdx.json --after after.cdx.json
```

通过后再做业务回归；版本达标不等于漏洞已修复。

## 2026-12-14 Wave 1 制品级试点结果

- 12/12 制品级通过：从公开 registry 下载 before（目标版本之前最近的已发布版本，试点基线）与目标版本制品，生成 CycloneDX SBOM 并校验。
- 7 组走 `verify_upgrade.py`（PG-005/008/009/010/011/013/014，正向 passed、负向 failed）；5 组走通用版本校验（camel CWE-502、commons-text、log4j2、superset、strapi）。
- 1 组命令级冒烟：`npm install markdown-pdf@8.1.1 → 9.0.0` 成功（installed 与 lockfile 均为 9.0.0）。
- 证据：`pilot/WAVE1_PILOT_REPORT.md`、`pilot/pilot_results.json`、`pilot/sboms/`、`pilot/verify/`；脚本 `pilot/run_wave1_pilot.py`。
- 边界：制品级试点不等于真实资产升级；本机无 JDK/Maven，JVM 组未做构建/回归；真实资产需按本 runbook 与消费方 SOP 采集当前版本后执行。PG-097 模板包名（strapi-monorepo）与工单包名（strapi）不一致，待修正。
