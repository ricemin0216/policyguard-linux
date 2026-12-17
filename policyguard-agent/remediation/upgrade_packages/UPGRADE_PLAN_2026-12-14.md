# 132 升级工单下一步执行计划（分批）

日期：2026-12-14 · 来源：`upgrade_workpackages.csv`（132 组）与 `wave1/wave1_upgrade_plan.csv`（12 组试点）

## 现状

- 132 组均为“严重”：库包 126 组（npm 45 / pip 21 / Maven/Gradle 57 / composer 3）+ 应用自身 6 组。
- Wave 1（12 组）为既有试点批，目标版本已核验存在、状态待开始；其余 120 组尚未排期。
- 当前实际升级执行为 0；126 组库包的当前版本需按消费方采集 SOP（SBOM / lockfile / pip list）确认后才能判定受影响。
- 计划视图：`upgrade_plan_waves.xlsx`（升级批次 / 批次总览 / 执行门禁 / 状态说明）与 `upgrade_plan_waves.csv`。

## 分批总览

| 批次 | 名称 | 生态 | 组数 | 前置门 | 主要动作 | 退出标准 |
| --- | --- | --- | ---: | --- | --- | --- |
| Wave 1 | 试点批 | 混合 | 12 | wave1 计划与 12 组目标版本已验证存在；具备可运行环境 | 逐组确认当前版本→升级→升级前后 SBOM→回归→回填 | 12/12 完成验证并回填；至少 1 组端到端留痕 |
| Wave 2 | npm 依赖批 | npm | 43 | Wave 1 退出；Node/npm 与 lockfile 可用 | npm install <pkg>@<target>；更新 lockfile；npm test；SBOM 对比 | 43 组升级完成，lockfile 与前后 SBOM 校验通过 |
| Wave 3 | Python 依赖批 | pip | 19 | Wave 2 退出；可为每个系统创建隔离 venv | pip install 目标版本；更新锁文件；pytest；SBOM 对比 | 19 组升级完成，锁文件与前后 SBOM 校验通过 |
| Wave 4 | JVM 依赖批 | Maven/Gradle | 49 | Wave 3 退出；JDK + Maven/Gradle 构建环境可用 | 在 dependencyManagement/BOM 升到目标版本；mvn/gradle test；SBOM 对比 | 49 组升级完成，依赖树与前后 SBOM 校验通过 |
| Wave 5 | PHP 依赖批 | composer | 3 | Wave 4 退出；PHP + Composer 环境可用 | composer require 目标版本；更新 composer.lock；phpunit；SBOM 对比 | 3 组升级完成，composer.lock 与前后 SBOM 校验通过 |
| Wave 6 | 应用自身处置 | 应用 | 6 | 不适用依赖升级；按修复提交/内部补丁流程 | 按修复提交/内部补丁修复源码；回归相关导入/解析功能 | 6 组按源码/内部补丁流程关闭并留痕 |

执行顺序：Wave 1 → Wave 2（npm）→ Wave 3（pip）→ Wave 4（Maven/Gradle）→ Wave 5（composer）→ Wave 6（应用自身，不适用依赖升级）。

## 执行门禁（每组通用）

| 步骤 | 名称 | 动作 | 通过标准 |
| --- | --- | --- | --- |
| 0 | 范围确认 | 确认待升级系统/资产与对应工单 | 资产编号、系统、环境明确 |
| 1 | 采集当前版本 | 从 SBOM / lockfile / pip list 等采集真实当前版本 | 当前版本非空且可追溯到真实制品 |
| 2 | 受影响判定 | 对照目标版本；当前版本 ≥ 目标则记录并关闭，不再升级 | 判定为受影响（或待确认已补齐） |
| 3 | 备份与分支 | 打 tag / 备份旧镜像与锁文件，准备回滚 | 可一键回退 |
| 4 | 执行升级 | 按“升级动作”升级到目标版本（不追最新版） | 目标包版本达到目标分支 |
| 5 | 升级后 SBOM 校验 | verify_upgrade.py 或消费方校验器验证 after SBOM | after 组件版本 ≥ 目标分支（同 major/minor 优先） |
| 6 | 回归测试 | 跑单测/集成/安全用例 | 全部通过 |
| 7 | 回填与关闭 | 更新本工作簿与 tracker，记录日期/证据 | 状态=已回填，证据齐全 |
| R | 回滚 | 升级或验证失败时回退旧版本/镜像/锁文件并记录 | 恢复原版本并标记阻塞原因 |

- 关键原则：当前版本 ≥ 目标分支时记录证据并关闭，不做无效升级；低于目标才进入升级。
- 升级后必须用 `verify_upgrade.py`（90 组模板内）或消费方校验器核对 before/after SBOM，再跑单测/回归；未通过不得关闭。
- 升级不追“最新版”，只升到目标分支或最低安全版本；失败按回滚步骤恢复并标记阻塞。

## Wave 1 试点批清单（12 组，先执行）

| 序号 | 仓库 | CWE | 包名/组件 | 目标版本 | 升级动作 | 目标版本存在性 |
| ---: | --- | --- | --- | --- | --- | --- |
| 2 | apache/camel | CWE-502 | `org.apache.camel:camel-core` | 4.14.6 | 在 dependencyManagement 中将 org.apache.camel:camel-core 升级到 4.14.6；mvn test | 存在 |
| 7 | alanshaw/markdown-pdf | CWE-94 | `markdown-pdf` | 9.0.0 | npm install markdown-pdf@9.0.0；更新 lockfile；npm test | 存在 |
| 8 | apache/airflow | CWE-94 | `apache-airflow` | 2.9.3 | pip install "apache-airflow>=2.9.3"；更新锁文件；pytest | 存在 |
| 9 | apache/camel | CWE-611 | `org.apache.camel:camel-core` | 4.22.0 | 在 dependencyManagement 中将 org.apache.camel:camel-core 升级到 4.22.0；mvn test | 存在 |
| 10 | apache/commons-text | CWE-94 | `org.apache.commons:commons-text` | 1.10.0 | 在 dependencyManagement 中将 org.apache.commons:commons-text 升级到 1.10.0；mvn test | 存在 |
| 11 | apache/dolphinscheduler | CWE-94 | `org.apache.dolphinscheduler:dolphinscheduler-api` | 3.2.1 | 在 dependencyManagement 中将 org.apache.dolphinscheduler:dolphinscheduler-api 升级到 3.2.1；mvn test | 存在 |
| 12 | apache/dubbo | CWE-502 | `org.apache.dubbo:dubbo` | 2.7.13 | 在 dependencyManagement 中将 org.apache.dubbo:dubbo 升级到 2.7.13；mvn test | 存在 |
| 13 | apache/logging-log4j2 | CWE-502 | `org.apache.logging.log4j:log4j-core` | 2.8.2 | 在 dependencyManagement 中将 org.apache.logging.log4j:log4j-core 升级到 2.8.2；mvn test | 存在 |
| 14 | apache/lucene-solr | CWE-611 | `org.apache.solr:solr-core` | 4.1.0 | 在 dependencyManagement 中将 org.apache.solr:solr-core 升级到 4.1.0；mvn test | 存在 |
| 15 | apache/pinot | CWE-94 | `org.apache.pinot:pinot-broker` | 0.11.0 | 在 dependencyManagement 中将 org.apache.pinot:pinot-broker 升级到 0.11.0；mvn test | 存在 |
| 16 | apache/superset | CWE-89 | `apache-superset` | 2.1.2 | pip install "apache-superset>=2.1.2"；更新锁文件；pytest | 存在 |
| 115 | strapi/strapi | CWE-89 | `strapi` | 3.0.0 | npm install strapi@3.0.0；更新 lockfile；npm test | 存在 |

## 后续批次

- Wave 2（npm 依赖批，43 组）：Wave 1 退出；Node/npm 与 lockfile 可用；动作：npm install <pkg>@<target>；更新 lockfile；npm test；SBOM 对比；退出：43 组升级完成，lockfile 与前后 SBOM 校验通过。
- Wave 3（Python 依赖批，19 组）：Wave 2 退出；可为每个系统创建隔离 venv；动作：pip install 目标版本；更新锁文件；pytest；SBOM 对比；退出：19 组升级完成，锁文件与前后 SBOM 校验通过。
- Wave 4（JVM 依赖批，49 组）：Wave 3 退出；JDK + Maven/Gradle 构建环境可用；动作：在 dependencyManagement/BOM 升到目标版本；mvn/gradle test；SBOM 对比；退出：49 组升级完成，依赖树与前后 SBOM 校验通过。
- Wave 5（PHP 依赖批，3 组）：Wave 4 退出；PHP + Composer 环境可用；动作：composer require 目标版本；更新 composer.lock；phpunit；SBOM 对比；退出：3 组升级完成，composer.lock 与前后 SBOM 校验通过。
- Wave 6（应用自身，6 组）：binary-husky/gpt_academic、facebook/buck、kovidgoyal/calibre、RS485/LogisticsPipes、triplea-game/triplea、zmister2016/mrdoc；不走依赖升级，按修复提交/内部补丁处置。

## 接下来 3 步

1. 打开 `upgrade_plan_waves.xlsx`，对 Wave 1 的 12 组按门禁 0–2 采集当前版本并判定是否受影响（不伪造版本）。
2. 对确认受影响的组执行升级与 before/after SBOM 校验，回填“升级后版本/验证结果/执行日期”，再按需推进 Wave 2。
3. 每组完成后同步 `upstream_merge_tracker.xlsx` 与交付状态；无真实环境/版本的组保持“待开始/阻塞”，不得标记已验证。

## 边界

- 本计划只做编排、口径与跟踪模板，不代表任何一组已升级或已修复。
- Wave 2–5 的包坐标与目标版本沿用升级工单数据（未经逐组存在性复核，升级前先验证）。
- 6 个应用自身不适用依赖升级；其目标版本/升级动作列仅保留原始工单信息供内部补丁流程参考。
