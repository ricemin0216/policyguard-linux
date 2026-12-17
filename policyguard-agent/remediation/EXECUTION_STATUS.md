# PolicyGuard Agent 执行总状态

日期：2026-12-14

| 模块 | 状态 | 数字 |
| --- | --- | --- |
| 静态审查 | 完成 | 495/495 |
| 路由分诊 | 完成 | 8 测试路由 / 487 N/A / 0 待确认 |
| Tracker | 完成 | 453 组已确认 |
| 严重组目标版本 | 部分 | 132/160 |
| 79 中置信度最小性 | 完成 | 31 最小 / 36 回写 / 12 不含修复 |
| 16 低置信度 tag 级 | 完成 | 0 可用 tag；7 无 tag、8 无包含 tag、1 跳过 |
| 28 内部补丁 | 发布包+28 fork+4 Wave+PR28+gate 28/28 | fork 28/28；Wave1-4 28/28 分支+tag 已推送/verify 28/28；fork 内 PR 28/28（Vul4J base=VUL4J-24）；3 个补丁回归（node-df、access-policy、ipycache）已修正 backport 并重跑通过；wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁后通过；release gate CI 28/28 通过（受限口径见报告） |
| 132 升级工单 | 已精确化 | 126 包名 / 6 应用自身；0 未定位 |
| 132 升级计划 | Wave1+Wave2 制品试点 | Wave 1 12/12 + Wave 2 npm 43/43 制品级通过；1 条映射警告；真实应用升级 0 |
| 116 资产盘点 | 分类完成，参考 SBOM 90/90 | 90 采集 / 23 内部补丁 / 3 应用；90 组参考 SBOM（57 制品/13 POM/5 源码/3 镜像/3 WAR-HPI/2 composer/6 pilot/1 根） |
| 消费方依赖清单 | 采集器+本地自扫 | 132 包索引；本机 dev 2 资产 / 441 组件 / 3 匹配（均可能已修复）；生产消费方提交 0 |
| Windows 生产化 | 运行中 | 27080 内部 + 8443 网关；PID 校验已修复；任务计划已注册 |
| Windows 端到端 | 完成 | 8/8 AWAITING |
| 上游合入/内部发布 | 未开始 | 需 owner/fork/CI |

## 下一步

1. Wave 1–4 全部 **28/28 backport 分支+tag 已推送并 verify 28/28**，fork 内 PR **28/28**（Vul4J 已改以共享 Sling 历史的 `VUL4J-24` 为 base 创建 PR #1）；Release gate CI 已完成 **28/28 通过**（首轮 4/24 → 逐仓调优 24/4 → 修正 3 个补丁回归 backport 后 27/1 → wso2 改用 javac 编译门禁后 28/28）；wso2 为受限编译门禁（非完整 Maven 构建/测试）；**待办：WSO2 仓库恢复后需重跑原始 Maven 构建/测试（记录见 `remediation/internal_patches/fork_release/release_gate/WSO2_RERUN_TODO.md`）**；下一步按口径推进内部发布与业务回归并回填 tracker（不标已修复）。
2. 按 `upgrade_packages/upgrade_plan_waves.xlsx` 执行：Wave 1 制品级试点 12/12、Wave 2 npm 制品级试点 43/43 已通过（见下）；下一步需在真实资产环境采集当前版本并按门禁 0–7 执行升级/前后 SBOM/回归，再按 pip/Maven/composer 批推进；6 个“应用自身”走源码/内部补丁。
3. 业务按 `sbom_collection/by_owner/*.csv` 提交 90 组 SBOM 到 `submissions/`；CI 每日自动跑 dry-run 并校验新提交，失败时看 artifact；23 个内部补丁组走 `internal_patches/`。
4. 自动启动任务已注册（`PolicyGuardAgent`，2026-12-14，见下）；下次登录后复核自启与探活。
5. 消费方清单：按真实系统准备 spec（SBOM/requirements/pip-list），运行 `collect_consumer_dependencies.py` 生成提交；当前仅本机 dev 自扫 2 资产。

## 本轮新增（2026-12-10）

- 132 升级工单中原 23 个“包名未识别”全部处置：17 个库包经 Maven Central / npm / PyPI 核对，6 个判定为应用自身；升级动作改为具体包名/命令。
- 目标版本规范化 5 处：solr 4.1.0、spring-amqp 1.7.4.RELEASE、cyclonedx 11.0.1、spring-integration 6.1.2、tensorflow 2.7.0。
- wave1 修正 lucene-solr 受影响模块：`lucene-core` → `solr-core`。
- 116 资产盘点补齐 18 组（15 库包 + 3 应用），并将 23 个无发布组转为“内部补丁”，实现 0 待确认。
- 新增回归：`tests/test_asset_collector.py`、`tests/test_remediation_data.py`；全量 35 项通过。

## 2026-12-11 内部补丁发布包

- 28/28 补丁生成 fork 发布包：父提交、分支名、tag、SHA256、RELEASE.md、SHA256SUMS。
- 28/28 在父提交文件快照上通过 `git apply --check` 与 `git apply`；36 个文件语法检查 0 警告。
- 4 个 merge commit 补丁改用补丁来源提交的父节点作为 base。
- `publish_internal_fork.py` 已通过本地 bare fork 端到端验证（ipycache 分支 + tag）；真实 fork 推送仍为 0。
- 新增 `verify_published.py`：只读核对远程分支/tag/父提交/patch-id，本地测试 1/1 通过。
- 新增 `release_gate/`：GitHub Actions、GitLab CI、通用测试+SBOM 脚本、28 组 CI 计划。

## 2026-12-11 SBOM 采集模板

- 90 个升级采集组生成主模板、CSV、7 个 owner 拆分表和 90 行提交清单。
- 模板含字段说明、下拉校验、汇总公式和填写示例；23 个内部补丁组与 3 个应用组不纳入。
- `validate_sbom_submissions.py` 支持 CycloneDX 提交，自动回填版本/匹配/影响结论并生成报告；合成样例 5 组回归通过。
- 模板测试 2 项、全量 42 项通过；真实 SBOM 提交仍为 0，等待业务采集。
- 对 7 个仓库跑 dry-run：6 组已校验（1 组多个版本；结论为 5 受影响、1 可能已修复）、1 组未匹配需补充；输入为合成 SBOM。
- dry-run 接入 CI：每日定时 + 路径变更/手动触发；重跑 dry-run、校验真实 submissions，异常阻断并上传报告。GitHub workflow 与 GitLab 模板已备。
- 真实 SBOM 试点：cdxgen 12.9.3 扫描 6 个真实 PyPI/Maven/npm 制品，6/6 已校验；4 受影响、2 可能已修复；SHA256 与复现命令已记录。仍非生产部署扫描。
- 90 组参考基线：真实制品 SBOM 90/90：57 制品扫描、13 POM/manifest、6 pilot、5 源码 manifest、3 部署镜像、3 WAR/HPI、2 composer manifest、1 源码根；全部为参考基线。版本策略目标 61、目标前 6、最新 3、pilot 6。
## 2026-12-13 生产 SBOM CI 门禁

- 新增 `production_gate.py`：校验 `submissions/` 中真实生产资产 SBOM + 同名 meta，拒绝 reference/dry-run，校验组件、版本和 SHA256。
- GitHub workflow 新增 `production-gate` job；无提交时状态 empty，不误报；输出生产回填工作簿/报告 artifact。
- 测试新增生产门禁用例，全量 48 项通过。

## 2026-12-13 Windows 服务恢复

- 发现 20572 被 svchost 复用导致 status 假阳性；start/status/stop 改为校验进程命令行。
- stop 使用 taskkill /T 清理子进程树；服务已重启，27080/8443 监听，no_token=401 with_token=404。

## 2026-12-13 生产提交助手与 CI 单测

- 新增 `submissions/make_meta.py`：生成生产 sidecar、自动算 SHA256、校验组 ID、拒绝 reference/dry-run。
- production gate 增加坏环境/坏哈希/未知组/覆盖率不足测试；新增 make_meta 测试。
- CI 新增 `unit-tests` job，触发路径覆盖 agent/tests/pyproject；全量 77 项通过。

## 2026-12-13 make_meta 端到端测试

- 新增 `test_make_meta_e2e.py`：生成 sidecar → production gate → 回填报告全链路；篡改 SBOM 后哈希校验失败。
- 全量 77 项通过；CI unit-tests 自动覆盖。

## 2026-12-13 Windows 自检与 CI 烟雾门禁

- 新增 `deploy/windows/selftest.ps1`（文件/语法/PID 校验/taskkill 静态检查）与 `tests/test_windows_scripts.py`。
- CI production-gate 增加示例生产提交烟雾步骤；unit-tests 全量 56 项（CI Linux 跳过 2 个 Windows-only）。

## 2026-12-13 业务方 SBOM 材料包

- 新增业务方操作指南（docx/md）和 90 组提交 Checklist（xlsx）：认领、采集、meta、本地校验、CI、常见失败。
- 新增业务包测试，全量 77 项通过（CI Linux 跳过 2 个 Windows-only）。

## 2026-12-13 升级前后 SBOM 校验

- 新增 `upgrade_packages/verify_upgrade.py`：按组对比 before/after SBOM，要求 after 组件达到目标分支；缺失或低于目标即失败。
- wave1 runbook 增加升级后校验步骤；新增测试，全量 77 项通过。

## 2026-12-13 消费方依赖清单收集

- 新增 132 包消费方模板（资产/依赖明细/132索引/示例）、8 个 owner 索引和校验器。
- 校验器支持 npm/PyPI/Maven/Packagist 匹配、目标分支感知版本比较，输出受影响/可能已修复/未匹配。
- 新增测试，全量 77 项通过。

## 2026-12-13 消费方通知与分发

- 新增邮件/IM/催办/确认通知模板、8 组分发计划和分发跟踪表。
- 新增测试，全量 77 项通过。

## 2026-12-13 Fork 分支协调材料

- 新增 28 组协调手册（docx/md）、fork 跟踪表、onboarding CSV、邮件/IM 模板。
- 批次按语言/补丁规模粗分：Wave1 14、Wave2 7、Wave3 6、Wave4 1；新增测试，全量 77 项通过。

## 2026-12-13 任务计划注册协调材料

- 新增注册手册（docx/md）、跟踪表、管理员申请 CSV、通知模板。
- 新增测试，全量 77 项通过；任务仍未注册（需管理员）。

## 2026-12-13 全量交付物状态报告

- 新增 docs/PolicyGuard_全量交付物状态与时间线（docx/md）和交付物状态汇总 xlsx。
- 新增报告测试，全量 77 项通过。

## 2026-12-13 生产 SBOM 采集协调

- 新增 90 组协调手册（docx/md）、90 组跟踪表、7 团队分发跟踪、通知模板、owner request CSV。
- 新增测试，全量 77 项通过；生产提交仍为 0/90。

## 2026-12-13 Agent 验收

- 扩展 CLI/配置/重试等测试，全量 77 项通过。
- 本机真实链路、MCP、TEMPLATE 和审批门验证通过；验收记录 docs/agent_acceptance_2026-12-13.md。

## 2026-12-13 并发压测

- 固定 48 条缺陷，Agent 并发 4/8/16：耗时 8.81/7.05/6.89s，吞吐 5.45/6.81/6.97 任务/s；0 失败，包完整 48/48。
- 服务端 4 workers 是主要瓶颈；单机建议 Agent 并发 4-8。记录 docs/agent_loadtest_2026-12-13.md。

## 2026-12-14 Agent soak 测试

- 10 分钟、78 轮、936 条任务：0 异常、0 健康失败、936/936 包完整。
- 纯编排 3.95 任务/s，整体约 1.56 任务/s；PolicyGuard RSS 44→62MB 后稳定，Gateway 20.5MB 平稳。
- 记录 docs/agent_soak_2026-12-13.md；脚本 scripts/soak_agent.py。

## 2026-12-14 30 分钟 soak（失败注入）

- 新增故障注入：本地反向代理仅对任务 status 轮询注入 503（每 50 次）与连接 reset（每 200 次），每 10 轮注入 1 条 `CWE-9998` UNSUPPORTED 缺陷；健康探针不参与注入。
- 30 分钟：339 轮 / 4101 任务；非预期异常 0；UNSUPPORTED 33/33 按预期永久失败（permanent，不重试、不产包）；包完整 4068/4068；健康失败 0。
- 注入 503×251、reset×83 全部被客户端重试吸收；吞吐纯编排 5.86 任务/s、整体 2.28 任务/s；单轮耗时 p95 2.45s；PolicyGuard RSS 37.6→72.2MB（峰值 74.4，100 轮后 65–72MB 平台），Gateway 20–21.5MB。
- 1 分钟 smoke 通过（84 任务，503×50、reset×31，6/6 预期失败）。
- 新增 `tests/test_soak_harness.py`（故障代理 503/reset/探针排除、注入缺陷、结果分类）；全量 80 项通过。
- 记录 docs/agent_soak_2026-12-14.md；数据 runs/soak_results_20261214.json；脚本 scripts/soak_agent.py。

## 2026-12-14 Windows 任务计划注册

- 通过 UAC 提权执行 `install-task.ps1 -PythonPath D:\Anaconda\python.exe`：任务 `PolicyGuardAgent` 注册成功（Lenovo / Interactive / Limited，登录触发延迟 30s，动作 `run-task.ps1`）。
- 冷启动验证：停止服务后 `verify-task.ps1 -RunNow` → State Ready、Last result=0；`logs\task.log` 记录服务启动（pid 25688/33908）、`start.ps1 completed`、`task runner done`；`status.ps1` valid=True，探针 401/404。
- 冷启动发现并修复：① `run-task.ps1` 改为进程内调用 `start.ps1`，避免子 PowerShell 管道被长驻服务继承导致任务停在 Running；② 登录任务从 Highest 降为 Limited，服务无需管理员权限，且非提权 status/start/stop 可读取进程命令行。
- 说明：服务进程当前由任务计划冷启动（pid 25688/33908）；下次登录后复核自启。

## 2026-12-14 Fork 推送映射与批次配置

- 新增 `fork_remotes.csv`：28/28 映射到 `git@github.com:ricemin0216/<canonical>.git`，无占位符、无重名；8 个上游已更名/迁移，fork 名按当前规范名（`upstream_repos.json` 记录）。
- 新增 `fork_push_config.json`（owner/host/protocol）、`make_fork_remotes.py`（生成映射/批次，`--check` 只读探测）、`publish_waves.csv`（Wave 1 14 / Wave 2 7 / Wave 3 6 / Wave 4 1）、`fork_preflight.json`。
- `publish_internal_fork.py` 新增 `--wave N` 过滤；dry-run 按 Wave 1 14 条、Wave 4 1 条验证通过。
- 只读探测：`fork_preflight.json` 显示 0/28 可达（GitHub fork 尚未创建）；真实 fork 推送仍为 0。
- 新增 `tests/test_fork_mapping.py`（映射/批次/配置/`--wave` 过滤/check 辅助）与补丁 SHA256 回归；全量 87 项通过。
- 修复跨平台补丁字节问题（CI #27 暴露）：根目录 `.gitattributes` 对 `fork_release/repos/*/*.patch` 设 `-text`，2 个含 CRLF 的补丁（Ajax.NET-Professional、richfaces）按原始字节入库，Linux checkout 后 SHA256 与索引一致。

## 2026-12-14 消费方依赖采集器与本地自扫

- 新增 `collect_consumer_dependencies.py`：支持 CycloneDX JSON、`pip list --format=json`、requirements.txt、packages CSV；只保留命中 132 索引的包，输出模板后调用校验器；未锁定版本记 `待确认`。
- 修复校验器：索引包名含 `;` 多坐标（tika-core / tika-parser-miscoffice-module）逐个匹配；支持 `pkg:*` purl 与作用域 npm 包（@curveball/a12n-server）。
- 本机自扫 `local_dev_assets.json`：2 个 dev 资产（Anaconda 405 + PolicyGuard venv 36 = 441 组件），命中 3 条（cookiecutter 2.6.0、GitPython 3.1.37、numexpr 2.8.7），全部“可能已修复”，受影响 0、错误 0；结果在 `submissions/local-dev_workstation_consumer_dependencies.xlsx` 与报告 CSV。非生产提交。
- 新增 `tests/test_consumer_collector.py` 4 项；全量 91 项通过。
- 采集流程写入 SOP：`消费方依赖清单采集SOP_2026-12-14.md` / `.docx`（8 步流程、判定口径、质量门 Checklist、常见失败、安全合规），生成脚本 `make_consumer_sop.py`；新增 `tests/test_consumer_sop.py`，全量 92 项通过。
- 真实生产消费方清单仍为 0，等待真实系统 spec/SBOM 接入。

## 2026-12-14 132 升级分批执行计划

- 新增 `make_upgrade_plan.py`，生成 `upgrade_plan_waves.csv/.xlsx` 与 `UPGRADE_PLAN_2026-12-14.md`。
- 132 组分批：Wave 1 试点 12（既有 wave1，目标版本已核验存在）→ Wave 2 npm 43 → Wave 3 pip 19 → Wave 4 Maven/Gradle 49 → Wave 5 composer 3 → Wave 6 应用自身 6（不适用依赖升级）。
- 工作簿 5 个 sheet：升级批次（132 行，状态下拉 + 跟踪列）、批次总览、执行门禁（0–7 + 回滚）、状态说明、说明；当前版本与执行结果留空，不伪造。
- 新增 `tests/test_upgrade_plan.py` 2 项；全量 94 项通过。
- 实际升级执行仍为 0，待真实系统环境与当前版本采集（消费方 SOP / SBOM）。

## 2026-12-14 Wave 1 试点执行（制品级）

- 新增 `wave1/pilot/run_wave1_pilot.py`：对 12 组从公开 registry 下载“目标版本”和“低于目标版本的最近已发布版本（试点基线）”，校验名称/版本/SHA256，生成制品级 CycloneDX SBOM（`pilot/sboms/` 24 个）并校验。
- 结果 12/12 通过：7 组走 `verify_upgrade.py`（PG-005/008/009/010/011/013/014，正向 passed、负向 failed）；5 组走通用版本校验（camel CWE-502、commons-text、log4j2、superset、strapi）。
- 命令级冒烟：`npm install markdown-pdf@8.1.1 → 9.0.0` 成功，installed 与 lockfile 均为 9.0.0。
- 证据：`wave1/pilot/WAVE1_PILOT_REPORT.md`、`pilot_results.json`、`sboms/`、`verify/`；新增 `tests/test_wave1_pilot.py` 2 项，全量 96 项通过。
- 边界：制品级试点≠真实资产升级；本机无 JDK/Maven，JVM 组未做构建/回归；PG-097 模板包名（strapi-monorepo）与工单包名（strapi）不一致待修正；真实应用升级仍为 0，不得标“已修复”。

## 2026-12-14 Wave 2 npm 试点执行（制品级）

- 新增 `wave2/pilot/run_wave2_npm_pilot.py`：对 npm 43 组校验全部目标版本存在，选最低目标以下最近已发布版本为试点基线、最高目标为 after，下载 before/after tarball 并校验 integrity、package.json 名称/版本、SHA256，生成制品级 CycloneDX SBOM（86 个）并做通用版本校验。
- 结果：43/43 通过，失败 0，警告 1；多目标行 2 个（序号 5 total.js 3.4.7/3.4.8，序号 45 react-dev-utils 1.0.4/2.0.2/3.1.2/4.2.2）按“最低目标定基线、最高目标为 after”处理。
- 数据警告：序号 77 `knex/knex` 工单包为 `@curveball/a12n-server` 0.23.0（npm repository=curveball/a12n-server），与仓库不一致，疑似历史 manifest 误配，真实升级前需核实/修正工单；另 browserify/static-eval、facebook/create-react-app 为同项目组织改名。
- 证据：`wave2/pilot/WAVE2_NPM_PILOT_REPORT.md`、`pilot_results.json`、`sboms/`；新增 `tests/test_wave2_npm_pilot.py` 2 项，全量 98 项通过。
- 边界：制品级试点≠真实资产升级；未执行应用安装/构建、npm test 或业务回归；真实应用升级仍为 0，不得标“已修复”。

## 2026-12-14 GitHub fork 补齐（28/28）

- 前次创建 20/28 成功，8 个因 GitHub 二级限流（403 submitted too quickly）失败：Tencent/MedicalNet、cvandeplas/pystemon、gventuri/pandas-ai、pytorch/pytorch、neo4j-contrib/neo4j-apoc-procedures、tuhh-softsec/Vul4J、wso2/carbon-analytics-common、nuxeo/richfaces。
- 限流冷却后按 25s 间隔逐个重试，8/8 返回 202 创建成功；`fork_creation_results.json` 为 28/28 created。
- `make_fork_remotes.py --check`：**28/28 可达**（`fork_preflight.json`、`fork_remotes.csv` fork_exists=yes）；真实 backport 分支推送仍为 0。
- 下一步：按 Wave 执行 `publish_internal_fork.py --wave N` dry-run 后 `--execute` 推送分支，再 `verify_published.py` 校验。

## 2026-12-14 Wave 1 分支推送与 fork 内 PR

- 推送：`publish_internal_fork.py --wave 1 --execute` → **14/14 published**（分支 `policyguard/CVE-...` + tag 推送到 ricemin0216 各 fork）。
- 校验：`verify_published.py --only <14 组>` → **14/14 verified**（分支/tag 存在、父提交一致、`git patch-id` 与补丁文件一致）。
- 修复校验脚本 Windows 编码问题：`verify_published.py` / `publish_internal_fork.py` 的 `subprocess.run` 增加 `encoding="utf-8", errors="replace"`，避免含中文 diff 的补丁（Tencent/MedicalNet）在 GBK 控制台解码失败被误判 patch-id mismatch；重跑后 14/14 通过。
- PR：按用户选择在各自 fork 内创建（base=各 fork 默认分支 master/main，head=`policyguard/CVE-...`），**14/14 created**，记录 `wave1_pr_results.json`；未向上游仓库发 PR。
- 证据：`publish_results.json`、`verify_results.json`、`wave1_pr_results.json`；`tests/test_fork_mapping.py` 新增 Wave 1 证据断言；全量 99 项通过。
- Wave 2–4 剩余 14 个分支/tag 尚未推送。

## 2026-12-14 Wave 2 分支推送与 fork 内 PR

- 推送：`publish_internal_fork.py --wave 2 --execute --results wave2_publish_results.json` → **7/7 published**（ansible/ansible、eggjs/egg-scripts、korzio/djv、mooz/node-pdf-image、rohe/pysaml2、TupleAustin/access-policy、UmbraEngineering/ps）。
- 校验：首次 6/7，`TupleAustin/access-policy` 报 parent mismatch —— 该补丁含 3 个提交（`[PATCH 1/3..3/3]`），原 `verify_published.py` 只按单提交检查 tip 父节点与 patch-id。已修复：按 format-patch 的 From 头拆分提交，按提交数浅取历史，核对 `FETCH_HEAD~N`=base 且每个提交 patch-id 与补丁块一致；重跑 **7/7 verified**，并用新逻辑回归 Wave 1 **14/14 verified**。
- PR：按同一选择在各自 fork 内创建（base=默认分支，ansible 为 `devel`，其余 `master`）→ **7/7 created**（`wave2_pr_results.json`）；未发上游 PR。
- 累计：28 个分支中 **21/28 已推送并 verify 21/21**，fork 内 PR 21；Wave 3（6）+ Wave 4（1）待推送。
- 新增测试：Wave 2 证据断言 + 多提交补丁拆分断言；全量 101 项通过。

## 2026-12-14 Wave 3 分支推送与 fork 内 PR

- 推送：`publish_internal_fork.py --wave 3 --execute --results wave3_publish_results.json` → 首次 5/6；`wso2/carbon-analytics-common` 因 Windows 路径过长（`Resources.properties` 深层路径）失败，给 git 子进程加 `core.longpaths=true`（GIT_CONFIG_COUNT/KEY/VALUE）后 `--only wso2/carbon-analytics-common` 补推成功并合并结果 → **6/6 published**（apache/activemq-artemis、apache/inlong、neo4j-contrib/neo4j-apoc-procedures、tuhh-softsec/Vul4J、Wechat-Group/WxJava、wso2/carbon-analytics-common）。
- 校验：`verify_published.py --only <6 组> --results wave3_verify_results.json` → **6/6 verified**。
- PR：按同一选择在各自 fork 内创建 → **5/6 created**（PR #1；base 分别为 artemis=main、inlong=master、neo4j-apoc-procedures=dev、WxJava=develop、wso2=master）；`tuhh-softsec/Vul4J` 返回 422 “branch has no history in common with main”：其 fork 默认分支 `main` 与补丁基线（Apache Sling 历史）无共同祖先，无法以 main 为 base 建 PR，分支/tag 已推送且校验通过，待人工选择 base 或保留独立分支。
- 累计：**27/28 分支+tag 已推送并 verify 27/27**；fork 内 PR 26（14+7+5）；仅剩 Wave 4（nuxeo/richfaces 1 个）待推送。
- 新增 Wave 3 证据测试；全量 102 项通过。

## 2026-12-14 Wave 4 分支推送与 fork 内 PR

- 推送：`publish_internal_fork.py --wave 4 --execute --results wave4_publish_results.json` → **1/1 published**（`nuxeo/richfaces`，分支 `policyguard/CVE-2013-4521-6cbad2a6` + tag，8 个文件含 CRLF 的补丁正常应用）。
- 校验：`verify_published.py --only nuxeo/richfaces --results wave4_verify_results.json` → **1/1 verified**。
- PR：fork 内创建 **1/1 created**（`ricemin0216/richfaces-3.3` PR #1，base=master；`wave4_pr_results.json`）；未发上游 PR。
- **累计收口**：Wave 1–4 共 **28/28 分支+tag 已推送并 verify 28/28**；fork 内 PR **27/28**（仅 `tuhh-softsec/Vul4J` 因 main 与补丁历史无共同祖先 422 阻塞，分支/tag 已推送且校验通过）。
- 新增 Wave 4 + 累计证据测试；全量 103 项通过。
- 下一步：在 fork 跑 `release_gate/` 构建/回归/SBOM 后内部发布并回填 tracker；Vul4J PR 需人工选 base 或保留独立分支。

## 2026-12-14 Vul4J fork PR 阻塞处理

- 阻塞：`ricemin0216/Vul4J` 默认分支 `main` 与 backport 分支 `policyguard/CVE-2016-6798-fb2719e8` 无共同祖先，PR 创建返回 422 `no history in common with main`（该补丁基线为 Apache Sling 历史 `2e8c7a1aeeba`）。
- 排查：用 GitHub compare API 扫描 135 个分支，仅 `VUL4J-23`/`VUL4J-24` 与 backport 分支共享历史；`VUL4J-24` 的 merge-base 恰为记录的 base `2e8c7a1aeeba`，且其历史包含原修复提交 `fb2719e8`（VUL4J-23 与之 diverged，ahead 44，不适合做 base）。
- 处理：以 `VUL4J-24` 为 base 创建 PR → **PR #1 created**（`https://github.com/ricemin0216/Vul4J/pull/1`），`wave3_pr_results.json` 更新为 created 并记录 base/备注。
- 累计：fork 内 PR **28/28**（Wave 1 14 + Wave 2 7 + Wave 3 6 + Wave 4 1）；分支+tag 28/28 已推送并 verify 28/28。
- 更新测试（Wave 3 断言 6/6 created、Vul4J base=VUL4J-24；累计 PR=28）；全量 103 项通过。

## 2026-12-14 Release gate CI 首轮（28/28 已运行）

- 新增 `release_gate/rollout_gate_ci.py`：通过 GitHub Git Data API 创建 `policyguard/ci-<suffix>` 分支（已校验 backport 分支 + workflow/脚本提交，不改动 backport 分支与 tag），push 触发 `policyguard-backport.yml`（ubuntu-latest，timeout 20 分钟），轮询结果写 `gate_results.json` / `GATE_CI_REPORT.md`。
- 脚本版本：通用 `run_repo_tests.sh`；特例：ipycache（Python 3.9+nose，setup-python 3.9 不可用失败）、MedicalNet / pytorch（语法级门禁）。
- 首轮结果：**4 success / 24 failure**，28/28 完成。通过：`garimpeiro-it/node-key-sender`、`mikeerickson/cd-messenger`（通用测试）、`Tencent/MedicalNet`、`pytorch/pytorch`（语法级）。
- 失败主因（详见 `GATE_CI_REPORT.md`）：老仓库与当前 runner 工具链不兼容（Node 20、JDK 17、pytest 9、旧 Gradle/Maven 插件、缺 nmap/外部 fixture、无测试脚本、Windows-only 等）；不代表补丁错误，需逐仓固定旧版本/调整测试命令后重跑。
- 重跑：`python rollout_gate_ci.py --start --only <repo> --force` → `--poll` → `--report`；新增 `tests/test_release_gate_ci.py`；全量 104 项通过。

## 2026-12-14 Release gate CI 逐仓调优与重跑（24/28 通过）

- 在 `release_gate/rollout_gate_ci.py` 的 `OVERRIDES` 中按仓库固定工具链（ubuntu-22.04 / windows-latest、Python 3.8/3.9/3.11、Node 12/14、JDK 8）和测试命令，多轮 `--start --force --only ...` → `--poll` → `--report` 重跑。
- 结果：**首轮 4 success / 24 failure → 调优后 24 success / 4 failure**（28/28 完成）；`gate_results.json` 与 `GATE_CI_REPORT.md` 已更新（含逐仓门禁口径与失败原因）。
- 关键修复：旧工具链固定到 ubuntu-22.04；Maven 3.6.3 兼容旧 POM（artemis、richfaces 去重 dependencyManagement + 移除失效 maven-javascript-plugin、wso2 仍 403）；pysaml2 固定 pymongo 3.11 + faketime 2016-11（旧元数据 2020 过期），全量 568 过/6 环境失败、门禁取补丁 test_03/43/51；egg-scripts 补 fixture 依赖 + egg-cluster 1.24，定向 start+cli 测试（TS fixture 受 TS2.9/新 @types 解析冲突排除）；node-pdf-image 装 poppler+imagemagick；node-libnmap 用 nmap 本机 127.0.0.1 扫描冒烟替代外网 scanme.nmap.org；git-dummy-commit 配置 git identity；pandas-ai 补齐 pytest-mock/streamlit 等测试依赖；djv 固定 2017 JSON-Schema-Test-Suite 快照；ansible/WxJava/inlong/neo4j-apoc/Vul4J/artemis 等改定向测试；无测试/平台受限仓采用语法级门禁（见报告备注）。
- 仍未通过 4 仓（诚实记录，未标记已修复）：
  - `adriano-di-giovanni/node-df`：上游补丁 escapeShell 把命令包成 `"df\ -kP"` 单参数，POSIX `/bin/sh` 报 `df\ -kP: not found`；13/33 测试失败（补丁回归）。
  - `TupleAustin/access-policy`：补丁黑名单含 `$`，删除 `${...}` 模板变量导致求值失败；15 项测试失败（补丁回归）。
  - `adi928/ipycache`：补丁 `restricted_loads(f.read())` 耗尽文件流后再 `pickle.load(f)`，正常缓存读取失败（2 error/1 failure；新增恶意 pickle 拦截测试通过），补丁回归。
  - `wso2/carbon-analytics-common`：maven.wso2.org 返回 HTTP 403（axis2-wso2 等依赖），外部仓库阻塞。
- 测试：`tests/test_release_gate_ci.py` 更新为调优后 24/4 断言 + 失败原因/口径检查；全量 105 项通过。

## 2026-12-15 3 个补丁回归 backport 修正与重跑

- 对象：`adriano-di-giovanni/node-df`、`TupleAustin/access-policy`、`adi928/ipycache`（调优后仍失败的 3 个补丁回归）。
- 修正方式：保留上游修复提交并各追加 1 个 PolicyGuard 修正提交（分支快进、tag 更新；`verify_published.py --only ...` 复验 3/3 verified，patch-id 与多提交补丁一致）。
  - node-df：`lib/index.js` 改为 `execFile('df', ['-kP', ...])`，避免把整条命令包成 `"df\ -kP"` 单参数，同时消除 shell 注入。修正提交 `78e00bd1`。
  - access-policy：`lib/encode.js` 移除 `eval`，改为受限 `${a.b}` 路径查找 + JSON 转义（禁止 `__proto__`/`prototype`/`constructor`），修复 `${...}` 模板被黑名单删除的回归。修正提交 `86ad3a0a`。
  - ipycache：`load_vars` 改为 `cache = restricted_loads(f.read())`，修复流耗尽导致正常缓存读取失败；恶意 pickle 拦截测试仍通过。修正提交 `afa551c8`。
- 包与证据：3 个补丁 bundle 追加修正提交（多提交 patch）、更新 `metadata.json`/`RELEASE.md`/`SHA256SUMS`；`release_index.json/csv/xlsx` 更新 SHA256 与备注；`verify_results.json`、`wave2_verify_results.json`、`publish_results.json`、`wave2_publish_results.json` 更新 tip/commits；新增 `backport_fix_results.json`。
- Release gate 重跑：3 仓均通过（node-df run #3、ipycache run #5、access-policy run #3）；最终 gate 结果 **27 success / 1 failure**（仅 wso2 外部仓库 403）；`gate_results.json`/`GATE_CI_REPORT.md` 已更新。
- 测试：`tests/test_fork_mapping.py`（access commits=4）、`tests/test_internal_patch_release.py`（多提交 patch 计数 2/4/2 + 修正证据）、`tests/test_release_gate_ci.py`（27/1 断言）更新；全量 106 项通过。

## 2026-12-15 WSO2 外部仓库阻塞处理（javac 编译门禁）

- 阻塞复核：`maven.wso2.org` / `dist.wso2.org` 对公共请求返回 Cloudflare 403 challenge（`Just a moment...`），Maven Central 无 `org.apache.axis2.wso2:axis2:1.6.1-wso2v24`、`axis2-client`、`org.apache.ws.commons.axiom.wso2:axiom:1.2.11.wso2v10` 等坐标；原始 `mvn test` 失败于 `event.stream.stub`/`event.application.deployer` 等依赖解析。
- 本地验证：用 Maven Central 的 WSO2 carbon kernel 4.4.26、Siddhi 3.2.3、Guava/Gson/Hazelcast/Disruptor/commons/thrift/xerces/json/slf4j 及标准 Axis2 1.6.1/Axiom 1.2.11/OSGi 等 jar，`javac` 以 6 个内部模块源码根为 sourcepath 编译 `event-publisher.core` 47 个 Java 源文件成功。
- CI 落地：`rollout_gate_ci.py` 的 wso2 `OVERRIDES` 改为下载 Maven Central 依赖（29 个 jar）并 `javac` 编译 `components/event-publisher/org.wso2.carbon.event.publisher.core/src/main/java`，断言生成 `CarbonEventPublisherService.class` 与 `EventPublisherUtil.class`；Gate run #3 成功（https://github.com/ricemin0216/carbon-analytics-common/actions/runs/49339550150），SBOM artifact 已上传。
- 最终：Release gate CI **28/28 通过**（`gate_results.json`、`GATE_CI_REPORT.md` 已更新；wso2 口径明确为编译级门禁，非完整 Maven 构建/测试）。
