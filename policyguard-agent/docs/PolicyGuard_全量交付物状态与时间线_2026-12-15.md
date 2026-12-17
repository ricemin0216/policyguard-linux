# PolicyGuard 全量交付物状态与时间线

截至 2026-12-15 · 提交 f0c5fc2 · 87 commits

## 执行摘要

离线分析、修复编排、参考 SBOM、CI 门禁和 Windows 运行态已基本完成；主要缺口是真实生产 SBOM、fork 地址/凭据、消费方清单和管理员任务注册。

## 状态总览

| 模块 | 状态 | 数字/证据 |
| --- | --- | --- |
| 数据集与跑批 | 完成 | 2250 行、628 支持 CWE、505 执行 0 失败 |
| 路由分诊 | 完成 | 8 测试路由 / 0 待确认 / 487 N/A |
| 静态审查 | 完成 | 495：严重 170 / 高 161 / 中 147 / 低 17 |
| 上游跟踪 | 完成 | 453 组已确认 |
| 升级工单 | 完成分派 | 132 组：126 包名 / 6 应用 |
| 132 升级计划 | Wave1+Wave2 制品试点 | Wave 1 12/12 + Wave 2 npm 43/43 制品级通过；1 条映射警告；真实应用升级 0 |
| 内部补丁 | 4 Wave+PR28+gate 28/28 | 28/28 可应用；fork 28/28；Wave1-4 28/28 分支+tag 已推送/verify 28/28；fork 内 PR 28/28；3 个补丁回归已修正 backport 并重跑通过；wso2 改用 javac 编译门禁后通过；release gate CI 28/28 通过（受限口径见报告） |
| 资产盘点 | 分类完成 | 116：90 采集 / 23 内部补丁 / 3 应用 |
| 参考 SBOM | 完成 | 90/90；77 可能已修复 / 12 受影响 / 1 待确认 |
| 生产 SBOM 门禁 | 已配置 | production-gate；真实提交 0/90 |
| 消费方依赖收集 | 采集器+本地自扫 | 132 包；本机 dev 2 资产 / 441 组件 / 3 匹配（均可能已修复）；生产提交 0 |
| Windows 运行态 | 运行中 | 29012/6488；27080/8443；401/404 |
| 任务计划 | 已注册 | PolicyGuardAgent；Lenovo / Interactive / Limited；登录延迟 30s；冷启动 RunNow 结果 0 |
| CI/测试 | 全绿 | 3 jobs；109 测试；CI #47 已通过 |
| Agent 稳定性 | 通过 | 48 并发压测；10 分钟 + 30 分钟失败注入 soak（4101 任务，0 非预期异常） |

## 时间线

| 日期 | 里程碑 | 产出 |
| --- | --- | --- |
| 2026-12-01 | 周报与数据口径 | 17 页 PPT + Word/Markdown 讲稿 |
| 2026-12-08 | 批量分析与审查 | 628 样本、495 静态审查、300 条结论审计 |
| 2026-12-10 | 修复编排与 Windows | 453 tracker、132 工单、28 补丁、Windows 8443 |
| 2026-12-11 | Agent 工程与 CI | 独立 agent、Git 初始化、CI workflow、批量入库 |
| 2026-12-13 | SBOM/协调/运行态收口 | 90/90 参考 SBOM、production gate、业务/消费方/fork/任务材料、服务恢复 |
| 2026-12-14 | Agent 稳定性加固 | 48 并发压测、10/30 分钟 soak；失败注入 251×503 + 83×reset 全部吸收；任务计划注册（Limited）并冷启动 RunNow=0；28 个 GitHub fork 创建完成（preflight 28/28）；消费方采集器+本机自扫 2 资产/3 匹配；132 升级分批计划（5+1 批）；Wave1 制品级试点 12/12；Wave2 npm 制品级试点 43/43；Wave1 14/14 分支+tag 推送/verify+14 fork PR；Wave2 7/7 分支+tag 推送/verify+7 fork PR；Wave3 6/6 分支+tag 推送/verify+6 fork PR（Vul4J base=VUL4J-24）；Wave4 1/1 推送/verify+1 fork PR（累计 28/28 分支+tag 推送/verify，PR 28/28）；Release gate CI 首轮 28/28（4 成功/24 失败）→ 逐仓调优重跑 24 成功/4 失败（node-df/access-policy/ipycache 补丁回归 + wso2 外部仓库 403）→ 3 个补丁回归修正 backport 并重跑通过 → wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁后通过，最终 28/28 通过 |

## 运行态

- PolicyGuard pid=29012，Gateway pid=6488，valid=True
- 27080/8443 LISTENING；401/404
- 最新已验证 CI #47 全绿；109 项测试
- Agent soak：30 分钟 / 339 轮 / 4101 任务 / 0 非预期异常；251×503 + 83×reset 全部吸收
- 任务计划：PolicyGuardAgent 已注册（Interactive/Limited，登录延迟 30s）；冷启动 RunNow 结果 0
- 87 commits / f0c5fc2 / 工作区干净

## 阻塞

| 阻塞 | 影响 | 下一步 |
| --- | --- | --- |
| 真实生产 SBOM 0/90 | 无法替换参考基线 | 业务提交 + production-gate |
| wso2 仅编译门禁；仓库恢复后需重跑原始 Maven 构建 | maven.wso2.org Cloudflare 403；已用 Maven Central 依赖 + 标准 Axis2/Axiom javac 编译 event-publisher.core 通过；内部发布未做 | WSO2 仓库恢复或内网 Nexus 可用后重跑原始 Maven 构建/测试（见 WSO2_RERUN_TODO.md）；其余 27 仓按口径推进内部发布与业务回归 |
| 生产消费方清单 0 | 132 工单无法排期 | 收集真实消费方 SBOM/清单并运行采集器 |
| 真实应用升级 0 | 漏洞未闭环 | 按 Wave 1 门禁在目标环境执行（制品级试点已 12/12） |
| 生产域名/TLS/ACL | 仅测试路由 | 上线前切换/审批 |

## 口径说明

日期来自 Git 提交、文件元数据和已交付报告；12-01/12-08 早于 Git 初始化，按文件日期整理。参考 SBOM 不代表生产部署版本。
