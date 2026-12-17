# 修复执行包（495 条静态审查）

## 文件

- `remediation_plan_495.xlsx` — 495 条修复计划：风险、策略、验证方法、owner、SLA、工单号。
- `remediation_plan_495_owners.xlsx` — 已填建议负责团队、批次、SLA 截止日期。
- `remediation_tickets.csv` — 按“仓库 + CWE”聚合的 453 个工单建议。
- `upstream_merge_tracker.xlsx` — 453 组上游合入跟踪：修复提交、合入路径、目标版本、PR、状态；已按状态机播种为 453 组“已确认”，并附状态更新记录。
- `upstream_merge_playbook.md` — 依赖升级 / 上游 PR / 私密披露 / 内部补丁 的操作手册。
- `severe_version_fill.md` — 160 个严重组的受影响范围/目标修复版本填充说明。
- `release_tag_fill.md` — 99 个 tag 待核对组的 GitHub Release 回查结果。
- `minimal_tag_verification.md` — 79 个中置信度 tag 的最小修复版核对状态与脚本说明。
- `tag_level_fill.md` — 16 个低置信度组的 git tag 级包含性核对结果。
- `templates/` — PR、私密报告、Backport 模板。
- `wave1/` — 第一批 20 条严重样本工作包。
- `internal_patches/` — 28 个无可用 tag 组的内部补丁计划与原始 patch；`fork_release/` 为逐仓库可发布分支包与推送脚本。
- `upgrade_packages/` — 132 个已确认版本的升级工单；126 有包坐标、6 个应用自身，0 未定位；解析记录见 `package_resolution.md`。
- `upgrade_packages/upgrade_plan_waves.xlsx` — 132 组分批执行计划（Wave 1 试点 12 / npm 43 / pip 19 / Maven 49 / composer 3 / 应用自身 6），含执行门禁与跟踪列；说明见 `UPGRADE_PLAN_2026-12-14.md`。
- `asset_inventory/` — 116 组资产盘点：90 升级采集 / 23 内部补丁 / 3 应用不适用，0 待确认；`sbom_collection/` 提供 90 组 SBOM 模板、认领表和校验器。
- `upgrade_packages/wave1/` — 第一批 12 个升级组计划、runbook、目标版本验证。
- `fix_recipes.md` — 逐 CWE 修复配方与验证清单。

## 执行流程

1. **分派**：按 `remediation_plan_495.xlsx` 的“负责团队”列填 owner；严重 7 天、 高 30 天、中 90 天、低 下个版本。
2. **建单**：用 `remediation_tickets.csv` 按仓库+CWE 建工单，标题已生成。
3. **修复**：按 `fix_recipes.md` 改代码或升级依赖；每条保留文件:行、修复提交。
4. **验证**：按计划里的“验证方法”跑恶意输入用例；无路由样本不做 WAF 路由验证。
5. **关闭**：状态改为“已修复”，记录上游 PR/提交；无法修复的标“不适用/接受风险”并说明理由。

## 状态定义

- 未开始 / 进行中 / 待验证 / 已修复 / 不适用 / 接受风险。

## 重要边界

- 本工作区不直接修改 420 个第三方仓库；补丁必须由上游维护者提交。
- 静态审查未做动态复现，实际可利用性需结合宿主环境复核。
- 无路由样本的修复不依赖 PolicyGuard 路由绑定；运行时可达时再评估 RASP。

## 指标

- 按风险统计关闭率：严重、高、中、低。
- 平均修复时长（按 SLA）。
- 复现/验证通过率。
- 上游 PR 合入率。
