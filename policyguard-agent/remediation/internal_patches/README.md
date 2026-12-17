# 内部补丁包（28 个无可用 tag 的严重组）

> 应用校验：28/28 补丁可干净应用到修复提交父版本（`git apply --check`）。详见 apply_verification.md。

## 内容

- `internal_patch_plan.xlsx`：28 组计划，含样本、修复提交、补丁文件、状态。
- `patches/<owner__repo>/<sha8>.patch`：从 GitHub 修复提交下载的原始 patch。

## 应用流程

1. 在内部 fork 建分支：`security/<cwe>-<short>`。
2. 确认当前使用版本与 patch 的父提交/base 一致；不一致先评估冲突。
3. `git apply --check <patch>`，再 `git apply <patch>`。
4. 跑单测 + 恶意输入回归；生成 SBOM。
5. 内部发布并记录版本；跟踪上游 tag/PR，后续切回官方版本。
6. 这些组没有可用发布 tag，**不要**用 WAF 路由或“升级到某 tag”掩盖问题。

补丁来自上游修复提交，仍需代码 owner 审核，不代表已修复。

- 实际 apply 批量尝试记录：apply_execution.md（可应用已验证；实际应用需完整仓库/构建环境）。
- 资产盘点中的 23 个无发布组已统一标为 `内部补丁`，见 `../asset_inventory/internal_patch_classification.md`；其余 5 组不在 116 组资产清单内。
- fork 发布包：`fork_release/README.md`。28/28 已生成逐仓库分支包并通过父快照应用；发布脚本已用临时 bare 仓库端到端验证。真实 fork 推送 0，等待 fork 地址与凭据。

- fork 协调材料：`fork_release/coordination/`（28 组跟踪表、手册、onboarding 模板）。
