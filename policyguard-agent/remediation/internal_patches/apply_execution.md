# 28 个内部补丁：实际应用尝试记录

日期：2026-12-10

## 已完成

- 28/28 补丁已下载。
- 28/28 通过 `git apply --check`，可干净应用到修复提交父版本。
- 计划中状态为“可应用”，owner 已填。

## 实际 apply 批量尝试

- 尝试在临时 worktree 逐个检出父提交并 `git apply`，同时做 Python/JS 语法检查。
- 该批量任务因完整仓库拉取/网络耗时失败（进程超时/exit 127），**没有把任何补丁写成“已应用”**。
- 这不影响“可应用”结论，但实际应用需在内部 fork 或有完整构建环境的主机执行。

## 在 fork 中执行

1. `git clone <internal-fork>`，切到对应版本的 security 分支。
2. `git apply --check patches/<repo>/<sha8>.patch`。
3. `git apply <patch>`。
4. 跑该仓库单测/构建/恶意输入回归；生成 SBOM。
5. 内部发布并回填 tracker 的补丁应用校验/发布记录。

> 当前未执行任何上游/内部发布；状态仍保持“可应用”，不是“已修复”。

## 2026-12-11 父快照复验与发布包

- 只下载补丁涉及的父提交文件，构造最小父快照；28/28 通过 `git apply --check` 与 `git apply`。
- 36 个 Python/JS/PHP 文件做语法检查，0 警告；Java 等无本地编译器，未编译。
- 4 个 merge commit 补丁改用补丁来源提交的父节点作为 base。
- 逐仓库发布包、索引与推送脚本见 `fork_release/README.md`。
- 发布脚本已在临时 bare 仓库端到端验证分支与 tag；真实 fork 推送仍为 0。