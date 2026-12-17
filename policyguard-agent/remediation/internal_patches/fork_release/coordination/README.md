# 内部 Fork 分支协调材料（28 组）

## 文件

- `内部Fork分支协调手册_2026-12-13.docx`：角色、输入、分支/tag 约定、发布流程、批次、协调节奏、通知模板、Checklist、28 仓库附录。
- `内部Fork分支协调手册_2026-12-13.md`：Markdown 版。
- `fork协调跟踪表_28组.xlsx`：28 组协调跟踪（fork URL、权限、CI、负责人、状态、校验/CI/发布结果）。
- `fork_onboarding_template.csv`：给 fork 管理员/仓库 owner 的最小信息收集表，28 行已预填仓库、CVE、分支、tag。
- `make_fork_coordination.py`：重新生成材料。

## 使用

1. 把 `fork_onboarding_template.csv` 发给 28 个仓库 owner / fork 管理员；
2. 收回 fork URL、访问方式、CI、发布负责人后，填入跟踪表；
3. 按 Wave 1-4 顺序推送，先 dry-run 再 `--execute`；
4. 推送后运行 `verify_published.py`，CI/回归通过后内部发布；
5. 回填跟踪表状态和内部版本。

## 注意

- 不要 force push、不覆盖已有分支/tag；
- fork URL 不要写 token；
- base 提交必须已在 fork 中；
- 未完成 CI/业务回归前不得标记“已修复”。
