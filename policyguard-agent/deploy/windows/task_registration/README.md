# Windows 任务计划注册协调材料

- `Windows任务计划注册协调材料_2026-12-13.docx`：注册参数、管理员步骤、验收、回滚、通知模板、Checklist。
- `Windows任务计划注册协调材料_2026-12-13.md`：Markdown 版。
- `任务计划注册跟踪表.xlsx`：注册申请、Checklist、验证记录、回滚记录、参数说明。
- `task_registration_request_template.csv`：给 Windows 管理员/变更单的最小申请数据。
- `make_task_registration_package.py`：重新生成材料。

## 使用

1. 填 `task_registration_request_template.csv` 的申请人、服务负责人、变更单、维护窗口；
2. 把 docx + CSV 发给 Windows 管理员；
3. 管理员先 `install-task.ps1 -WhatIf`，再注册并 `verify-task.ps1`；
4. 按手册停止手动服务，触发任务，检查 27080/8443 和 401/404；
5. 把任务 XML、verify/status 输出和 task.log 回填跟踪表；
6. 如需回滚，执行 `uninstall-task.ps1 -StopServices`。

不要将 token 写入任务参数、XML、邮件或工单。
