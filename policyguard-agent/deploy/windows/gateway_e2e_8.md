# Windows 8443 网关：8 条测试路由批量验证

日期：2026-12-10

- 入口：`https://127.0.0.1:8443`（TLS + Bearer）
- 结果：8/8 `AWAITING_APPROVAL`，deployable=true

| 样本 | 路由 | 状态 | taskId |
| --- | --- | --- | --- |
| 03-132 | POST /k8s-namespace | AWAITING_APPROVAL | T913c0b6de8b144d19fb27da6d9e45709 |
| 11-084 | PUT /admin/realms/demo/users/1/execute-actions-email | AWAITING_APPROVAL | T0f9e85e888a941c1974c21d46536d31f |
| 03-113 | POST /admin/auth/reset-password | AWAITING_APPROVAL | Tc60aa9143bb9450180ae601cddb66e4d |
| 10-136 | GET / | AWAITING_APPROVAL | T8431d24900e04c2f950c438deccec995 |
| 11-146 | GET /sign-in | AWAITING_APPROVAL | T3365ccbb73f54094a31dcffc529fdd9f |
| 12-058 | * /ueditor | AWAITING_APPROVAL | T664a4a720dbd46e598fd05223cfb201b |
| 12-090 | PUT /api/files/example | AWAITING_APPROVAL | T187690c1974a44468485aa28622ae675 |
| 11-098 | GET /uaa/Groups | AWAITING_APPROVAL | Td638028f90d34291a827e3707fcf382c |

包目录：`runs_win_gateway/<样本>/packages/<样本>/`

> 证明 Windows 生产入口的上传、建单、轮询、取包批量链路可用；不代表生产路由/拦截效果已验证。