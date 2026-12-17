# Agent 真实 targetBaseUrl 审批门 E2E 验证

日期：2026-12-13  
项目：`pg-03-132`  
入口：`https://127.0.0.1:8443`（TLS 网关）  
targetBaseUrl：`https://demo.internal`（既定测试域名，不是公网生产地址）  
路由：`POST /k8s-namespace`  
缺陷：`dolphinscheduler-api/.../K8sNamespaceController.java:123`（CWE-94）

## 执行

```text
pg-agent run --project-id pg-03-132 \
  --source batch628/sources/03-132.zip \
  --defects batch628/defects/03-132.json \
  --approval strict --workers 1
```

## 结果

- 上传：成功，项目 `pg-03-132`
- taskId：`T2a0d18af168c47bba81c2d847450120f`
- status：`AWAITING_APPROVAL`
- generationStatus：`CONFIGURATION`
- deployable：`true`
- missingFields：`[]`
- approvalRequired：`true`
- products：modsecurity / apisix / openrasp 全部 `CONFIGURATION`
- 计数：`AWAITING_APPROVAL=1, total=1, reused=0`
- exit code：0

## 交付包

目录：

`runs/e2e_approval_20261213/pg-03-132_20261213T154239Z/packages/03-132/`

文件：

- `gateway/apisix.json`
- `waf/modsecurity.conf`
- `rasp/policy-guard-2aeaaa513f84.js`
- `配置包清单.json`
- `防护策略.json`
- `防护报告.md`
- `临时防护配置使用说明.txt`

报告确认目标为 `demo.internal`，接口 `POST /k8s-namespace`，有效期 72 小时。

## 审批门结论

strict 模式下，deployable 包没有自动下发，状态停在 `AWAITING_APPROVAL`；需要人工审批后才能进入部署。本次没有执行任何部署/下发，也没有修改 PolicyGuard 服务端源码。

> 按要求使用测试域名 `demo.internal`。如需换成真实生产域名，需要先获得明确授权并同步更新绑定与审计范围。
