# Windows 8443 网关端到端任务

日期：2026-12-10

- 入口：`https://127.0.0.1:8443`（TLS + Bearer）
- 样本：03-132 apache/dolphinscheduler `/k8s-namespace` POST
- 结果：`AWAITING_APPROVAL`，deployable=true，taskId `T2e1c3502dd0b4456bb7b6eb856e09ed5`
- 包目录：`runs_win_gateway/03-132/packages/03-132`
- 包内：waf/modsecurity.conf、gateway/apisix.json、rasp/*.js、报告、策略
- WAF 规则：`^/k8s\-namespace` + POST
- 网关审计日志：12 条，无 Authorization/token 泄漏

这证明 Windows 上“HTTPS 网关 → 上传 → 建单 → 轮询 → 取包”全链路可用。