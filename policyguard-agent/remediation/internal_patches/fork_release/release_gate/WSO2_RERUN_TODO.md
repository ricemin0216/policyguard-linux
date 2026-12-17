# WSO2 仓库恢复后重跑原始 Maven 构建（待办）

- 记录日期：2026-12-15
- 仓库：`wso2/carbon-analytics-common`（fork：`ricemin0216/carbon-analytics-common`，backport 分支 `policyguard/CVE-2020-12719-a519819c`）
- 当前状态：外部 WSO2 Maven 仓库 `maven.wso2.org` / `dist.wso2.org` 被 Cloudflare 403 拦截；`org.apache.axis2.wso2:axis2:1.6.1-wso2v24`、`axis2-client`、`org.apache.ws.commons.axiom.wso2:axiom:1.2.11.wso2v10` 等坐标不在 Maven Central。Release gate CI 暂时使用 **javac 编译门禁**（下载 Maven Central 依赖 + 标准 Axis2/Axiom 等替身，编译 `event-publisher.core` 及内部模块源码）通过；**不等于原始 Maven 构建/测试通过**。

## 触发条件

满足任一条件后执行：

- `maven.wso2.org` / `dist.wso2.org` 恢复可访问，Maven 能正常解析 `org.apache.axis2.wso2:axis2:1.6.1-wso2v24` 等依赖；或
- 提供可用的内网 Nexus / WSO2 依赖镜像，并把地址配置到 fork 的 Maven `settings.xml`。

## 重跑步骤

1. 恢复 `release_gate/rollout_gate_ci.py` 中 `wso2/carbon-analytics-common` 的原始 Maven 构建命令（JDK 8，必要时 Maven 3.6.3，允许 HTTP 旧仓库）：
   - 先验依赖解析：`mvn -B -ntp dependency:go-offline`（或 `mvn -B -ntp -pl components/event-publisher/org.wso2.carbon.event.publisher.core -am test`）
   - 再执行仓库原始构建/测试：`mvn -B test`（如完整 reactor 过慢，可先跑包含 `event-publisher.core` 的 `-pl ... -am test`，并在报告中写明范围）
2. 触发并跟踪门禁：
   ```bash
   python rollout_gate_ci.py --start --force --only "wso2/carbon-analytics-common"
   python rollout_gate_ci.py --poll
   python rollout_gate_ci.py --report
   ```
3. 更新 `gate_results.json`、`GATE_CI_REPORT.md`、`release_gate/README.md`、`remediation/EXECUTION_STATUS.md`、`docs/make_delivery_status.py` 及对应快照；保留新 run 的 SBOM artifact。
4. 若 Maven 构建/测试失败：按日志区分外部依赖、旧工具链与补丁回归；不得直接沿用 javac 编译门禁通过结论，也不得标记“已修复”。

## 验收与边界

- 完成标准：Maven 原始构建/测试命令在 CI 中真实执行并记录结果（通过或明确失败原因），`gate_results.json` 中 wso2 口径更新为 Maven 构建/测试范围。
- 未完成前：wso2 只按“编译级门禁通过”表述；内部发布/业务回归仍需单独证据，CI 通过不等于漏洞已修复。
