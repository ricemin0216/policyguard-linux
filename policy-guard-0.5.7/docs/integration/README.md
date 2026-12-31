# 上游项目与缺陷接口

应用版本 0.5.7；对接契约版本 2.1.2。[机器可读契约](openapi.yaml) 保留上游五个路径，修正了冲突响应重叠、固定状态和非成功结果为空对象的约束。2026-12-31 追加只读进度路径 `GET /api/v1/task/{taskId}/progress` 与 `GET /api/v1/project/{projectId}/progress`（不改变原五个路径与 `status/message/data` 三字段契约）。原始对照材料保存为 `upstream-design-v2.1.md`。同一日新增 `/api/v2` 批次输入（漏洞列表 + 动态验证证据包，见「v2 批次输入」节）；v1 全部路径保持不变。`/api/v2` 另有实现对齐的机器可读契约 [openapi-v2.yaml](openapi-v2.yaml)（评审稿 v3.0.0 的 server `/api/v2` 六端点）。

五个对接接口与追加的只读进度接口按受信内网协议免登录，原网页及管理接口继续要求登录和请求校验。需要由部署网络或反向代理限制这些接口的访问范围。Windows 本机程序仍只监听本机；远程对接需使用受控的 Linux 服务。

| 方法 | 路径 | 功能 |
| --- | --- | --- |
| POST | `/api/v1/project/upload` | `file=source.zip`、`externalProjectId`，返回相同项目 ID |
| POST | `/api/v1/task/{projectId}/create` | 单个缺陷 JSON，返回 `{taskId,status:"PENDING"}` |
| GET | `/api/v1/task/{taskId}/status` | 只返回 `status/message/data` |
| GET | `/api/v1/task/{taskId}/progress` | 任务进度（只读追加）：排队位次或阶段/百分比/说明/起止时间；未知任务 404 |
| GET | `/api/v1/project/{projectId}/progress` | 项目级进度（只读追加）：已完成多少个漏洞代码配置建议（total/completed/percent/succeeded/template/configuration/failed/canceled/pending/running） |
| GET | `/api/v1/task/{taskId}/package` | SUCCESS 返回 ZIP，其余状态 409 |
| POST | `/api/v1/task/{taskId}/cancel` | 取消未完成任务；重复取消幂等；结束任务 409 |

项目 ID 大小写敏感，不依赖网页原有的项目名哈希。重复上传原子切换项目源码，已创建任务继续使用创建时的快照。上传保留 ZIP 根目录及全部文件路径，不剥离顶层目录。缺陷路径必须使用 `/`，相对 ZIP 根目录精确匹配。空包、损坏包、加密、符号链接、不安全或重复路径返回 400。

源码 ZIP 默认不超过 512 MiB，解压总量默认 2048 MiB（2 GiB）；支持原有 `POLICY_GUARD_MAX_UPLOAD_BYTES`、`POLICY_GUARD_MAX_UNPACKED_BYTES` 配置（按部署资源调整）；代码上传与解压采用流式落盘（分块写临时文件/逐成员流式解压，不再整包读入内存），ZIP 条目数默认上限 20000（`POLICY_GUARD_MAX_ARCHIVE_MEMBERS`）。单条缺陷 JSON 上限为 1,000,000 字节；单个待分析源文件不超过 2 MiB。接收和解压均检查字节预算，超限 413。

## 调用示例

启动 0.5.6 后使用服务实际地址。以下演示源码只会被静态读取，不会运行：

```python
from flask import Flask
app = Flask(__name__)
@app.get("/run")
def run():
    return "demonstration"
```

把上述内容以 UTF-8 保存为 `app.py`，放在 ZIP 根目录。静态缺陷 JSON 示例如下。示例只用于接口联调，不表示这段安全代码确有漏洞；生产接入必须使用上游真实缺陷。

```json
{"defectId":"D-demo","filePath":"app.py","lineNum":5,"ruleName":"命令执行","cweId":"CWE-78"}
```

```bash
BASE='http://实际服务地址:27080/api/v1'
curl -s -X POST "$BASE/project/upload" -F 'file=@source.zip' -F 'externalProjectId=P-demo'
curl -s -X POST "$BASE/task/P-demo/create" -H 'Content-Type: application/json' --data-binary @defect.json
# 用返回的 taskId 替换下面的 T实际任务编号
curl -s "$BASE/task/T实际任务编号/status"
curl -OJ "$BASE/task/T实际任务编号/package"
curl -s -X POST "$BASE/task/T实际任务编号/cancel"
```

创建请求只接受单个 JSON 对象；四个必填字段为 `defectId/filePath/lineNum/ruleName`，行号为大于零的整数。未知字段允许，可选字段的 null 和类型规则见契约。项目归属仅由路径 `projectId` 确定；请求体中的可选 `projectId` 作为上游缺陷元数据保留，不再要求与路径相同，也不用于切换项目。新接口无需额外说明文件；网页源码上传仍要求说明文件。

## v2 批次输入（/api/v2，2026-12-31）

v2 把输入从「单缺陷任务」改为「漏洞列表 + 动态验证证据包」，每条缺陷以漏洞说明/验证结论描述；v1 全部接口与响应契约保持不变。错误统一为 `{"code","message"}`，成功响应与 v1 同样 `application/json; charset=utf-8`；同样按受信内网免登录。

| 方法 | 路径 | 功能 |
| --- | --- | --- |
| POST | `/api/v2/project/upload` | `file`（源码 ZIP）+ `externalProjectId` → `{projectId, sourceArchiveId, sha256}`；同项目同字节重复上传返回同一 `sourceArchiveId`，不同字节生成独立不可变快照 |
| POST | `/api/v2/project/{projectId}/verification-package` | `file`（证据交接 ZIP）+ `sourceArchiveId` → `{projectId, sourceArchiveId, verificationPackageId, dynamicVerifyJobId, sha256, evidenceCount}` |
| POST | `/api/v2/task/{projectId}/create-batch` | 必填请求头 `Idempotency-Key`；JSON `{sourceArchiveId, verificationPackageId, dynamicVerifyJobId, defects[]}`（1-1000 条漏洞列表）→ 202 `{taskId, status:"PENDING"}`；同键同参重放 200 原 taskId、同键异参 409；队列（`PENDING`/`RUNNING` 条目）已满返回 429 `BUSY` + `Retry-After` |
| GET | `/api/v2/task/{taskId}/status` | 批次状态 `PENDING/RUNNING/SUCCESS/PARTIAL_SUCCESS/FAILED/CANCELED` + `data.progress{total,processed,succeeded,failed,skipped,canceled}` 与 `packageAvailable`/`packageExpiresAt`（成功发布交付包时给出保留截止时间，其余为 null）；终态附 `results[]`；批次超过保留期返回 410 `BATCH_EXPIRED` |
| GET | `/api/v2/task/{taskId}/package` | SUCCESS/PARTIAL_SUCCESS 可下载交付 ZIP（`manifest.json` + `policies/<item>.zip`），其余 409；超过保留期返回 410 `PACKAGE_EXPIRED` |
| POST | `/api/v2/task/{taskId}/cancel` | 批次级取消：停止派发新条目、排队条目记 `CANCELED`，执行中条目完成后批次转 `CANCELED`（不发布交付包）；发布阶段（FINALIZING）受理的取消同样以 `CANCELED` 收尾并删除已生成的交付包；存在运行中条目返回 202，无运行条目即时取消（或重传已取消）返回 200，已成功/失败返回 409，过期批次返回 410 `BATCH_EXPIRED` |

### 证据交接包（`cobot-verification-handoff` v1.0）

ZIP 根目录 `manifest.json` 示例：

```json
{"format":"cobot-verification-handoff","schemaVersion":"1.0","projectId":"P-demo","dynamicVerifyJobId":"dv-job-1","sourceArchiveSha256":"<同 sourceArchive 的 sha256>","evidence":[{"defectId":"D-1","dynamicVerificationTaskId":"dv-task-1","path":"dynamic-verification-evidence/evidence-1.zip","sha256":"<子包 sha256>"}]}
```

- 工具校验：格式/版本、项目与源码 sha 绑定（不一致 409 `BINDING_CONFLICT`）、清单列出的子包存在且 sha256 一致（否则 400 `INVALID_HANDOFF`）、路径安全与解压预算（`POLICY_GUARD_MAX_EVIDENCE_BYTES`，默认 512 MiB；成员上限 5000）；`evidence` 可为空。
- 子包 `sast-evidence-bundle-v2`：定位根或唯一一层目录的 `manifest.json` → `entries.result` → `result.json`（`task_id`、`verdict` TP/FP/inconclusive、可选 `validation_level/scopes`），存在 `files` 清单时核对结果文件大小与 sha256。

### 漏洞列表条目（defects[]）

必填 `defectId/filePath/lineNum/ruleName/dynamicVerificationCompleted/dynamicVerificationResult`；可带 `dynamicVerificationTaskId/Level/Entry`、`contextualSeverity`（超危/高危/中危/低危/无风险）、`defectCategory/SubCategory`、`cweId`、`cvssScore`、`descript`（漏洞说明）等。类型判定链：`cweId` → 规则名（`ruleName`）→ 漏洞说明（`descript`/`description`）；`descript` 同时作为分析消息（`message`）。

条目状态与错误码：`dynamicVerificationCompleted != true` 或 `dynamicVerificationResult != "TP"` → `SKIPPED/NOT_ELIGIBLE`；无证据条目 → `SKIPPED/EVIDENCE_MISSING`；任务 ID 或结论与证据不一致 → `FAILED/EVIDENCE_MISMATCH`；未知子包格式/结构 → `SKIPPED/EVIDENCE_UNSUPPORTED`；源码快照缺文件/不支持类型沿用 v1 错误码（`SOURCE_FILE_NOT_FOUND`、`UNSUPPORTED_DEFECT_TYPE`…）；超时 `ITEM_TIMEOUT`、取消 `CANCELED`、重启中断 `EXECUTION_INTERRUPTED`。

批次状态：`SUCCESS`（全部成功）/`PARTIAL_SUCCESS`（至少 1 条成功且有失败/跳过）/`FAILED`（无成功条目或交付失败）/`CANCELED`。交付 ZIP 的 `manifest.json` 为 `cobot-temp-protection-delivery` v1.0（taskId/projectId/sourceArchiveId/verificationPackageId/dynamicVerifyJobId/results[]），每个成功条目为 `policies/item-000N.zip`。

评审稿 §7 的八个联调场景由 `tests/test_integration_v2_scenarios.py` 端到端/存储级覆盖（同项目快照与旧任务绑定、幂等重放、部分成功、跨轮证据/任务错配、无风险/未知层级保留、两种证据嵌套与坏清单、取消/重启并发终态唯一、交付包自洽与坏产物阻断）。

请求上限：批次 1000 条（超限 413 `TOO_LARGE`）、批次 JSON 10 MiB、源码 ZIP 默认 512 MiB（`POLICY_GUARD_MAX_UPLOAD_BYTES`）、解压总量默认 2048 MiB（`POLICY_GUARD_MAX_UNPACKED_BYTES`）、证据 ZIP 默认 512 MiB（`POLICY_GUARD_MAX_EVIDENCE_BYTES`）；源码 ZIP 成员数默认上限 20000（`POLICY_GUARD_MAX_ARCHIVE_MEMBERS`）。未知批次/项目/快照 404；幂等冲突 `IDEMPOTENCY_CONFLICT` 409；终态取消 `INVALID_STATE` 409。

保留期与队列：批次保留期默认 168 小时（7 天，`POLICY_GUARD_V2_RETENTION_HOURS`，从终态 `finished_at` 起算）：终态批次过期后 `status`/`cancel` 返回 410 `BATCH_EXPIRED`，成功交付包下载返回 410 `PACKAGE_EXPIRED`；超过保留期 + 清理宽限期（`POLICY_GUARD_V2_CLEANUP_GRACE_HOURS` 默认 24 小时）由清理（启动恢复 `recover_batches` 或 `cleanup_expired_batches`）删除索引与批次文件，之后查询返回 404 `NOT_FOUND`。队列容量默认 2000 条（全库 `PENDING`/`RUNNING` v2 条目合计，`POLICY_GUARD_MAX_PENDING_BATCH_ITEMS`，设为 0 可用于拒绝新批次），满时 429 `BUSY` 并带 `Retry-After`（默认 5 秒，`POLICY_GUARD_RETRY_AFTER_SECONDS`）。漏洞条目校验：`dynamicVerificationTaskId` 不超过 128 字符、`cvssScore` 为 0–10 数值。批量契约请使用 [openapi-v2.yaml](openapi-v2.yaml)。

Agent 侧：`PolicyGuardClient`/`LocalEngineClient` 提供 `v2_upload_project`、`v2_upload_verification_package`、`v2_create_batch`、`v2_batch_status`、`v2_batch_package`、`v2_cancel_batch`（本地引擎共用同一 `integration_batch` 实现与 SQLite 存储）。

## 任务进度（追加扩展，2026-12-31）

`GET /api/v1/task/{taskId}/progress` 返回进行中任务的阶段进度，供上游展示与排障；原 `/status` 仍固定返回 `status/message/data` 三字段（未完成/失败/取消时 `data={}`）。

```json
{"taskId":"T...","status":"RUNNING","progress":{"stage":"analyze","stageLabel":"策略分析","step":2,"totalSteps":4,"percent":50,"detail":"生成防护策略（规则映射或智能体核心算法，可能含 LLM 多轮）","startedAt":"2026-12-31T04:00:00+00:00","updatedAt":"2026-12-31T04:00:02+00:00","queuePosition":null,"elapsedSeconds":2.0}}
```

- 阶段（`stage`）：`queued` 排队中（PENDING，`queuePosition` 为当前排队位次，`percent=0`）→ `prepare` 准备缺陷上下文（25%）→ `analyze` 策略分析（50%，含智能体核心算法/LLM 多轮）→ `package` 导出与打包（75%）→ `done` 完成（100%）；失败 `failed`、取消 `canceled` 保留已到达的步骤与百分比，并带 `finishedAt` 与说明。
- `step/totalSteps/percent` 为 4 步粗粒度进度；`startedAt/updatedAt/finishedAt` 为 RFC 3339 UTC；`elapsedSeconds` 由服务端按查询时刻计算，任务开始前为 null。
- 未知或非法 `taskId` 返回 404 `{message}`；本接口只读，不接受请求体与查询参数。
- Agent 侧 `PolicyGuardClient.task_progress`/`LocalEngineClient.task_progress` 读取该接口；`pg-agent run` 轮询发现阶段变化时输出 `缺陷ID STATE · 阶段 百分比% 说明`；旧服务端无该路径（404）时自动忽略。

## 项目级配置建议进度（追加扩展，2026-12-31）

`GET /api/v1/project/{projectId}/progress` 按项目聚合全部任务，回答“已完成多少个漏洞代码配置建议”（每条任务生成 1 条配置建议）：

```json
{"projectId":"P-demo","total":10,"completed":6,"percent":60,"succeeded":4,"template":1,"configuration":3,"failed":1,"canceled":1,"pending":3,"running":1,"updatedAt":"2026-12-31T05:30:00+00:00"}
```

- `total`：项目下任务总数（漏洞代码配置建议总数）；`completed = succeeded + failed + canceled`（已达终态）；`percent = round(completed/total*100)`（无任务为 0）。
- `succeeded`：已生成配置建议的数量（任务 `SUCCESS`，含待绑定模板）；`template` 为其中 `generationStatus=TEMPLATE` 的数量，`configuration = succeeded - template`。
- `failed` / `canceled` / `pending` / `running` 为其余各状态数量；`updatedAt` 为查询时刻（RFC 3339 UTC）。
- 未知项目返回 404 `{message}`；只读，不接受请求体与查询参数。Agent `pg-agent run` 每完成一条即输出 `已完成 生成数/总数 个漏洞代码配置建议（状态分项）`。

## 任务成功与模板

SUCCESS 表示已完整生成交付包，可能包含待绑定模板。四个必填字段不含实际业务地址，因此默认可能返回：

```json
{"status":"SUCCESS","message":"","data":{"generationStatus":"TEMPLATE","deployable":false,"missingFields":["targetBaseUrl"],"validation":{"integrityPassed":true,"conflictFree":true,"scope":"structure_and_conflicts_only"},"products":[{"name":"modsecurity","status":"TEMPLATE"},{"name":"apisix","status":"TEMPLATE"},{"name":"openrasp","status":"TEMPLATE"}]}}
```

`products` 据实际渲染结果返回，部分产品可能 UNSUPPORTED。待补接口还会出现 `targetPath`。待绑定内容只放在 ZIP 的 `templates/` 下，扩展名为 `.template.txt`，不能直接加载。包内包含《临时防护配置使用说明.txt》和《防护报告.md》，报告一级标题为“防护报告”。

需要已绑定配置时，在实际数据目录的 `integration/bindings.json` 中按上游项目 ID 配置：

```json
{
  "P-demo": {
    "targetBaseUrl": "https://业务实际域名",
    "routes": {"app.py:5": {"path": "/run", "method": "GET"}}
  }
}
```

配置保存后重新创建任务生效，已有任务和包不改写。主机未配置或为演示地址时仍是模板。即使 `deployable=true`，也只表示绑定信息齐全，尚需目标产品加载、拦截效果及合法业务验证。

上游静态发现保留为候选证据，不伪造 PoC。`cweId` 存在时优先采用显式 CWE 映射，否则保守识别规则名称；未知类型不走 default 回退。未初始化内存使用等当前无有效映射的缺陷将 FAILED，原因写 message，data 固定 `{}`，取包返回 409。`.cpp/.cc/.h` 等未验证语言也会明确失败；上传成功不代表语言或缺陷类型已受支持。

## 持久化与运行控制

新数据位于实际数据目录的 `integration/`：SQLite 存储项目映射、固定源码版本和任务状态；`sources/` 保存原 ZIP，`tasks/` 保存成功报告和包。不会修改原 `auth/scans/projects` 数据。新接口需要持久保存源码，备份时应包含该目录；没有自动删除历史源码的任务。

`POLICY_GUARD_TASK_WORKERS` 默认 1，最大 32（v0.51.0 起可用 runtime.json 的 task_workers 1-32 配置，文件优先于环境变量）；`POLICY_GUARD_TASK_TIMEOUT_SECONDS` 默认 60 秒，包含子进程启动时间。主机上以文件锁协调唯一队列管理者，实际工作在可终止的独立进程执行。使用本地数据卷，不使用网络共享目录承载 SQLite 和进程锁。

重启后 PENDING 继续排队；遗留 RUNNING 变为 FAILED，message 含 `EXECUTION_INTERRUPTED`。超时为 `EXECUTION_TIMEOUT`。取消会终止任务进程并清理暂存产物，终态不能被后台完成覆盖。SUCCESS 文件意外丢失时取包返回 500，应从备份恢复或重新创建任务。

HTTP 参数错误统一为 400 `{message}`；资源不存在 404；请求超限 413；状态冲突 409 `{status,message}`；内部错误 500。执行失败在状态查询中仍返回 HTTP 200。旧网页 API 的登录和错误格式继续沿用原规则。

0.5.3 的《临时防护配置使用说明.txt》包含 ModSecurity/Nginx/Apache、OpenRASP Java/PHP、APISIX 的具体部署和撤回命令，并列出实际插件文件及网关条目索引。模板和不支持的产品会明确标注。

0.5.5 统一新生成配置的主机、动态路径和请求方法范围，支持 IPv6 Host；被整路由隔离覆盖的细粒度规则作为未激活备选写入报告，不重复交付为生效配置。历史包不自动重写。

## 与原始文件对齐

0.5.6 的五个对接接口成功和错误 JSON 均显式返回 `Content-Type: application/json; charset=utf-8`，ZIP 仍为 `application/zip`。路径中的项目 ID 是唯一项目选择依据，保留四个必填字段、未知字段许可及原始 YAML 的可空字段约定。

原始 [设计文档](upstream-design-v2.1.md) 和 [OpenAPI 2.1.0](upstream-openapi-v2.1.0.yaml) 保留供对照。原始 YAML 的 Conflict 使用 `oneOf`，但 ErrorResponse 与 TaskStateError 会同时匹配 `{status,message}`。交付契约按设计文档明确要求直接引用 TaskStateError，消除定义重叠。五个路径、请求字段、状态及业务失败规则均保留；原始外部文件未被覆盖。

0.5.7 新下载包使用“配置包清单.json”和“防护策略.json”，展示中文漏洞类型、严重等级。未提供明确等级时显示“未评级”；机器字段及接口契约不变。
