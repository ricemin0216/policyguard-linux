# 后续检测工具 接口设计文档（v2）

> 版本：v2.1 · 日期：2026-11-21
> 定位：**新工具（消费方）对外 HTTP 接口标准**，只做接口设计，不涉及工具内部实现、存储、部署。
> 上游输入：cobot 产出的 `source.zip` 与单条缺陷 JSON（字段见 [03 文档](../export/03-缺陷JSON实际数据样例.md)）。
> 机器可读定义：[openapi.yaml](openapi.yaml)。

## 1. 流程

```
调用方（cobot 或调度）                         检测工具
  │ ① POST /api/v1/project/upload                │
  │    file=source.zip, externalProjectId=...    │
  │ ───────────────────────────────────────────>│ 保存源码
  │ <────────────── { projectId } ──────────────│ projectId = externalProjectId
  │                                              │
  │ ② POST /api/v1/task/{projectId}/create       │
  │    body = 单个缺陷 JSON                       │
  │ ───────────────────────────────────────────>│ 建任务
  │ <────────── { taskId, status } ─────────────│
  │                                              │
  │ ③ GET /api/v1/task/{taskId}/status           │
  │ ───────────────────────────────────────────>│ 查状态/结果
  │ <────── { status, message, data } ──────────│
  │                                              │
  │ ④ GET /api/v1/task/{taskId}/package          │
  │ ───────────────────────────────────────────>│
  │ <────────────── zip 二进制 ──────────────────│ 仅 SUCCESS 可下载
  │                                              │
  │ （可选）POST /api/v1/task/{taskId}/cancel    │
  │ ───────────────────────────────────────────>│ 取消未完成任务
```

一个任务 = **一个项目 + 一个缺陷**；同一项目可创建多个任务。

---

## 2. 通用约定

### 2.1 Base URL

```
/api/v1
```

- 本文约定**路径**，不写死端口。
- 路径版本 `/api/v1`；不兼容变更升 `v2`。

### 2.2 认证

**无认证。** 接口以受信内网部署为前提；如需暴露到非受信网络，由网关/反向代理负责访问控制。

### 2.3 数据格式

- 请求/响应体：`application/json; charset=UTF-8`；文件上传：`multipart/form-data`；交付包：`application/zip`。
- 时间：`yyyy-MM-dd HH:mm:ss`，时区 `Asia/Shanghai`（如响应需要）。
- ID：字符串，大小写敏感；不要假设为数字。

### 2.4 任务状态 `status`

| 值 | 含义 | 终态 |
|---|---|---|
| `PENDING` | 已创建，等待执行 | 否 |
| `RUNNING` | 执行中 | 否 |
| `SUCCESS` | 执行成功，结果可用 | 是 |
| `FAILED` | 执行失败，`message` 给原因 | 是 |
| `CANCELED` | 已取消 | 是 |

### 2.5 错误响应

接口级错误（参数、不存在、状态冲突）使用 HTTP 4xx/5xx + JSON：

```json
{ "message": "project not found" }
```

- `400` 参数缺失/格式错误
- `404` 项目/任务不存在
- `409` 状态冲突（任务未成功取包、任务已结束不能取消）
- `413` 请求体过大
- `500` 工具内部错误

**任务执行失败不是接口错误**：状态接口返回 HTTP 200 + `status=FAILED` + `message`。

---

## 3. 接口一：上传项目

### 3.1 功能

接收一个项目源码 zip，保存到工具侧，供后续创建检测任务使用。返回项目 ID；该 ID 直接使用上游项目 ID（`externalProjectId`），作为项目在本工具内的唯一标识。

### 3.2 请求

```http
POST /api/v1/project/upload
Content-Type: multipart/form-data
```

| 字段 | 位置 | 类型 | 必填 | 说明 |
|---|---|---|---|---|
| `file` | form-data | binary | 是 | 项目源码 zip |
| `externalProjectId` | form-data | string | 是 | 上游项目 ID；作为本工具的项目 ID 返回 |

无 `name`、无 `metadata`、无认证头。

`externalProjectId` 缺失或为空 → 直接 `400` 拒绝执行，不生成兜底 ID（视为调用方参数不标准）。

```bash
curl -X POST 'http://{tool-host}/api/v1/project/upload' \
  -F 'file=@source.zip;type=application/zip' \
  -F 'externalProjectId=6a1509ad4e7cdf4e05e05f73'
```

### 3.3 响应（200）

```json
{
  "projectId": "6a1509ad4e7cdf4e05e05f73"
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `projectId` | string | 与请求的 `externalProjectId` 相同 |

### 3.4 约定

- 只接受 zip（含源码）；空包、非 zip、损坏包返回 `400`。
- 同一 `externalProjectId` 重复上传：**直接覆盖旧源码**，返回同一 `projectId`；后续新建的检测任务使用新源码。
- zip 内目录结构不约束；缺陷 JSON 的 `filePath` 相对 **zip 根目录** 解析。

---

## 4. 接口二：选择项目创建检测任务

### 4.1 功能

在指定项目下创建一个检测任务，触发工具内部检测业务。一次只提交**一个缺陷**；返回任务 ID。

### 4.2 请求

```http
POST /api/v1/task/{projectId}/create
Content-Type: application/json
```

| 参数 | 位置 | 必填 | 说明 |
|---|---|---|---|
| `projectId` | path | 是 | 上传接口返回的项目 ID |
| body | body | 是 | **单个缺陷 JSON 对象**（不是数组、不是文件） |

请求体示例（真实缺陷，取自 cobot 项目 `test`）：

```json
{
  "defectId": "6a150a054e7cdf4e05e060b7",
  "engineDefectId": "9jp07rbyd3bt",
  "defectResultId": "1256601951903428634",
  "projectId": "6a1509ad4e7cdf4e05e05f73",
  "projectName": "test",
  "firstDetectedVersion": 1,
  "ruleId": "477857412645400611",
  "ruleName": "CERT-5.34 未初始化的内存被使用",
  "ruleSetName": "ISO-17961（CERT发布的C语言安全漏洞编码规则）",
  "language": "PRJ_CPP",
  "languageName": "CPP",
  "level": 1,
  "levelName": "致命",
  "category": 2,
  "categoryName": "漏洞",
  "status": 1,
  "statusName": "开启",
  "behavior": 1,
  "behaviorName": "未处理",
  "filePath": "110_GJB5369_4.9.1.5.c",
  "fileName": "110_GJB5369_4.9.1.5.c",
  "lineNum": 12,
  "descript": "在文件(110_GJB5369_4.9.1.5.c)，第(12,18)行使用了未初始化的变量[b]。在文件(110_GJB5369_4.9.1.5.c)第(11)行声明了变量[b]",
  "first": false,
  "tag": [],
  "key": "d4fd94f7653c99b14cae282351a3f472",
  "author": { "name": "admin", "id": "406880036587843584" },
  "principal": { "name": "admin", "id": "406880036587843584" },
  "createTime": "2026-05-26 10:48:37"
}
```

**必填字段**

| 字段 | 类型 | 说明 |
|---|---|---|
| `defectId` | string | 缺陷唯一 ID |
| `filePath` | string | 相对源码 zip 根目录的路径，`/` 分隔 |
| `lineNum` | int | 行号，≥1 |
| `ruleName` | string | 缺陷/规则名称 |

**可选字段**：`engineDefectId`、`defectResultId`、`projectId`、`projectName`、`firstDetectedVersion`、`ruleId`、`ruleSetName`、`language`、`languageName`、`level`、`levelName`、`category`、`categoryName`、`status`、`statusName`、`behavior`、`behaviorName`、`fileName`、`descript`、`first`、`tag`、`key`、`cweId`、`cvssScore`、`commitId`、`author`、`principal`、`createTime` 及 AI 相关字段。**未知字段允许**，工具忽略即可。

```bash
curl -X POST 'http://{tool-host}/api/v1/task/6a1509ad4e7cdf4e05e05f73/create' \
  -H 'Content-Type: application/json' \
  --data-binary @defect.json
```

### 4.3 响应（200）

```json
{
  "taskId": "T20261121153000001",
  "status": "PENDING"
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `taskId` | string | 工具生成的任务 ID，唯一 |
| `status` | string | 固定为 `PENDING` |

### 4.4 约定

- 请求体必须是**单个对象**；传数组、文件、空体返回 `400`。
- `projectId` 不存在返回 `404`。
- 同一项目可创建多个任务；任务之间相互独立。
- 单条缺陷 JSON 建议 ≤ 1 MB。

---

## 5. 接口三：查看任务状态与结果 JSON

### 5.1 功能

按任务 ID 查询执行状态；执行成功时返回工具自定义的检测结果。**不回显**创建任务时提交的缺陷字段。

### 5.2 请求

```http
GET /api/v1/task/{taskId}/status
```

无查询参数、无请求体。

```bash
curl 'http://{tool-host}/api/v1/task/T20261121153000001/status'
```

### 5.3 响应（200）

字段固定为三个：`status`、`message`、`data`。

**未完成（PENDING / RUNNING）**

```json
{
  "status": "RUNNING",
  "message": "",
  "data": {}
}
```

**执行成功（SUCCESS）**

```json
{
  "status": "SUCCESS",
  "message": "",
  "data": {}
}
```

> `data` 内部结构不在本接口设计中定义，由工具按自身检测业务填充（任意 JSON 对象）；上例为占位，实际返回工具填充后的内容。

**执行失败（FAILED）**

```json
{
  "status": "FAILED",
  "message": "源码中未找到文件：110_GJB5369_4.9.1.5.c",
  "data": {}
}
```

**已取消（CANCELED）**

```json
{
  "status": "CANCELED",
  "message": "",
  "data": {}
}
```

### 5.4 响应字段

| 字段 | 类型 | 必有 | 说明 |
|---|---|---|---|
| `status` | string | 是 | `PENDING` / `RUNNING` / `SUCCESS` / `FAILED` / `CANCELED` |
| `message` | string | 是 | 失败原因/提示；成功或进行中为空字符串 |
| `data` | object | 是 | 检测结果，结构由工具定义；未完成/失败/取消时为 `{}` |

### 5.5 约定

- 任务不存在返回 `404`。
- 任务执行失败返回 HTTP **200**（`status=FAILED`），不要用 4xx/5xx 表达业务失败。
- `data` 只放检测结果，不放输入缺陷、任务 ID、项目 ID、时间等元信息。

---

## 6. 接口四：获取交付包

### 6.1 功能

对执行成功的任务，返回检测交付 zip 包。包内结构由工具自行定义，调用方只按 zip 接收、落盘、转交，不解析。

### 6.2 请求

```http
GET /api/v1/task/{taskId}/package
```

无查询参数、无请求体。

```bash
curl -OJ 'http://{tool-host}/api/v1/task/T20261121153000001/package'
```

### 6.3 响应（200）

```http
HTTP/1.1 200 OK
Content-Type: application/zip
Content-Disposition: attachment; filename="T20261121153000001.zip"
```

响应体为 zip 二进制流。

### 6.4 约定

- 仅 `status=SUCCESS` 的任务可下载。
- 任务未成功（`PENDING/RUNNING/FAILED/CANCELED`）返回 `409` + `{ "status": "...", "message": "..." }`。
- 任务不存在返回 `404`。
- 不定义、不校验包内结构与文件名；工具只需保证是合法 zip。

---

## 7. 接口五：取消任务

### 7.1 功能

按任务 ID 取消未完成的任务。已取消的任务重复调用保持幂等。

### 7.2 请求

```http
POST /api/v1/task/{taskId}/cancel
```

无请求体、无查询参数。

```bash
curl -X POST 'http://{tool-host}/api/v1/task/T20261121153000001/cancel'
```

### 7.3 响应（200）

```json
{
  "taskId": "T20261121153000001",
  "status": "CANCELED"
}
```

### 7.4 约定

| 当前状态 | 行为 | HTTP |
|---|---|---|
| `PENDING` / `RUNNING` | 置为 `CANCELED` | 200 |
| `CANCELED` | 幂等返回 | 200 |
| `SUCCESS` / `FAILED` | 不可取消 | 409 + `{ "status": "...", "message": "task already finished" }` |
| 任务不存在 | — | 404 |

取消后状态接口返回 `status=CANCELED`、`data={}`。

---

## 8. 缺陷输入 JSON 契约

单个缺陷对象，字段沿用 cobot 现有结构（真实样例见 §4.2 与 [03 文档](../export/03-缺陷JSON实际数据样例.md)）。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `defectId` | string | 是 | 缺陷唯一 ID |
| `filePath` | string | 是 | 相对 zip 根目录，`/` 分隔 |
| `lineNum` | int | 是 | 行号 |
| `ruleName` | string | 是 | 规则/缺陷名称 |
| `engineDefectId` | string | 否 | 引擎编号，可能是数字串或 UUID |
| `ruleId` | string | 否 | 规则 ID |
| `ruleSetName` | string | 否 | 规则集 |
| `language` / `languageName` | string | 否 | 语言代码/名称 |
| `level` / `levelName` | int / string | 否 | 1 致命 … 7 建议 |
| `category` / `categoryName` | int / string | 否 | 1 缺陷 / 2 漏洞 / 3 编码规则 … |
| `status` / `statusName` | int / string | 否 | 1 开启 / 2 解决 / 3 关闭 |
| `behavior` / `behaviorName` | int / string | 否 | 1 未处理 / 2 误报 / 3 已解决 / 4 不修复 / 5 确认 |
| `descript` | string | 否 | 缺陷描述 |
| `firstDetectedVersion` | int | 否 | **首次发现版本**，不是本次检测版本 |
| `first` | bool | 否 | 是否本次新增 |
| `tag` | string[] | 否 | 标签 |
| `key` | string | 否 | 缺陷唯一码 |
| `cweId` / `cvssScore` / `commitId` | — | 否 | 当前库基本为空，允许 null |
| `author` / `principal` | object | 否 | `{id,name}` |
| `createTime` | string | 否 | `yyyy-MM-dd HH:mm:ss` |
| AI 字段 | — | 否 | `troubleCode`、`aiDescription`、`aiFixSuggestion` 等，允许 null |

> 输入字段只用于检测，**不会**在状态接口原样返回。

---

## 9. 结果 `data` 说明

- 本接口**不定义** `data` 的内部结构；工具按自身检测业务填充任意 JSON 对象。
- `PENDING` / `RUNNING` / `FAILED` / `CANCELED` 时 `data` 固定为 `{}`。
- `data` 只放检测结果，**不得回显**输入缺陷字段（`defectId`、`filePath`、`lineNum` 等）。
- 调用方按整体 JSON 对象转存/展示，不依赖固定字段名。

---

## 10. 接口速查

| # | 方法 | 路径 | 请求 | 成功响应 |
|---|---|---|---|---|
| 1 | POST | `/api/v1/project/upload` | multipart：`file` + `externalProjectId` | 200 `{projectId}` |
| 2 | POST | `/api/v1/task/{projectId}/create` | JSON：单个缺陷对象 | 200 `{taskId,status}` |
| 3 | GET | `/api/v1/task/{taskId}/status` | 无 | 200 `{status,message,data}` |
| 4 | GET | `/api/v1/task/{taskId}/package` | 无 | 200 zip |
| 5 | POST | `/api/v1/task/{taskId}/cancel` | 无 | 200 `{taskId,status}` |

---

## 11. 约束与边界

| 项 | 约定 |
|---|---|
| 认证 | 无；仅限受信网络部署 |
| `externalProjectId` | 必填；缺失或为空直接 `400` 拒绝 |
| 上传 | 只接受 zip；同一 `externalProjectId` 重传直接覆盖旧源码 |
| 建任务 | 一次一个缺陷；同一项目可多次创建 |
| 状态查询 | 无参数；`data` 结构由工具定义，不含输入回显 |
| 交付包 | 仅 `SUCCESS` 可下载；包结构由工具定义 |
| 取消 | 仅未完成任务可取消；已结束返回 409；交付包是否删除由工具决定 |
| 任务 ID | 格式由工具自定义，唯一即可 |
| 大小 | 单条缺陷 JSON ≤ 1 MB；zip 大小由工具自行限制，超限返回 413 |

---

## 附录：curl 全流程

```bash
BASE='http://{tool-host}/api/v1'

# 1) 上传源码
PROJECT=$(curl -s -X POST "$BASE/project/upload" \
  -F 'file=@source.zip;type=application/zip' \
  -F 'externalProjectId=6a1509ad4e7cdf4e05e05f73' | jq -r .projectId)

# 2) 创建任务（单个缺陷 JSON）
TASK=$(curl -s -X POST "$BASE/task/$PROJECT/create" \
  -H 'Content-Type: application/json' \
  --data-binary @defect.json | jq -r .taskId)

# 3) 查状态/结果
curl -s "$BASE/task/$TASK/status" | jq

# 4) 下载交付包（仅 SUCCESS）
curl -OJ "$BASE/task/$TASK/package"

# 5) 取消（未完成任务）
curl -s -X POST "$BASE/task/$TASK/cancel" | jq
```
