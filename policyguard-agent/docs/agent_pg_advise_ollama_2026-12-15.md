# pg_advise 真实 LLM 端点验证（本地 Ollama qwen2.5:0.5b）

日期：2026-12-15  
端点：`http://127.0.0.1:11434/v1`（本地 Ollama，无 API key）  
模型：`qwen2.5:0.5b`  
调用方式：MCP stdio → `tools/call pg_advise` → `LLMAdvisor` → Ollama `/v1/chat/completions`

## 1. 本地 Ollama

- 便携目录：`D:\monitor\ollama`（Ollama `v0.40.22`，`ollama.exe` + `lib/`，zip SHA256 与官方 `sha256sum.txt` 一致：`8c07d3b7...10f0a8`）。
- 模型目录：`D:\monitor\ollama_models`；已拉取 `qwen2.5:0.5b`（约 398 MB）。
- 注意：本机 RTX 3060 Laptop GPU 上直接跑 CUDA 出现 `CUDA error: device kernel image is invalid`，故以 CPU 模式启动 Ollama：
  ```powershell
  cd D:\monitor\ollama
  $env:OLLAMA_MODELS = "D:/monitor/ollama_models"
  $env:OLLAMA_HOST = "127.0.0.1:11434"
  $env:CUDA_VISIBLE_DEVICES = "-1"
  $env:OLLAMA_VULKAN = "0"
  $env:OLLAMA_LLM_LIBRARY = "cpu"
  .\ollama.exe serve
  ```
- 健康/对话自测：`POST /v1/chat/completions` → HTTP 200，约 1.3s 返回（CPU）。

## 2. MCP `pg_advise` 实跑

输入：审批门运行目录 `D:\monitor\policyguard-agent\runs\e2e_full_20261215_approval\pg-03-132_20261214T171209Z`。

环境（MCP 子进程）：`PG_AGENT_BASE_URL=http://127.0.0.1:27080`、`PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11434/v1`、`PG_AGENT_LLM_MODEL=qwen2.5:0.5b`；未设置 API key；`NO_PROXY=127.0.0.1,localhost`。

请求：JSON-RPC `tools/call {"name":"pg_advise","arguments":{"run_dir":"D:/monitor/policyguard-agent/runs/e2e_full_20261215_approval/pg-03-132_20261214T171209Z"}}`。

结果（总耗时 4s，`isError=false`）：

```json
{
  "ok": true,
  "tool": "pg_advise",
  "data": {
    "enabled": true,
    "model": "qwen2.5:0.5b",
    "source": "D:\\monitor\\policyguard-agent\\runs\\e2e_full_20261215_approval\\pg-03-132_20261214T171209Z\\run_summary.json",
    "note": "1. **AWAITING_APPROVAL**: 该条目需要人工绑定，因为上游已经标记为等待部署。\n\n2. **total**: 该条目没有失败，因此不需要上游修正。\n\n3. **missingFields**: 该条目没有缺失字段，因此不需要手动绑定。",
    "advisoryOnly": true
  }
}
```

说明：`qwen2.5:0.5b` 为验证用极小模型，审核内容质量有限（第 1 条表述不准确，第 3 条与前文不一致），但已证明真实模型调用链、参数传递、返回结构与 MCP 封装均可用；正式使用建议换更大/更强的模型。

## 3. 结论

- `pg_advise` 已通过**真实本地 LLM 端点**验证：MCP stdio → 工具 → `LLMAdvisor` → `/v1/chat/completions` → 返回 `note`、`model`、`source`、`advisoryOnly=true`。
- 未修改任务状态、审批门或任何部署配置；审核提示仅为 advisory。
- 测试环境无 API key，未向外部网络发送数据。
