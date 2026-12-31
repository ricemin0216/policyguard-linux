# docker-verify 示例输入（第 6 条要求：Docker 作为输入的复验）

`docker_input.json` 是 `pg-agent docker-verify` 的输入格式（`policyguard-docker-input` v1.0）。
`app.build` 相对本文件所在目录解析；也可改用 `"image": "<本地镜像>"` 直接指定应用镜像。

```bash
cd policyguard-agent
# 1) 生成验证包（不执行 Docker；可离线产物审查）
.venv/Scripts/python.exe -m policyguard_agent.cli docker-verify \
  --package <交付包目录或ZIP> --input examples/docker_verify/docker_input.json \
  --out D:/tmp/docker_verify_bundle
# 2) 生成并在 Docker 中自动复验
.venv/Scripts/python.exe -m policyguard_agent.cli docker-verify \
  --package <交付包目录或ZIP> --input examples/docker_verify/docker_input.json \
  --out D:/tmp/docker_verify_bundle --run
```

说明：

- `protection.product` 支持 `modsecurity`（默认，8080 端口）与 `apisix`（standalone YAML 模式，
  默认 9080 端口；示例 `docker_input_apisix.json`，镜像可从
  `docker.m.daocloud.io/apache/apisix:3.9.1-debian` 拉取）。
- `--package` 支持：单包目录/ZIP（含 `防护策略.json`）、v2 交付 ZIP（`manifest.json` + `policies/item-*.zip`）。
- 生成的验证包包含 `plan.json`、产品配置（`modsecurity_override.conf` 或 `apisix.yaml`）、自包含的
  `verify_docker.py` 与 `README.md`；`--run` 还会写出 `docker_verify_result.json`。
- 需要本机 Docker 与 `protection.image`（ModSecurity 默认示例用 `pg-modsecurity-crs:lab`，见
  `labs/docker_matrix/README.md`）。复验独立于生成阶段，不修改交付包原文件。
- 示例探针中 `benign` 期望 `allowed` 对应按载荷拦截的配置（如备选 `param_validate`）；
  若交付包是路由隔离（`block_uri`，整个接口 403），`benign` 会按实际结果 FAIL——这正是
  复验要暴露的差异，可按需把 `expect` 改为 `blocked` 或调整交付包策略。
- APISIX 路由隔离（`block_uri`）下同路由请求（含攻击/benign）均 403，`/health` 经兜底路由 200；
  v2 交付包中的多个成功条目会合并为多条 APISIX 路由（各自 hosts/vars/plugins）。
- `probes` 可省略或写 `"auto"`：按交付包条目推导 `route:<target_path>`（策略含路由隔离规则时预期 `blocked`，否则 `allowed`）与 `health` 探针；需要精准攻击载荷时仍建议显式列出探针。
- `--write-back`（配合 `--run` 或已有结果）：ZIP 包生成 `<name>.verified.zip`（`manifest.json` 注入 `verification` 摘要并追加 `verification/` 结果文件，原包不变）；目录包写 `verification/docker_verify_summary.json`；`--verified-out` 指定输出路径。
