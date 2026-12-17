# 生产资产 SBOM 提交目录

每个生产资产提交两个文件，放在本目录：

```
PG-001_apache__tika.cdx.json      # CycloneDX SBOM
PG-001_apache__tika.meta.json     # 资产/采集元数据
```

## 元数据模板

见 `meta_template.json`。必填字段：

| 字段 | 说明 |
| --- | --- |
| `group_id` | 必须与文件名前缀一致，如 `PG-001` |
| `asset_unit` | 实际系统/服务/镜像名 |
| `environment` | 生产环境必须为 `production` |
| `deployment` | `container` / `host` / `vm` / `package` / `source` |
| `collected_at` | ISO 8601 时间 |
| `submitter` | 提交人 |
| `tool` | 生成工具和版本，如 `syft 1.57.2` |
| `evidence` | 镜像 digest、主机路径、构建流水线号等 |
| `sbom_sha256` | 对应 `.cdx.json` 的 SHA256 |

生成 sidecar（推荐）：

```powershell
python make_meta.py --sbom PG-001_apache__tika.cdx.json `
  --asset-unit cms-api --deployment container `
  --submitter "张三" --tool "syft 1.57.2" `
  --evidence "image sha256:..."
```

脚本会自动计算 SHA256、校验组 ID，并拒绝 reference/dry-run SBOM。已有 meta 需加 `--force` 覆盖。

手工计算哈希：

```powershell
Get-FileHash PG-001_apache__tika.cdx.json -Algorithm SHA256
# 或
sha256sum PG-001_apache__tika.cdx.json
```

## 校验规则

CI 的 `production_gate.py` 会拒绝：

- 缺少 sidecar `.meta.json` 或必填字段；
- `environment` 不是生产；
- SBOM 中含 `policyguard.reference=true` / `policyguard.dry_run=true`；
- 文件名组 ID 不在 90 组模板；
- 组件未匹配或需补充；
- `sbom_sha256` 不匹配。

通过后生成生产回填工作簿和报告（artifact），但不会自动回写仓库。

## 命名

- 一个组多个部署单元时追加环境后缀：`PG-001_apache__tika__prod.cdx.json`，元数据同名 `.meta.json`。
- 不要提交参考基线、dry-run 或根组件占位的 SBOM。
- 不要包含 token、密码、私钥或完整构建日志。
