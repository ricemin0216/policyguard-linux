# 真实 SBOM 生成试点

对 6 个模板组使用真实制品生成了 CycloneDX SBOM，并通过现有校验器完成版本比对。

> 这些 SBOM 的输入是真实 PyPI/Maven/npm 制品，不是合成 JSON；但仍不是生产部署单元扫描，结论只用于验证采集链路。

## 结果

| 组 ID | 仓库 | 生态 | 扫描制品 | 制品版本 | 目标 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| PG-001 | apache/tika | Maven | `tika-core-3.2.0.jar` | 3.2.0 | 3.3.2 | 受影响 |
| PG-002 | trailofbits/fickling | PyPI | `fickling-0.1.5.tar.gz` | 0.1.5 | 0.1.6 | 受影响 |
| PG-005 | alanshaw/markdown-pdf | npm | `markdown-pdf-9.0.0.tgz` | 9.0.0 | 9.0.0 | 可能已修复 |
| PG-009 | apache/camel | Maven | `camel-core-4.20.0.jar` | 4.20.0 | 4.22.0 | 受影响 |
| PG-017 | Automattic/mongoose | npm | `mongoose-8.7.0.tgz` | 8.7.0 | 8.8.3 | 受影响 |
| PG-049 | h2database/h2database | Maven | `h2-2.0.202.jar` | 2.0.202 | 2.0.202 | 可能已修复 |

统计：6 组已校验，84 组待采集；4 组受影响、2 组可能已修复。

## 文件

- `submissions/`：6 个真实生成的 CycloneDX SBOM。
- `sbom_collection_90_real_pilot.xlsx`：回填后的 90 行模板。
- `real_pilot_report.csv`：逐组校验明细。
- `provenance.csv`：制品 URL、制品 SHA256、SBOM SHA256、生成工具和时间。
- [SUMMARY.md](SUMMARY.md)：结果摘要。

## 复现

工具：`cdxgen 12.9.3`，通过 `npx --yes @cyclonedx/cdxgen` 运行。

```bash
# Maven jar
curl -LO https://repo1.maven.org/maven2/org/apache/tika/tika-core/3.2.0/tika-core-3.2.0.jar
npx --yes @cyclonedx/cdxgen -t java -o PG-001_apache__tika.cdx.json tika-core-3.2.0.jar

# PyPI sdist
curl -LO https://files.pythonhosted.org/packages/41/94/0d0ce455952c036cfee235637f786c1d1d07d1b90f6a4dfb50e0eff929d6/fickling-0.1.5.tar.gz
tar -xzf fickling-0.1.5.tar.gz
npx --yes @cyclonedx/cdxgen -t python --no-install-deps \
  --project-name fickling --project-version 0.1.5 \
  -o PG-002_trailofbits__fickling.cdx.json fickling-0.1.5

# npm tarball
npm pack mongoose@8.7.0
tar -xzf mongoose-8.7.0.tgz
npx --yes @cyclonedx/cdxgen -t js --no-install-deps \
  --project-name mongoose --project-version 8.7.0 \
  -o PG-017_Automattic__mongoose.cdx.json package
```

然后：

```powershell
cd remediation\asset_inventory\sbom_collection
python validate_sbom_submissions.py `
  --submissions real_pilot\submissions `
  --output real_pilot\sbom_collection_90_real_pilot.xlsx `
  --report real_pilot\real_pilot_report.csv
```

## 边界

- Maven jar 扫描只识别 jar 自身，不一定解析完整传递依赖；生产采集应扫描完整镜像或应用目录。
- npm/PyPI 包扫描未安装依赖，依赖树可能不完整；生产环境应 `npm ci` / 建虚拟环境后再扫。
- Mono-repo、应用自身的版本需要 `--project-name/--project-version` 明确指定。
- 未做动态复现或漏洞利用验证；版本比较不代表业务回归通过。
- 生产采集仍需业务提供部署单元、生成时间、环境和负责人，不能把本试点结果当资产清单。
