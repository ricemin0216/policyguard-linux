# 生产 SBOM 采集协调材料（90 组）

- `生产SBOM采集协调手册_2026-12-13.docx`：目标、角色、采集标准、五步流程、分发、时间线、通知模板、Checklist、常见失败。
- `生产SBOM采集协调手册_2026-12-13.md`：Markdown 版。
- `生产SBOM采集跟踪表_90组.xlsx`：90 组跟踪、7 团队分发跟踪、协调计划、验证记录、汇总。
- `owner_request_template.csv`：7 个负责团队的最小请求数据。
- `make_production_coordination.py`：重新生成。

## 使用

1. 填 `owner_request_template.csv` 的接口人/发送日期/截止日期；
2. 把 docx + 模板/指南链接发给 7 个团队；
3. 团队按实际部署单元生成 SBOM + meta，本地 production_gate 通过后提交；
4. CI production-gate 通过后回填 90 组跟踪表；
5. 未响应按 D+3/D+7/D+14 升级。

参考基线不是生产资产；不要用目标版本或 reference SBOM 冒充当前版本。
