## Security fix: <CWE / short title>

### Summary

- Affected component: `<module/package>`
- Affected versions: `<versions>`
- Fixed version/tag: `<version>`
- CVE/Advisory: `<CVE-xxxx-xxxx / GHSA-...>`（未公开则写“embargoed”）

### Root cause

<一句话说明漏洞点和触发条件，不写可直接利用的 PoC 细节。>

### Fix

<改了什么、为什么这样改、兼容性影响。>

### Tests

- [ ] 新增恶意输入回归用例（修复前失败、修复后通过）
- [ ] 既有单测/集成测试通过
- [ ] 依赖扫描/SBOM 无新增高危

### Disclosure

- 披露状态：<embargoed / public / coordinated>
- 计划公开日期：<date>
- 致谢/credit：<name>

### Checklist

- [ ] 最小 diff，无无关重构
- [ ] 只在漏洞点附近修改
- [ ] 版本/CHANGELOG 已更新
- [ ] 未公开前不包含利用细节
- [ ] 已记录到 upstream_merge_tracker
