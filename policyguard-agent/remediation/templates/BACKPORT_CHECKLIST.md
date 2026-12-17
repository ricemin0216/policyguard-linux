# 内部 fork / Backport 清单

- [ ] 记录上游仓库、目标分支、修复 commit/tag
- [ ] 建立 vendor fork，保留 upstream remote
- [ ] 补丁单独 commit，附 CVE/说明
- [ ] 补丁只覆盖漏洞点，避免带入不相关变更
- [ ] 跑目标版本的单测/集成/安全用例
- [ ] 生成 SBOM，确认漏洞已消除
- [ ] 内部发布并记录版本号
- [ ] 跟踪上游 PR/Issue；上游发布修复后切回官方版本
- [ ] 设置复审日期（建议 90 天）
