# 上游代码合入操作手册

> 适用对象：`upstream_merge_tracker.xlsx` 中的 453 个“仓库 + CWE”组。  
> 核心原则：**先判断上游是否已有修复；能升级依赖就不要重复写补丁；没有维护权不要直接推仓库。**

## 0. 先做一次判定（每组 10 分钟）

对每个“仓库 + CWE”组回答四个问题：

1. 数据集里的修复提交是否已经进入某个正式发布版/tag？
2. 当前系统使用的是哪个版本？是否受影响？
3. 这个仓库是我们自有/有维护权，还是纯第三方依赖？
4. 升级是否可行？有没有破坏性变更/锁定版本/内部 fork？

按答案走三条路径：

| 判定 | 路径 | 典型对象 |
| --- | --- | --- |
| 已发布修复版，且可升级 | **A. 依赖升级**（优先） | 大多数库/框架 |
| 自有仓库或有维护权 | **B. 上游 PR + 发布** | 内部平台、fork |
| 第三方无修复/无响应 | **C. 私密披露 + 内部补丁** | 停维护/小仓库 |

## A. 依赖升级（大多数组的首选）

适用于：Log4j、Jackson、Dubbo、Camel、Tika、Spring、Commons 等基础库。

1. **确认修复版本**：用修复提交 SHA 对照 `git tag --contains <sha>`、release notes、CHANGELOG；记录目标版本。
2. **盘点使用面**：Maven `dependency:tree`、npm `npm ls`、pip `pipdeptree`、Go `go mod graph`；确认直接/传递依赖。
3. **建分支升级**：只改依赖版本和锁文件；不要顺手改业务代码。
4. **跑测试**：单测 + 集成 + 安全回归用例；记录失败项和兼容性变更。
5. **生成 SBOM**：Syft/CycloneDX，确认新版本不再命中 CVE。
6. **灰度/发布**：按内部发布流程；观察错误率。
7. **关闭工单**：填目标版本、发布记录、验证证据。

常用命令：

```bash
# Java
mvn -q dependency:tree -Dincludes=<groupId>:<artifactId>
# Node
npm ls <package>
npm install <package>@<fixed-version>
# Python
pipdeptree | grep -i <package>
pip install "<package>>=<fixed-version>"
# Go
go get <module>@<fixed-version>
```

> 不要用“最新版本”盲升；按修复版本或最低安全版本升级，并评估兼容性。

## B. 上游 PR + 发布（自有仓库/有维护权）

适用于：内部平台、我们维护的 fork、可向上游提交的组件。一个“仓库 + CWE”组一个 PR，不是一条样本一个 PR。

1. **Fork/分支**：`security/<cve-or-cwe>-<short>`。
2. **最小补丁**：只改漏洞点；不混重构/格式化。
3. **补测试**：恶意输入用例 + 正常回归；测试要能在修复前失败、修复后通过。
4. **PR 描述**：根因、影响版本、修复方式、测试、披露状态；未公开漏洞不要写利用细节。
5. **CI**：构建、单测、安全用例、依赖扫描；全绿再请求 review。
6. **合并/发布**：维护者 review；合并后打 tag/发布；必要时 backport 到受支持分支。
7. **回填跟踪表**：PR 链接、CI、reviewer、合并 commit、发布版本。

```bash
gh repo fork <owner>/<repo> --clone
cd <repo>
git checkout -b security/<cwe>-<short>
# 修改 + 测试
git commit -s -m "Fix <CWE>: <short description>"
git push -u origin security/<cwe>-<short>
gh pr create --title "Fix <CWE>: ..." --body-file ../../templates/PR_TEMPLATE.md
```

PR 模板见 [templates/PR_TEMPLATE.md](templates/PR_TEMPLATE.md)。

## C. 私密披露 + 内部补丁（第三方无修复/无响应）

适用于：停维护仓库、无安全渠道、修复提交不存在或不可用。

1. **走私密渠道**：GitHub Security Advisory / 维护者邮箱 / 项目安全策略；不要先开公开 issue。
2. **报告内容**：受影响版本、修复提交（如有）、影响、复现（私有）、建议修复、披露时间。
3. **协调披露**：默认 90 天；期间准备补丁、CVE 申请（如需要）、公告。
4. **内部补丁**：维护 fork，打最小补丁，内部发布并记录；跟踪上游 PR，后续 rebase。
5. **公开**：披露日后再公开细节；公告中给缓解措施和升级路径。

报告模板见 [templates/SECURITY_REPORT_TEMPLATE.md](templates/SECURITY_REPORT_TEMPLATE.md)。

## D. 内部 fork / backport（升级受阻时）

- 建立 vendor fork，保留上游 remote；补丁单独 commit，便于 rebase。
- 记录补丁差异、适用版本、到期复核时间。
- 每次上游发版检查是否已包含修复；包含后切回官方版本。
- 回填跟踪表“合入路径=内部补丁”，并标注上游 PR/Issue。

Backport 清单见 [templates/BACKPORT_CHECKLIST.md](templates/BACKPORT_CHECKLIST.md)。

## 状态与验收

| 状态 | 含义 |
| --- | --- |
| 待核对 | 尚未确认修复版本/使用版本 |
| 已确认 | 已确认受影响且已知修复提交/路径；目标发布版本待填 |
| 已提 PR | 上游/内部 PR 已提交 |
| 已合入 | 已合并到目标分支 |
| 已发布 | 已进入发布版/tag |
| 内部补丁 | 升级受阻，使用 fork 补丁 |
| 接受风险 | 有业务理由，记录批准人 |

验收证据：目标版本/tag、PR/commit、CI、测试记录、SBOM、发布记录。没有这些，不要把状态改成“已修复”。

## 跟踪表怎么用

- `upstream_merge_tracker.xlsx`：453 组，预填修复提交、合入路径、SLA 截止日期。
- 每组只建一个工单；同组多条样本共用修复提交。
- 目前预判：30 组走“上游 PR/依赖升级”（应用/平台），423 组走“依赖升级/内部补丁”。
- 修复提交来自历史 CVE，**必须核对是否已进入发布版**，不能假定已修复。

## 指标

- 按优先级：已确认/已提 PR/已合入/已发布 的组数。
- 平均确认时间、PR 合入时间、发布覆盖时间。
- 依赖升级覆盖率、内部补丁存量。
- 上游无响应/披露中的组数。

## 关键约束

- 本工作区不能直接向 420 个仓库推送；必须有维护权或 fork。
- 未公开漏洞不要公开利用细节；先走私密披露。
- 升级优先于重复造补丁；补丁优先于“接受风险”。
- 所有状态变更必须有证据，不伪造“已修复”。
