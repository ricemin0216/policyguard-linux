# Internal fork backport: apache/activemq-artemis

- 漏洞：CVE-2015-3208 / CWE-611 / 样本 10-059
- 上游修复提交（数据集）：`48d9951d879e`
- 补丁来源提交：`48d9951d879e0c8cbb59d4b64ab59d53ef88310d`
- 父提交（base）：`879f4a6bb3b15dfc3d00bcde2d982194bd2dadc4`
- 提交日期：2015-05-21T13:00:11.000+01:00
- 分支：`policyguard/CVE-2015-3208-48d9951d`
- 建议 tag：`policyguard-CVE-2015-3208-48d9951d`
- 补丁：`48d9951d.patch`（SHA256 `73cf040fea7bf486718dce580d55aa33ee037f4ddc665c543f28f9a13cfb7d45`）

## 变更文件

- `artemis-selector/src/main/java/org/apache/activemq/artemis/selector/filter/XalanXPathEvaluator.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 879f4a6bb3b15dfc3d00bcde2d982194bd2dadc4   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2015-3208-48d9951d FETCH_HEAD
git am --3way 48d9951d.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2015-3208-48d9951d
git tag policyguard-CVE-2015-3208-48d9951d && git push origin policyguard-CVE-2015-3208-48d9951d
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
