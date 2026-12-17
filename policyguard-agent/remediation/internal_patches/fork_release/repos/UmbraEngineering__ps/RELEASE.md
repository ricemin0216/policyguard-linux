# Internal fork backport: UmbraEngineering/ps

- 漏洞：CVE-2018-16460 / CWE-78 / 样本 03-079
- 上游修复提交（数据集）：`47e6f3815c45`
- 补丁来源提交：`47e6f3815c45ac491f0e9f08d3eeeed5217e97c4`
- 父提交（base）：`facfbce24c0dc5505edbae759f4bb991f2724979`
- 提交日期：2018-09-03T13:59:59.000-07:00
- 分支：`policyguard/CVE-2018-16460-47e6f381`
- 建议 tag：`policyguard-CVE-2018-16460-47e6f381`
- 补丁：`47e6f381.patch`（SHA256 `c643ad2d554b45fa295be299ea51a77ee6e9b91e40982ce8b5ba4910216d0c2f`）

## 变更文件

- `lib/index.js`
- `package.json`
- `readme.md`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin facfbce24c0dc5505edbae759f4bb991f2724979   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-16460-47e6f381 FETCH_HEAD
git am --3way 47e6f381.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-16460-47e6f381
git tag policyguard-CVE-2018-16460-47e6f381 && git push origin policyguard-CVE-2018-16460-47e6f381
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
