# Internal fork backport: mooz/node-pdf-image

- 漏洞：CVE-2020-8132 / CWE-94 / 样本 03-026
- 上游修复提交（数据集）：`15c13846a966`
- 补丁来源提交：`15c13846a966c8513e30aff58471163a872b3b6d`
- 父提交（base）：`5803471830e0227df33a4b645aefd6521ff441e0`
- 提交日期：2018-07-10T16:11:03.000+02:00
- 分支：`policyguard/CVE-2020-8132-15c13846`
- 建议 tag：`policyguard-CVE-2020-8132-15c13846`
- 补丁：`15c13846.patch`（SHA256 `c37f196a896bc55db3a5fc947a1386fca434d48f542810d26aa21c45b4ad78a9`）

## 变更文件

- `index.js`
- `package.json`
- `tests/test-main.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 5803471830e0227df33a4b645aefd6521ff441e0   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-8132-15c13846 FETCH_HEAD
git am --3way 15c13846.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-8132-15c13846
git tag policyguard-CVE-2020-8132-15c13846 && git push origin policyguard-CVE-2020-8132-15c13846
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：2 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
