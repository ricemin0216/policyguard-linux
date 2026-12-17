# Internal fork backport: jas-/node-libnmap

- 漏洞：CVE-2018-16461 / CWE-78 / 样本 03-103
- 上游修复提交（数据集）：`c235b24b0342`
- 补丁来源提交：`c235b24b0342e12a5dbf502f89daabe95883b6c8`
- 父提交（base）：`49b72239b144ab7ffdf673b62e18bfd0760948f6`
- 提交日期：2018-10-21T23:19:20.000Z
- 分支：`policyguard/CVE-2018-16461-c235b24b`
- 建议 tag：`policyguard-CVE-2018-16461-c235b24b`
- 补丁：`c235b24b.patch`（SHA256 `c2a668b6d3ddb7077f6d5af41ee63307d6652b6bf65a95da263ebd2afc2efe18`）

## 变更文件

- `lib/classes/tools.js`
- `package.json`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 49b72239b144ab7ffdf673b62e18bfd0760948f6   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-16461-c235b24b FETCH_HEAD
git am --3way c235b24b.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-16461-c235b24b
git tag policyguard-CVE-2018-16461-c235b24b && git push origin policyguard-CVE-2018-16461-c235b24b
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
