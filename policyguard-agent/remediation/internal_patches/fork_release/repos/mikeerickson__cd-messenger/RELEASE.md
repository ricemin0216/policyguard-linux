# Internal fork backport: mikeerickson/cd-messenger

- 漏洞：CVE-2020-7675 / CWE-94 / 样本 03-023
- 上游修复提交（数据集）：`cbdf7d8c0646`
- 补丁来源提交：`f59ae545e8c381b6c9d66534275a656334161f63`
- 父提交（base）：`f0ebcfffec747bd455f74f8abebb779877676e24`
- 提交日期：2020-08-07T11:13:00.000+02:00
- 分支：`policyguard/CVE-2020-7675-cbdf7d8c`
- 建议 tag：`policyguard-CVE-2020-7675-cbdf7d8c`
- 补丁：`cbdf7d8c.patch`（SHA256 `c6b95d345c43af6425f022b6bf4e8e14380e844d8e21400a56f783ecf8ab56fe`）

## 变更文件

- `src/messenger-node.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin f0ebcfffec747bd455f74f8abebb779877676e24   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-7675-cbdf7d8c FETCH_HEAD
git am --3way cbdf7d8c.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-7675-cbdf7d8c
git tag policyguard-CVE-2020-7675-cbdf7d8c && git push origin policyguard-CVE-2020-7675-cbdf7d8c
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
