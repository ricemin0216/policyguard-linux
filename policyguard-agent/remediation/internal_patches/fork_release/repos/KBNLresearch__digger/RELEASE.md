# Internal fork backport: KBNLresearch/digger

- 漏洞：CVE-2021-44556 / CWE-611 / 样本 10-136
- 上游修复提交（数据集）：`6697d1269d98`
- 补丁来源提交：`6697d1269d981e35e11f240725b16401b5ce3db5`
- 父提交（base）：`399d0d5f4d50d36cce74047cf32c3f93a745f698`
- 提交日期：2021-08-25T16:54:38.000+02:00
- 分支：`policyguard/CVE-2021-44556-6697d126`
- 建议 tag：`policyguard-CVE-2021-44556-6697d126`
- 补丁：`6697d126.patch`（SHA256 `4474841acf583d8bfec209cca9f27f7f43a30443b328e9d3cca979d5fecabb86`）

## 变更文件

- `remove_leading_place.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 399d0d5f4d50d36cce74047cf32c3f93a745f698   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2021-44556-6697d126 FETCH_HEAD
git am --3way 6697d126.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2021-44556-6697d126
git tag policyguard-CVE-2021-44556-6697d126 && git push origin policyguard-CVE-2021-44556-6697d126
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
