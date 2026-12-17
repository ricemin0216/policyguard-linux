# Internal fork backport: apache/inlong

- 漏洞：CVE-2023-43668 / CWE-502 / 样本 10-041
- 上游修复提交（数据集）：`46c4e96a8483`
- 补丁来源提交：`46c4e96a84839bd540f47c659c9d8576e393da02`
- 父提交（base）：`b30161e1ce96a8349472a32a33eb4b41caa1442a`
- 提交日期：2023-07-31T12:42:14.000+08:00
- 分支：`policyguard/CVE-2023-43668-46c4e96a`
- 建议 tag：`policyguard-CVE-2023-43668-46c4e96a`
- 补丁：`46c4e96a.patch`（SHA256 `5e1d5e3d0236bcc36ff2fb7067c844872f713739a4c3a680eb9bab65f7545370`）

## 变更文件

- `inlong-manager/manager-pojo/src/main/java/org/apache/inlong/manager/pojo/sink/mysql/MySQLSinkDTO.java`
- `inlong-manager/manager-pojo/src/test/java/org/apache/inlong/manager/pojo/sink/mysql/MySQLSinkDTOTest.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin b30161e1ce96a8349472a32a33eb4b41caa1442a   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2023-43668-46c4e96a FETCH_HEAD
git am --3way 46c4e96a.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2023-43668-46c4e96a
git tag policyguard-CVE-2023-43668-46c4e96a && git push origin policyguard-CVE-2023-43668-46c4e96a
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
