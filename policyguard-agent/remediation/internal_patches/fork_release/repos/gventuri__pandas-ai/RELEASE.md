# Internal fork backport: gventuri/pandas-ai

- 漏洞：CVE-2023-39660 / CWE-94 / 样本 03-051
- 上游修复提交（数据集）：`3aac79be8fc1`
- 补丁来源提交：`3aac79be8fc1d18b53d66a566adddbbdd2b38ad5`
- 父提交（base）：`b452b3b878ec1f5552472a857a7a6e11c61381b1`
- 提交日期：2023-07-29T01:29:40.000+02:00
- 分支：`policyguard/CVE-2023-39660-3aac79be`
- 建议 tag：`policyguard-CVE-2023-39660-3aac79be`
- 补丁：`3aac79be.patch`（SHA256 `383360dd7834b8919d494e7c82dfced055b215f6a65d81d354bda75f33687d23`）

## 变更文件

- `pandasai/__init__.py`
- `tests/test_pandasai.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin b452b3b878ec1f5552472a857a7a6e11c61381b1   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2023-39660-3aac79be FETCH_HEAD
git am --3way 3aac79be.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2023-39660-3aac79be
git tag policyguard-CVE-2023-39660-3aac79be && git push origin policyguard-CVE-2023-39660-3aac79be
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：2 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
