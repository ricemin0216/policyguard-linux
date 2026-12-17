# Internal fork backport: stevemao/git-dummy-commit

- 漏洞：CVE-2018-3785 / CWE-78 / 样本 03-007
- 上游修复提交（数据集）：`71ab972fc7cd`
- 补丁来源提交：`71ab972fc7cd5f49b15a9eb82b9df2e41100d391`
- 父提交（base）：`927a226f2419f16aac4335a080b392edbc10c27d`
- 提交日期：2019-04-02T15:58:38.000+02:00
- 分支：`policyguard/CVE-2018-3785-71ab972f`
- 建议 tag：`policyguard-CVE-2018-3785-71ab972f`
- 补丁：`71ab972f.patch`（SHA256 `1bc4ae96bde568c6b661a4e350154eb18ad2135e730c1b8aa38ebcdc1dc519b7`）

## 变更文件

- `index.js`
- `package.json`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 927a226f2419f16aac4335a080b392edbc10c27d   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-3785-71ab972f FETCH_HEAD
git am --3way 71ab972f.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-3785-71ab972f
git tag policyguard-CVE-2018-3785-71ab972f && git push origin policyguard-CVE-2018-3785-71ab972f
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
