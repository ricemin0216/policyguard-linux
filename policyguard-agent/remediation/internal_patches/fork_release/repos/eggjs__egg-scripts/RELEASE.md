# Internal fork backport: eggjs/egg-scripts

- 漏洞：CVE-2018-3786 / CWE-78 / 样本 03-120
- 上游修复提交（数据集）：`b98fd03d1e3a`
- 补丁来源提交：`b98fd03d1e3aaed68004b881f0b3d42fe47341dd`
- 父提交（base）：`08f8ea9429ee9727f5047af856d41c67de8ba23c`
- 提交日期：2018-08-19T12:39:47.000+08:00
- 分支：`policyguard/CVE-2018-3786-b98fd03d`
- 建议 tag：`policyguard-CVE-2018-3786-b98fd03d`
- 补丁：`b98fd03d.patch`（SHA256 `aba679b934c30cf99da736dc99eaf372cc06f219635ce26b3016207c254db8c4`）

## 变更文件

- `.travis.yml`
- `appveyor.yml`
- `lib/cmd/start.js`
- `package.json`
- `test/start.test.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 08f8ea9429ee9727f5047af856d41c67de8ba23c   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-3786-b98fd03d FETCH_HEAD
git am --3way b98fd03d.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-3786-b98fd03d
git tag policyguard-CVE-2018-3786-b98fd03d && git push origin policyguard-CVE-2018-3786-b98fd03d
```

## 本地产物校验

- 父快照应用：通过（5 个文件）
- 语法检查：2 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
