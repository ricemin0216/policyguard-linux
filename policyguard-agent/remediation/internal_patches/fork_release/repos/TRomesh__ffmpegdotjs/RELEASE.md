# Internal fork backport: TRomesh/ffmpegdotjs

- 漏洞：CVE-2021-23376 / CWE-78 / 样本 03-029
- 上游修复提交（数据集）：`dae868764d64`
- 补丁来源提交：`dae868764d6418dac081ed1aa84c636645ba6adb`
- 父提交（base）：`b7395daf0bdcb81218340427eb7073cdd28462af`
- 提交日期：2022-04-01T13:49:41.000+01:00
- 分支：`policyguard/CVE-2021-23376-dae86876`
- 建议 tag：`policyguard-CVE-2021-23376-dae86876`
- 补丁：`dae86876.patch`（SHA256 `7523b1bd74cd56743825fb6ddc24d569a15fb1be245855c133e37cdddbf68041`）

## 变更文件

- `index.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin b7395daf0bdcb81218340427eb7073cdd28462af   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2021-23376-dae86876 FETCH_HEAD
git am --3way dae86876.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2021-23376-dae86876
git tag policyguard-CVE-2021-23376-dae86876 && git push origin policyguard-CVE-2021-23376-dae86876
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
