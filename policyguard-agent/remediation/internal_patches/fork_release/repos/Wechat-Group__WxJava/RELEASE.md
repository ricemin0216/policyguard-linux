# Internal fork backport: Wechat-Group/WxJava

- 漏洞：CVE-2018-20318 / CWE-611 / 样本 10-064
- 上游修复提交（数据集）：`6272639f02e3`
- 补丁来源提交：`6272639f02e397fed40828a2d0da66c30264bc0e`
- 父提交（base）：`9b6893161a459688d99b737d916ccacbc6bf34c7`
- 提交日期：2018-12-20T16:47:02.000+08:00
- 分支：`policyguard/CVE-2018-20318-6272639f`
- 建议 tag：`policyguard-CVE-2018-20318-6272639f`
- 补丁：`6272639f.patch`（SHA256 `2d3fdd5e559f8cf86e0d16e90d3b3ae26866036a583cc9a4fb8471232e8febec`）

## 变更文件

- `weixin-java-common/src/main/java/me/chanjar/weixin/common/util/crypto/WxCryptUtil.java`
- `weixin-java-common/src/test/java/me/chanjar/weixin/common/util/crypto/WxCryptUtilTest.java`
- `weixin-java-pay/src/main/java/com/github/binarywang/wxpay/bean/result/BaseWxPayResult.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 9b6893161a459688d99b737d916ccacbc6bf34c7   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-20318-6272639f FETCH_HEAD
git am --3way 6272639f.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-20318-6272639f
git tag policyguard-CVE-2018-20318-6272639f && git push origin policyguard-CVE-2018-20318-6272639f
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
