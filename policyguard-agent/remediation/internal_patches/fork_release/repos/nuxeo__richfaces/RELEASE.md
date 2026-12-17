# Internal fork backport: nuxeo/richfaces

- 漏洞：CVE-2013-4521 / CWE-502 / 样本 10-123
- 上游修复提交（数据集）：`6cbad2a6dcb7`
- 补丁来源提交：`6cbad2a6dcb70d3e33a6ce5879b1a3ad79eb1aec`
- 父提交（base）：`f3c55583955791580729f7abe19f71090f7c9be6`
- 提交日期：2013-11-07T11:55:52.000+01:00
- 分支：`policyguard/CVE-2013-4521-6cbad2a6`
- 建议 tag：`policyguard-CVE-2013-4521-6cbad2a6`
- 补丁：`6cbad2a6.patch`（SHA256 `f8c741c7a3398b85529e4c9c8d0ea58aaf7744cb4825ce58c62adb3b941886fd`）

## 变更文件

- `framework/impl/src/main/java/org/ajax4jsf/resource/LookAheadObjectInputStream.java`
- `framework/impl/src/main/java/org/ajax4jsf/resource/ResourceBuilderImpl.java`
- `framework/impl/src/main/java/org/ajax4jsf/resource/SerializableResource.java`
- `framework/impl/src/main/java/org/ajax4jsf/resource/UserResource.java`
- `framework/impl/src/main/resources/org/ajax4jsf/resource/resource-serialization.properties`
- `samples/richfaces-demo/src/main/java/org/richfaces/demo/media/MediaData.java`
- `samples/richfaces-demo/src/main/java/org/richfaces/demo/paint2d/PaintData.java`
- `ui/paint2D/src/main/java/org/richfaces/renderkit/html/Paint2DResource.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin f3c55583955791580729f7abe19f71090f7c9be6   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2013-4521-6cbad2a6 FETCH_HEAD
git am --3way 6cbad2a6.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2013-4521-6cbad2a6
git tag policyguard-CVE-2013-4521-6cbad2a6 && git push origin policyguard-CVE-2013-4521-6cbad2a6
```

## 本地产物校验

- 父快照应用：通过（8 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
