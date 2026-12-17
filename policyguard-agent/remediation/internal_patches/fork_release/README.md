# 28 个内部补丁的 fork 发布包

日期：2026-12-11（2026-12-14 更新 fork 映射与批次配置）

状态：**发布包、映射与 28 个 GitHub fork（ricemin0216）已就绪；Wave 1–4 全部 28 个 backport 分支+tag 已推送并校验通过（28/28），fork 内 PR 28/28 已创建（Vul4J 因 fork main 与补丁历史无共同祖先，改以共享 Sling 历史的 `VUL4J-24` 为 base）；3 个补丁回归已修正 backport 并重跑；wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁后通过，Release gate CI **28/28 通过**（受限口径见报告）**。本目录提供逐仓库分支包、发布索引、fork 映射、发布脚本和本地端到端验证记录。

## 结果

| 项 | 结果 |
| --- | ---: |
| 发布包 | 28/28 |
| 父提交定位 | 28/28（GitHub 提交页解析，缓存于 `cache/`） |
| 父快照应用 `git apply --check` + `git apply` | 28/28 |
| 语法检查 | 36 个文件，0 警告（Python/JS/PHP；Java 无本地编译器跳过） |
| fork 映射 | 28/28（`git@github.com:ricemin0216/<canonical-repo>.git`，无占位符） |
| 发布批次 | Wave 1 14 / Wave 2 7 / Wave 3 6 / Wave 4 1 |
| fork 可达性 preflight | 28/28（2026-12-14 已创建 ricemin0216 fork，只读探测） |
| 真实 fork 推送 | Wave 1 14/14 + Wave 2 7/7 + Wave 3 6/6 + Wave 4 1/1（分支+tag；verify 28/28，全部推送完成） |
| fork 内 PR（Wave 1–4） | 28/28 已创建（`wave1_pr_results.json` 14、`wave2_pr_results.json` 7、`wave3_pr_results.json` 6、`wave4_pr_results.json` 1；Vul4J base=VUL4J-24） |
| Release gate CI（调优+backport 修正+javac 编译门禁） | 28/28 已运行：**28 success / 0 failure**。首轮 4/24 → 逐仓调优 24/4 → 3 个补丁回归（`adriano-di-giovanni/node-df`、`TupleAustin/access-policy`、`adi928/ipycache`）修正 backport 后通过 → `wso2/carbon-analytics-common` 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁（Maven Central 依赖 + 标准 Axis2/Axiom 替身，非完整 Maven 构建/测试）后通过；受限口径详见 `release_gate/GATE_CI_REPORT.md` |
| 发布脚本本地端到端 | 1/1（ipycache，分支 + tag 推送到临时 bare 仓库） |
| 发布后校验脚本 | 1/1（分支/tag/父提交/patch-id 全部一致） |
| CI 门禁模板 | GitHub Actions + GitLab CI + 通用测试脚本 |

4 个补丁来自 merge commit，已改用补丁自身的来源提交父节点作为 base，而不是 merge 的第一个父节点：

| 仓库 | 数据集修复提交 | 补丁来源 | base |
| --- | --- | --- | --- |
| garimpeiro-it/node-key-sender | bea7d317576e | 07f00574 | 795eafea |
| korzio/djv | c2a5adef47a5 | 48fe9544 | 5227a063 |
| mikeerickson/cd-messenger | cbdf7d8c0646 | f59ae545 | f0ebcfff |
| TupleAustin/access-policy | b5b12e22887a | 9f6301fd | 64d9bdbc |

## 文件

- `release_index.xlsx` / `release_index.csv`：28 行发布索引（CVE、修复提交、补丁来源、父提交、分支、SHA256、验证结果、状态）。
- `release_index.json`：发布脚本使用的主数据。
- `repos/<owner__repo>/`：每组的 `*.patch`、`metadata.json`、`RELEASE.md`、`SHA256SUMS`。
- `publish_internal_fork.py`：推送脚本，默认 dry-run，`--execute` 才推送；`--wave N` 按批次过滤。
- `verify_published.py`：只读校验已推送分支（存在性、tag、父提交、patch-id）。
- `release_gate/`：CI 门禁模板、通用测试脚本、28 组 CI 计划。
- `fork_push_config.json`：fork 目标配置（`owner`/`host`/`protocol`）；换账号、组织或改用 HTTPS 时改这里。
- `upstream_repos.json`：28 个上游当前规范名快照（2026-12-14 探测；8 个已更名/迁移）。
- `fork_remotes.csv`：28 行 fork 映射（repo、fork_url、upstream_url、upstream_canonical、wave、language、fork_exists、check_error、note）。
- `publish_waves.csv`：28 行发布批次（Wave 1–4）。
- `make_fork_remotes.py`：按配置生成映射和批次；`--check` 只读探测 fork 可达性并写 `fork_preflight.json`。
- `gh_fork_commands.txt`：按当前映射生成的 28 条 `gh repo fork <upstream> --clone=false` 命令。
- `fork_preflight.json`：最近一次 fork 可达性探测结果（当前 28/28）。
- `publish_results.json`：Wave 1 推送结果（14/14 published）；Wave 2 见 `wave2_publish_results.json`（7/7），Wave 3 见 `wave3_publish_results.json`（6/6；wso2 首次因 Windows 长路径失败，`publish_internal_fork.py` 已启用 `core.longpaths` 后补推成功），Wave 4 见 `wave4_publish_results.json`（1/1）。
- `verify_results.json`：Wave 1 校验结果（14/14 verified）；Wave 2 见 `wave2_verify_results.json`（7/7），Wave 3 见 `wave3_verify_results.json`（6/6），Wave 4 见 `wave4_verify_results.json`（1/1）；`verify_published.py` 已支持多提交补丁（如 access-policy 3 个提交）。
- `wave1_pr_results.json` / `wave2_pr_results.json` / `wave3_pr_results.json` / `wave4_pr_results.json`：各 Wave 在各自 fork 内创建的 PR 记录（14 + 7 + 6 + 1 条；Wave 3 的 Vul4J 默认 main 无共同历史 422，改以 `VUL4J-24` 为 base 创建成功）。
- `release_gate/rollout_gate_ci.py`、`release_gate/gate_results.json`、`release_gate/GATE_CI_REPORT.md`：Release gate CI 执行脚本、28 仓结果与报告（首轮 4 success / 24 failure → 逐仓调优 24 success / 4 failure → 3 个补丁回归修正 backport 后 27 success / 1 failure → wso2 改用 javac 编译门禁后 **28/28 通过**；CI 分支 `policyguard/ci-*` 不改动 backport 分支/tag）。
- `backport_fix_results.json`：3 个补丁回归的 backport 修正提交/新旧 tip/复验结果；3 个 bundle 的补丁文件含“上游修复提交 + PolicyGuard 修正提交”多提交补丁，`verify_published.py` 复验 3/3 verified。
- `fork_remotes.example.csv`：旧的 fork 地址映射模板（占位符，仅作参考）。
- `coordination/`：28 组 fork 协调手册、跟踪表、onboarding 模板、通知模板。
- `make_fork_release.py`：重新生成发布包（父提交解析、父快照应用、语法检查）。
- `cache/`：提交页解析缓存，可删除后重抓。

## 发布步骤

0. 生成/更新映射与批次（当前已生成；改配置后重跑）：

```powershell
python make_fork_remotes.py            # 生成 fork_remotes.csv 与 publish_waves.csv
python make_fork_remotes.py --check    # 只读探测 fork 是否可达，写 fork_preflight.json
```

1. 在 GitHub 上为 28 个上游创建 fork（当前配置 owner=`ricemin0216`）：**已完成（2026-12-14，28/28 创建，`--check` 28/28 可达）**；迁移或更换 owner 时按下面重新创建：

- 按 `fork_remotes.csv` 的 `upstream_url` 逐个打开仓库点 Fork（已安装 `gh` 时可 `gh repo fork <owner>/<repo> --clone=false`）。
- 8 个上游已更名/迁移（见 `upstream_repos.json`），fork 名按当前规范名：例如 `apache/activemq-artemis` → `artemis`、`eggjs/egg-scripts` → `scripts`、`rohe/pysaml2` → `pysaml2`、`nuxeo/richfaces` → `richfaces-3.3`。
- 创建完成后重跑 `python make_fork_remotes.py --check`，确认 28/28 可达再继续。

2. 先 dry-run，检查命令和校验和：

```powershell
python publish_internal_fork.py --wave 1   # 第 1 批 14 个，仅预览
python publish_internal_fork.py            # 全部 28 个，仅预览
```

3. 确认后按 Wave 推送分支和 tag：

```powershell
python publish_internal_fork.py --wave 1 --execute
python publish_internal_fork.py --wave 2 --execute
python publish_internal_fork.py --execute  # 或一次推送剩余全部
```

4. 结果写入 `publish_results.json`；只有 `status=published` 才表示分支已推到 fork。

5. 校验分支内容：

```powershell
python verify_published.py --only adi928/ipycache
python verify_published.py
```

6. 把 `release_gate/` 放到 fork 根目录，安装 GitHub/GitLab 工作流，跑测试和 SBOM；通过后再内部发布并回填 tracker。

## 约束

- fork 必须已经镜像 base 提交；脚本不会把上游完整历史推到 fork，缺少 base 会直接失败。
- 不 force push，不覆盖已有分支/tag；重名会失败，需要人工确认。
- `git am` 保留上游作者和提交说明；失败时回退 `git apply --index` 并生成 PolicyGuard 提交。
- 发布分支/tag 只是内部 backport 载体，**不等于已修复**；未通过构建和业务回归前不得关闭漏洞。
- fork URL 不要写 token；使用 SSH key、Git credential manager 或 CI secret。
- 补丁文件按原始字节保存：根目录 `.gitattributes` 对 `fork_release/repos/*/*.patch` 设 `-text`，避免跨平台换行归一化导致 SHA256 不一致（Ajax.NET-Professional、richfaces 两个补丁含 CRLF）。
- 上游发布包含修复后，切回官方版本并删除内部分支/tag。
