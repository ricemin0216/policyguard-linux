# Release Gate CI 执行记录

- 更新时间：2026-12-14T16:56:37+00:00
- 入口：各 fork 的 `policyguard/ci-<suffix>` 分支，push 触发 `policyguard-backport.yml`（GitHub Actions，默认 ubuntu-latest，按仓库覆盖 ubuntu-22.04 / windows-latest，timeout 20 分钟）
- 脚本：`release_gate/run_repo_tests.sh` 通用模板；`OVERRIDES` 按仓库固定旧工具链/测试命令/受限口径（见逐仓库备注）
- 过程：首轮 28/28 运行（4 成功 / 24 失败）；逐仓修复 CI 工具链与测试配置后 24 成功 / 4 失败；修正 3 个补丁回归（node-df、access-policy、ipycache）的 backport 并重跑；wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁后通过。
- 注：CI 分支 = 已校验 backport 分支 + gate workflow/脚本提交；不改动 backport 分支与 tag。

## 汇总

| 指标 | 数量 |
| --- | --- |
| completed:success | 28 |

## 结论与失败原因

- 首轮：4/28 通过、24/28 失败（多为旧工具链/测试依赖与当前 runner 不兼容）。
- 最终：通过 28/28；未通过 0/28。
- 3 个补丁回归（node-df、access-policy、ipycache）已通过修正 backport 解决并重跑通过；wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁（Maven Central 依赖 + 标准 Axis2/Axiom 等替身）后通过（非完整 Maven 构建/测试）。
- 通过口径：仓库测试/定向测试/语法级/编译级/本机冒烟（受限范围见逐仓库备注）；语法级、编译级与冒烟不等于完整测试，CI 通过也不等于漏洞已修复。
- 待办：WSO2 仓库恢复后需重跑原始 Maven 构建/测试（见 `release_gate/WSO2_RERUN_TODO.md`）；当前 wso2 仅编译级门禁。
- 通过列表：KBNLresearch/digger, KyleRoss/windows-cpu, TRomesh/ffmpegdotjs, Tencent/MedicalNet, TupleAustin/access-policy, UmbraEngineering/ps, Wechat-Group/WxJava, adi928/ipycache, adriano-di-giovanni/node-df, ansible/ansible, apache/activemq-artemis, apache/inlong, cvandeplas/pystemon, eggjs/egg-scripts, garimpeiro-it/node-key-sender, gventuri/pandas-ai, jas-/node-libnmap, korzio/djv, michaelschwarz/Ajax.NET-Professional, mikeerickson/cd-messenger, mooz/node-pdf-image, neo4j-contrib/neo4j-apoc-procedures, nuxeo/richfaces, pytorch/pytorch, rohe/pysaml2, stevemao/git-dummy-commit, tuhh-softsec/Vul4J, wso2/carbon-analytics-common

| 未通过仓库 | 原因摘要 |
| --- | --- |
| - | 无（28/28 通过；受限口径见逐仓库备注） |

## 逐仓库

| 仓库 | Gate 分支 | 门禁口径/备注 | 状态 | 结论 | 失败步骤 | Run |
| --- | --- | --- | --- | --- | --- | --- |
| KBNLresearch/digger | `policyguard/ci-CVE-2021-44556-6697d126` | 语法检查 remove_leading_place.py（无测试） | completed | success | - | [#2](https://github.com/ricemin0216/digger/actions/runs/49320478269) |
| KyleRoss/windows-cpu | `policyguard/ci-CVE-2017-1000219-b75e19aa` | Windows runner 语法检查（无测试脚本；require 需管理员） | completed | success | - | [#3](https://github.com/ricemin0216/windows-cpu/actions/runs/49324128689) |
| TRomesh/ffmpegdotjs | `policyguard/ci-CVE-2021-23376-dae86876` | 语法检查 index.js（测试缺媒体 fixture） | completed | success | - | [#2](https://github.com/ricemin0216/ffmpegdotjs/actions/runs/49320245813) |
| Tencent/MedicalNet | `policyguard/ci-CVE-2025-13714-1679f7ce` | 语法检查 model.py（无测试） | completed | success | - | [#1](https://github.com/ricemin0216/MedicalNet/actions/runs/49313834616) |
| TupleAustin/access-policy | `policyguard/ci-CVE-2020-7674-b5b12e22` | npm test（含 backport 修正） | completed | success | - | [#3](https://github.com/ricemin0216/access-policy/actions/runs/49334153830) |
| UmbraEngineering/ps | `policyguard/ci-CVE-2018-16460-47e6f381` | 语法检查 lib/index.js（无测试脚本） | completed | success | - | [#2](https://github.com/ricemin0216/ps/actions/runs/49320716147) |
| Wechat-Group/WxJava | `policyguard/ci-CVE-2018-20318-6272639f` | JDK 8 定向 WxCryptUtilTest | completed | success | - | [#2](https://github.com/ricemin0216/WxJava/actions/runs/49321044924) |
| adi928/ipycache | `policyguard/ci-CVE-2019-7539-c73a7267` | Python 3.8 + IPython 3.2.3 + nose（含 backport 修正） | completed | success | - | [#5](https://github.com/ricemin0216/ipycache/actions/runs/49334105354) |
| adriano-di-giovanni/node-df | `policyguard/ci-CVE-2019-15597-72bcceab` | npm test（含 backport 修正） | completed | success | - | [#3](https://github.com/ricemin0216/node-df/actions/runs/49334056318) |
| ansible/ansible | `policyguard/ci-CVE-2021-3583-8aa850e3` | Python 3.9 定向 test_templar.py | completed | success | - | [#2](https://github.com/ricemin0216/ansible/actions/runs/49320943711) |
| apache/activemq-artemis | `policyguard/ci-CVE-2015-3208-48d9951d` | JDK 8 + Maven 3.6.3 定向 artemis-selector | completed | success | - | [#3](https://github.com/ricemin0216/artemis/actions/runs/49324533307) |
| apache/inlong | `policyguard/ci-CVE-2023-43668-46c4e96a` | JDK 8 定向 MySQLSinkDTOTest | completed | success | - | [#2](https://github.com/ricemin0216/inlong/actions/runs/49321148790) |
| cvandeplas/pystemon | `policyguard/ci-CVE-2021-27213-dbeb87af` | 语法检查 pystemon/config.py（无测试） | completed | success | - | [#2](https://github.com/ricemin0216/pystemon/actions/runs/49320572626) |
| eggjs/egg-scripts | `policyguard/ci-CVE-2018-3786-b98fd03d` | Node 14 定向 start.test.js + egg-scripts.test.js（fixture 依赖 + egg-cluster 1.24；ts fixture 因 TS2.9/新 @types 排除） | completed | success | - | [#7](https://github.com/ricemin0216/scripts/actions/runs/49330162543) |
| garimpeiro-it/node-key-sender | `policyguard/ci-CVE-2020-7627-bea7d317` | 通用测试脚本 | completed | success | - | [#1](https://github.com/ricemin0216/node-key-sender/actions/runs/49313515619) |
| gventuri/pandas-ai | `policyguard/ci-CVE-2023-39660-3aac79be` | Python 3.11 pytest（补齐测试/可选依赖） | completed | success | - | [#4](https://github.com/ricemin0216/pandas-ai/actions/runs/49325124327) |
| jas-/node-libnmap | `policyguard/ci-CVE-2018-16461-c235b24b` | nmap 本机 127.0.0.1 扫描冒烟（仓库测试连外网 scanme.nmap.org） | completed | success | - | [#3](https://github.com/ricemin0216/libnmap/actions/runs/49324176729) |
| korzio/djv | `policyguard/ci-CVE-2020-28464-c2a5adef` | Node 12 jasmine + lint（2017 测试集快照） | completed | success | - | [#3](https://github.com/ricemin0216/djv/actions/runs/49324392975) |
| michaelschwarz/Ajax.NET-Professional | `policyguard/ci-CVE-2021-43853-c89e39b9` | 语法检查 AjaxPro/core.js（.NET Framework 不适用 Linux） | completed | success | - | [#2](https://github.com/ricemin0216/Ajax.NET-Professional/actions/runs/49320380110) |
| mikeerickson/cd-messenger | `policyguard/ci-CVE-2020-7675-cbdf7d8c` | 通用测试脚本 | completed | success | - | [#1](https://github.com/ricemin0216/cd-messenger/actions/runs/49313672965) |
| mooz/node-pdf-image | `policyguard/ci-CVE-2020-8132-15c13846` | mocha（poppler + imagemagick） | completed | success | - | [#3](https://github.com/ricemin0216/node-pdf-image/actions/runs/49324439516) |
| neo4j-contrib/neo4j-apoc-procedures | `policyguard/ci-CVE-2018-1000820-45bc09c8` | JDK 8 Gradle XmlTest | completed | success | - | [#2](https://github.com/ricemin0216/neo4j-apoc-procedures/actions/runs/49321189192) |
| nuxeo/richfaces | `policyguard/ci-CVE-2013-4521-6cbad2a6` | JDK 8 + Maven 3.6.3 framework/impl（去重 pom / 移除旧 JS 插件） | completed | success | - | [#5](https://github.com/ricemin0216/richfaces-3.3/actions/runs/49328524037) |
| pytorch/pytorch | `policyguard/ci-CVE-2026-24747-167ad09b` | 语法检查补丁相关文件（全量构建超范围） | completed | success | - | [#1](https://github.com/ricemin0216/pytorch/actions/runs/49314071587) |
| rohe/pysaml2 | `policyguard/ci-CVE-2016-10149-6e09a25d` | Python 3.8 + pytest 3.10.1（faketime 2016-11；定向 test_03/43/51；全量 568 过 / 6 环境失败） | completed | success | - | [#7](https://github.com/ricemin0216/pysaml2/actions/runs/49330212648) |
| stevemao/git-dummy-commit | `policyguard/ci-CVE-2018-3785-71ab972f` | ava（补 git identity） | completed | success | - | [#3](https://github.com/ricemin0216/git-dummy-commit/actions/runs/49324220930) |
| tuhh-softsec/Vul4J | `policyguard/ci-CVE-2016-6798-fb2719e8` | JDK 8 定向 XSSAPIImplTest | completed | success | - | [#3](https://github.com/ricemin0216/Vul4J/actions/runs/49324604579) |
| wso2/carbon-analytics-common | `policyguard/ci-CVE-2020-12719-a519819c` | JDK 8 javac 编译 event-publisher.core（Maven Central 依赖 + 标准 Axis2/Axiom 等替身；WSO2 Nexus Cloudflare 403，非完整 Maven 构建/测试） | completed | success | - | [#3](https://github.com/ricemin0216/carbon-analytics-common/actions/runs/49339550150) |

说明：CI 结果独立于 `verify_published.py`；失败需按日志区分环境/外部阻塞与补丁回归（本表已标注）；补丁回归应先修正 backport；通过 CI 也不等于漏洞已修复，仍需内部发布与业务回归。
