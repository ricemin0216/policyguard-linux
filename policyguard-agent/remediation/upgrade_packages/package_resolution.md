# 23 个未定位包名的处置结果

日期：2026-12-10

依据：静态审查给出的受影响模块路径 + Maven Central / npm / PyPI 实际坐标核对。
没有公开库坐标的应用标为“应用自身”，走源码/内部补丁，不做依赖升级。

- 新填库包名：17
- 判定应用自身：6
- 仍未解决：0
- 资产盘点同步：{'已补包名': 15, '应用自身': 3}

| 仓库 | 包名 | 生态 | 目标版本 | 来源 | 备注 |
| --- | --- | --- | --- | --- | --- |
| apache/tika | org.apache.tika:tika-core; org.apache.tika:tika-parser-miscoffice-module | Maven | 3.3.2 | Maven Central 坐标核对 | 覆盖 10-022 与 10-047；两个模块均需升级到 3.3.2 |
| alanshaw/markdown-pdf | markdown-pdf | npm | v9.0.0 | npm registry 核对 | npm 最新 11.0.0；目标 v9.0.0 为修复 tag |
| apache/lucene-solr | org.apache.solr:solr-core | Maven | 4.1.0 | Maven Central 坐标核对 | 目标 4.1 规范化为 4.1.0（4.1 目录不存在） |
| bcgit/bc-java | org.bouncycastle:bcprov-jdk15on | Maven | 1.60 | Maven Central 坐标核对 | core 模块对应 bcprov；1.60 已发布 |
| BigBadaboom/androidsvg | com.caverock:androidsvg | Maven | Release_1.3 | Maven Central 坐标核对 | Release_1.3 对应制品版本 1.3 |
| binary-husky/gpt_academic | （应用自身） | 应用 | version3.74 | 无公开库坐标 | GPT Academic 为应用；按修复提交修复 Cookie 反序列化 |
| celery/celery | celery | PyPI | 5.2.2 | PyPI 核对 | 5.2.2 已发布 |
| CycloneDX/cyclonedx-core-java | org.cyclonedx:cyclonedx-core-java | Maven | 11.0.1 | Maven Central 坐标核对 | 目标 tag 规范化为 11.0.1 |
| diffplug/spotless | com.diffplug.spotless:spotless-plugin-gradle | Maven | 1.20.0; 3.20.0 | Maven Central 坐标核对 | 3.20.0 为插件版本；受影响代码在 spotless-lib-extra（1.20.0） |
| eXist-db/exist | org.exist-db:exist-core | Maven | eXist-5.1.0 | Maven Central 坐标核对 | 5.1.0 已发布 |
| facebook/buck | （应用自身） | 应用 | 2018.06.25.01 | 无公开库坐标 | Buck 构建工具；按源码补丁修复 |
| facebook/create-react-app | react-dev-utils | npm | 1.0.4; 2.0.2; 3.1.2; 4.2.2 | npm registry 核对 | 受影响包为 monorepo 内 react-dev-utils |
| FusionAuth/fusionauth-samlv2 | io.fusionauth:fusionauth-samlv2 | Maven | 0.5.4 | 仓库模块坐标；Central 未检索到 | 0.5.4 未在 Maven Central 检索到，按源码发布核对 |
| h2database/h2database | com.h2database:h2 | Maven | 2.0.202 | Maven Central 坐标核对 | 2.0.202 已发布 |
| kovidgoyal/calibre | （应用自身） | 应用 | v6.10.0 | 无公开库坐标 | Calibre 桌面应用；PyPI calibre 非本项目 |
| mapfish/mapfish-print | org.mapfish.print:print-lib | Maven | release/3.25.0 | Maven Central 坐标核对 | 3.25.0 未在 Central 发布（最新 3.22.0），按源码 tag 核对 |
| RS485/LogisticsPipes | （应用自身） | 应用 | 0.10.0.71 | 无公开库坐标 | Forge 模组；按源码补丁修复 |
| spring-projects/spring-amqp | org.springframework.amqp:spring-amqp | Maven | 1.7.4.RELEASE | Maven Central 坐标核对 | 目标 1.7.4 规范化为 1.7.4.RELEASE |
| spring-projects/spring-batch | org.springframework.batch:spring-batch-core | Maven | 4.2.4.RELEASE | Maven Central 坐标核对 | 受影响模块为 spring-batch-core |
| spring-projects/spring-integration | org.springframework.integration:spring-integration-xml | Maven | 6.1.2 | Maven Central 坐标核对 | 受影响模块为 spring-integration-xml；去掉 v 前缀 |
| tensorflow/tensorflow | tensorflow | PyPI | 2.7.0 | PyPI 核对 | 受影响的 Python 包为 tensorflow；v2.7.0 去掉 v 前缀 |
| triplea-game/triplea | （应用自身） | 应用 | 2026-09.16.15781 | 无公开库坐标 | TripleA 游戏应用；按源码补丁修复 |
| zmister2016/mrdoc | （应用自身） | 应用 | v0.9.3 | 无公开库坐标 | MrDoc 应用；按源码补丁修复 |
