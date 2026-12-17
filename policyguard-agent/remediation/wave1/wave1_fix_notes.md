# 第一批严重修复工作包（20 条）

- 截止日期：2026-12-15（严重 SLA 7 天）
- 状态：待指派；owner 为建议路由，需组织确认。
- 上游补丁需由仓库维护者提交；本包用于分派、修复参考和验收。

## 1. 03-132 · apache/dolphinscheduler · CWE-94
- 文件:行：dolphinscheduler-api/src/main/java/org/apache/dolphinscheduler/api/controller/K8sNamespaceController.java:123
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-94 模板/YAML 注入(字符串模板拼出 ResourceQuota YAML 并应用到 K8s;上游映射 CWE-94)· K8s namespace 管理拼 YAML 未校验 · CVE-2023-49109
- 根因摘要：未修复根因:controller 123-127 接收用户参数并交给 service,service 用固定字符串模板(resourceYaml 60-68)经 replace(361-374)拼出 ResourceQuota YAML,再 yaml.loadAs+createOrReplace 应用到集群;参数未经 YAML 语义校验,可注入任意字段。
触发条件与静态路径:认证用户 POST /k8s/namespace(或 PUT 更新)带恶意参数 -> 123-127 -> genDefaultResourceYaml 361-374 字符串替换 -> K8sClientService:79 yaml.loadAs -> createOrReplace 应用恶意 YAML 到集群。
修复对应:8c01fcf 删除 limits 参数、updateNamespace 端点与全部 YAM
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 2. 10-136 · KBNLresearch/digger · CWE-611
- 文件:行：remove_leading_place.py:47
- 风险：严重；建议负责团队：Python 后端组；截止：2026-12-15
- 问题：CWE-611 XML 外部实体(表内与 NVD 一致)· OCR XML 用 lxml 默认 parser，未关闭实体解析 · CVE-2021-44556
- 根因摘要：【未修复根因】ocr_to_dict 用 lxml XMLParser 解析 OCR 返回的 XML，未关闭实体解析，恶意 XML 可展开外部实体。
【触发条件与静态路径】攻击者控制被 OCR 的 URL/内容 → 45-47 行创建 parser → 49 行 fromstring → 外部实体读取本地文件/DoS。
【修复对应】6697d126 在 47 行 XMLParser 增加 resolve_entities=False。
【证据边界】旧侧 47;数据集与补丁一致;NVD CWE-611 与表内一致。
- 修复策略：禁用 DTD 与外部实体；安全解析配置
- 验证：外部实体请求不发起；DTD 禁用
- 补丁要点：
  - 禁用 DOCTYPE/外部实体
  - 设置 XML 安全处理特性
  - 限制解析深度与实体扩展
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 3. 03-113 · strapi/strapi · CWE-89
- 文件:行：packages/strapi-admin/controllers/Auth.js:253
- 风险：严重；建议负责团队：Node/前端组；截止：2026-12-15
- 问题：CWE-943 NoSQL 注入(表内 CWE-89 为 SQL 注入方向,代码实际为 Mongo 查询操作符注入)· 密码重置 token 未强制字符串致任意账号接管 · CVE-2019-18818
- 根因摘要：未修复根因:resetPasswordToken 查询未将用户输入 code 强制为字符串(253),请求体可传对象({"$gt":""} 等 Mongo 操作符),findOne 将操作符当作查询条件匹配任意记录。
触发条件与静态路径:攻击者 POST /admin/auth/reset-password,code 为对象 → 251-253 query('administrator','admin').findOne({resetPasswordToken:code}) → 操作符匹配首条非空 token 的管理员 → 以攻击者新密码完成重置。
修复对应:e0424d4b 将两处(admin 253 / users-permissions 189)改为 ${code} 模板串强制字符串化,操作符注入失效。
证据边界:未运行 PoC;表内 CWE-89 与实际 NoSQL 注入(CWE-
- 修复策略：参数化查询/预编译；禁止字符串拼接 SQL
- 验证：注入 payload 不改变查询语义
- 补丁要点：
  - 改为参数化查询
  - 动态表名/列名走白名单
  - 补充注入回归用例
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 4. 03-013 · adi928/ipycache · CWE-94
- 文件:行：ipycache.py:118
- 风险：严重；建议负责团队：Python 后端组；截止：2026-12-15
- 问题：CWE-502 不安全反序列化(上游映射 CWE-94/77/78;代码实际方向 CWE-502,pickle __reduce__ 反序列化执行任意代码)· load_vars 无限制 pickle.load 缓存文件 · CVE-2019-7539
- 根因摘要：未修复根因:load_vars 以标准 pickle.load(f) 直接反序列化缓存文件;pickle 会按 __reduce__ 恢复任意全局函数/类,恶意 .pkl 可用 os.system 等载荷在加载时执行任意代码,公告称 A code injection issue was discovered in ipycache。
触发条件与静态路径:攻击者放置恶意缓存文件(malicious.pkl,__reduce__ 返回 (os.system, ('uname -a',)))→ %cache 魔法触发 load_vars(path, vars)→ 旧 118 cache = pickle.load(f) 反序列化 → find_class 加载 os.system 并调用 → 任意命令执行(新增测试 test_load_exploitPickle 即构造该载荷断言抛 Unpick
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 5. 03-012 · adriano-di-giovanni/node-df · CWE-94
- 文件:行：lib/index.js:41
- 风险：严重；建议负责团队：Node/前端组；截止：2026-12-15
- 问题：CWE-78 OS 命令注入(上游映射 CWE-94;代码实际方向 CWE-78)· options 无转义拼入 exec 命令串经 shell 执行 · CVE-2019-15597
- 根因摘要：未修复根因:df(aOptions, aCallback) 把用户可控选项(options.file、参数等)拼进 command 字符串后直接 exec(command),经系统 shell 解释;命令构造前无转义/校验,options 含 $(...)、反引号、;、& 等元字符即注入(公告:code injection exists ... by unsanitized input)。
触发条件与静态路径:攻击者控制 aOptions(如 file: 'x; touch /tmp/pwn' 或带 $(id) 的路径)→ df() 内 command 拼接(旧 32-39 区域,hunk 之上)→ 41 exec(command, callback) 经 shell 执行 → 元字符被展开,注入命令执行(RCE)。
修复对应:72bcceab 新增 escapeShell 把整条命令包进
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 6. 03-106 · alanshaw/markdown-pdf · CWE-94
- 文件:行：index.js:28
- 风险：严重；建议负责团队：Node/前端组；截止：2026-12-15
- 问题：CWE-79 XSS(表内 CWE-94 为数据集映射,代码方向为 HTML 直通渲染导致的脚本执行)· markdown-pdf 默认 html:true 渲染原生 HTML · CVE-2018-3770
- 根因摘要：未修复根因:index.js:28 默认 extend({html: true, breaks: true}) 开启 remarkable 的 html 选项,markdown 中嵌入的原生 HTML 与脚本未经清洗直接渲染进 phantomjs 页面。
触发条件与静态路径:不可信 markdown(含 <script>/事件属性) -> remarkable html:true 渲染(行28) -> HTML 注入 phantom 页面 -> 脚本执行(XSS,phantom 上下文可访问本地文件)。
修复对应:5a3d30d1 默认配置移除 html:true(仅 {breaks: true}),只有显式配置才启用 HTML,README 默认值同步,与 CVE 修复对应。
证据边界:未运行 PoC;EXCEL-ONLY 无父 SHA/快照,行号以补丁旧侧为准(行28 在 hunk 2
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 7. 03-034 · ansible/ansible · CWE-94
- 文件:行：lib/ansible/template/__init__.py:1066
- 风险：严重；建议负责团队：自动化平台组；截止：2026-12-15
- 问题：CWE-94 代码注入(unsafe 标记丢失致二次模板化注入;表内 CWE-94 一致)· ansible 模板补换行时丢失 unsafe 状态 · CVE-2021-3583
- 根因摘要：未修复根因:do_template 在 1066 行读取 unsafe 后立即 wrap_var,但 1095-1096 行 preserve_trailing_newlines 分支向 res 追加换行后未重新包装,返回的字符串失去 unsafe 标记;后续模块/循环对该值再次模板化时,攻击者植入的 Jinja 表达式被执行。
触发条件与静态路径:攻击者控制模板变量含 !unsafe 标记的注入内容 -> do_template 渲染 -> 1096 行补换行丢标记 -> 结果流入后续模板化环节 -> 代码注入。
修复对应:8aa850e3 把 unsafe 提取为局部变量,补换行分支内重新 wrap_var,unsafe 状态在两条路径上保持一致。
证据边界:未运行 PoC;结论为源码级静态证据;元数据 hunks 行号与补丁旧侧不一致(不同分支快照),已按补丁行号落位;父 SHA 缺
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 8. 10-059 · apache/activemq-artemis · CWE-611
- 文件:行：artemis-selector/src/main/java/org/apache/activemq/artemis/selector/filter/XalanXPathEvaluator.java:59
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-611 XML 实体处理不当(表内;该 CVE 已被 REJECTED,无 NVD CWE)· XPath 解析器未禁用外部实体,属防御性加固 · CVE-2015-3208(REJECTED)
- 根因摘要：【未修复根因】XalanXPathEvaluator 在过滤消息时用默认 DocumentBuilderFactory 解析输入 XML，仅设 namespaceAware，未关闭外部实体或 DOCTYPE，解析器会按消息内容抓取外部资源。
【触发条件与静态路径】攻击者发送带 XPath/selector 属性 XML 的消息 → evaluate → 61 行 newDocumentBuilder().parse(inputSource) → 展开外部实体 → 读取本地文件或发起 SSRF。
【修复对应】48d9951d(ActiveMQ6-112 Add defaults to the selector parser doc builder):把工厂创建抽到 createDocumentBuilder，设置 external-general-entities=false、externa
- 修复策略：禁用 DTD 与外部实体；安全解析配置
- 验证：外部实体请求不发起；DTD 禁用
- 补丁要点：
  - 禁用 DOCTYPE/外部实体
  - 设置 XML 安全处理特性
  - 限制解析深度与实体扩展
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 9. 03-059 · apache/airflow · CWE-94
- 文件:行：airflow/models/dag.py:778
- 风险：严重；建议负责团队：数据平台组；截止：2026-12-15
- 问题：CWE-94 代码注入(上游映射 CWE-94/77/78)· Airflow get_doc_md 用非沙箱环境渲染用户可控 DAG 文档模板 · CVE-2024-39877
- 根因摘要：未修复根因:775 行虽然为 .md 文件路径准备了 force_sandboxed 的模板环境,但 777-778 对非 .md 的 doc_md 直接构造 jinja2.Template,使用默认(非沙箱)环境,788 的 render() 会执行注入的模板代码,缺少输入可信性约束。
触发条件与静态路径:攻击者提交含模板注入载荷的 doc_md -> DAG.get_doc_md -> 777 判定非 .md -> 778 Template(doc_md) -> 788 render() -> 任意代码执行。
修复对应:8159f6e2 删除模板渲染逻辑:doc_md 以 .md 结尾时 open 读取原文,否则原样返回,不再经过任何模板引擎。
证据边界:未运行 PoC;表内 CWE-94 一致;父 SHA 缺失,行号以补丁旧侧(hunk -772,20)为准。
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 10. 10-001 · apache/camel · CWE-611
- 文件:行：camel-core/src/main/java/org/apache/camel/converter/jaxp/XmlConverter.java:596
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-611 XML 外部实体注入(上游映射 CWE-611)· SAXParserFactory 未禁用外部通用实体,恶意 XML 实体引用被展开导致文件读取 · CVE-2015-0263
- 根因摘要：未修复根因:Camel 的 XmlConverter.toSAXSourceFromStream 在创建 SAXParserFactory 时只设置了 javax.xml.XMLConstants.FEATURE_SECURE_PROCESSING(旧 596–598 的 try/catch 区域),未禁用 http://xml.org/sax/features/external-general-entities;secure-processing 并不能可靠阻止所有外部实体展开,恶意 XML 中的 DOCTYPE 与外部通用实体引用仍会被解析器访问,构成 XXE 注入,可读取本地文件或探测内网。
触发条件与静态路径:攻击者向使用 XmlConverter 的组件(XSLT 等)提交含 DOCTYPE/外部实体的 XML 消息 → toSAXSourceFromStream 旧 596–5
- 修复策略：禁用 DTD 与外部实体；安全解析配置
- 验证：外部实体请求不发起；DTD 禁用
- 补丁要点：
  - 禁用 DOCTYPE/外部实体
  - 设置 XML 安全处理特性
  - 限制解析深度与实体扩展
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 11. 10-058 · apache/camel · CWE-502
- 文件:行：camel-core/src/main/java/org/apache/camel/component/xslt/XsltEndpoint.java:84
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-264 权限管理(表内 CWE-502 与 NVD CWE-264 不符)· 消息头可覆盖 XSLT 资源地址,加载任意样式表触发 XXE/文件读取 · CVE-2014-0002
- 根因摘要：【未修复根因】XsltEndpoint.onExchange 允许消息头 CamelXsltResourceUri 覆盖端点配置的样式表地址：读取头后立即 findOrCreateEndpoint(getEndpointUri(), newResourceUri) 并递归 onExchange，攻击者可指定远程或本地 XSL，借其中的外部实体读取服务器文件。
【触发条件与静态路径】攻击者向 xslt 路由投递消息，头 CamelXsltResourceUri=http://attacker/x.xsl → 84 行读取头 → 89 行新建端点 → 90 行加载并转换恶意 XSL → 外部实体展开 → 读取文件/SSRF。
【修复对应】341d4e6c(CAMEL-7129 Remove the CamelXsltResourceUri header from xslt):删除读取/移除头与
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 12. 10-060 · apache/camel · CWE-502
- 文件:行：components/camel-snakeyaml/src/main/java/org/apache/camel/component/snakeyaml/SnakeYAMLDataFormat.java:65
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-502 不可信数据反序列化(表内与 NVD 一致)· 默认 Constructor 允许任意类型,YAML 可实例化类执行代码 · CVE-2017-3159
- 根因摘要：【未修复根因】SnakeYAMLDataFormat 默认构造调用 this(Object.class)，getYaml 在未指定 constructor 时使用 new Constructor()(或 CustomClassLoaderConstructor)，SnakeYAML 会按 YAML 标签反射实例化任意类，恶意 YAML 可触发 gadget 执行代码。
【触发条件与静态路径】应用以默认配置解组不可信 YAML → 文档含 !!java.* 等标签 → 114-116 行构造的 Constructor 实例化目标类并调用 setter → 执行任意代码。
【修复对应】20e26226(CAMEL-10575):默认构造改为 this(null)，getYaml 在 allowAnyType=false 且无 typeFilters 时改用 SafeConstructor;新增
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 13. 10-144 · apache/camel · CWE-502
- 文件:行：components/camel-mina/src/main/java/org/apache/camel/component/mina/MinaConverter.java:62
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-502 不可信数据反序列化(表内与 NVD 一致)· MINA IoBuffer 被包装为无过滤 ObjectInputStream，网络对象可触发 RCE · CVE-2026-40473
- 根因摘要：【未修复根因】MinaConverter.toObjectInput 把 IoBuffer 包装成 java.io.ObjectInputStream，未应用 ObjectInputFilter 或类加载限制。
【触发条件与静态路径】攻击者向 MINA 端口发送特制序列化对象 → 60 行 toObjectInput → 62 行 new ObjectInputStream → readObject 时 gadget 链 RCE。
【修复对应】8e7f6335 新增 DEFAULT_DESERIALIZATION_FILTER，优先使用 JVM 级 filter，否则设置默认 Camel filter。
【证据边界】旧侧 60/62;数据集 62→72-81 与补丁一致;NVD CWE-502 与表内一致。
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 14. 03-071 · apache/commons-text · CWE-94
- 文件:行：src/main/java/org/apache/commons/text/lookup/InterpolatorStringLookup.java:130
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-94 代码注入(上游映射 CWE-94)· commons-text 默认插值 lookup 含 script,${script:...} 执行任意代码(Text4Shell) · CVE-2022-42889
- 根因摘要：未修复根因:addDefaultStringLookups 447-449 从 defaults.properties 全量加载默认 lookup 并注册,script 前缀对应 ScriptStringLookup(JS 引擎),dns/url 可发起外部请求;对不可信输入做插值时攻击者可执行任意脚本。
触发条件与静态路径:攻击者输入 ${script:javascript:...} -> StringSubstitutor.replace -> InterpolatorStringLookup.lookup 130/132 分发 -> ScriptStringLookup 执行 JS -> RCE。
修复对应:b9b40b90 以 DefaultStringLookupsHolder 精选默认集合取代全量 properties,默认移除 script/dns/url,需显式配置才可恢复
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 15. 10-035 · apache/dubbo · CWE-502
- 文件:行：dubbo-rpc/dubbo-rpc-hessian/src/main/java/org/apache/dubbo/rpc/protocol/hessian/HessianProtocol.java:134
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-502 不可信数据反序列化(表内一致;NVD 映射 CWE-502)· Hessian 代理/骨架未配置白名单工厂,通用服务可被恶意序列化体攻击致 RCE · CVE-2021-36163
- 根因摘要：【未修复根因】Dubbo 的 Hessian 协议直接使用 hessianProxyFactory 与 HessianSkeleton 的默认序列化配置,没有把 Dubbo 的 allowed/blocked 类型列表应用到 Hessian 工厂;通用服务始终注册,攻击者不需要有效服务名/方法名。
【触发条件与静态路径】攻击者访问 Dubbo Hessian 端口并 POST 恶意序列化体 → handle 中 193 行 skeleton.invoke 用默认工厂反序列化 → 按流中类型实例化任意类 → gadget 链执行代码;客户端侧 134 行创建代理时同样未加固。
【修复对应】daf6f251(Set specific serializer for native hessian and hessian rpc):doRefer 为代理设置 Hessian2FactoryIniti
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 16. 10-041 · apache/inlong · CWE-502
- 文件:行：inlong-manager/manager-pojo/src/main/java/org/apache/inlong/manager/pojo/sink/mysql/MySQLSinkDTO.java:248
- 风险：严重；建议负责团队：数据平台组；截止：2026-12-15
- 问题：CWE-639 授权绕过/用户可控键(表内 CWE-502 与 NVD 不符)· 敏感 JDBC 参数按精确 key 替换,大小写别名透传且后值覆盖,可绕过检查 · CVE-2023-43668
- 根因摘要：【未修复根因】filterSensitive 先把 URL 解码并去空白，然后逐个参数取 '=' 前的 key：只在 key 精确命中 SENSITIVE_REMOVE_PARAM_MAP 时删除、命中 SENSITIVE_REPLACE_PARAM_MAP 时把值改为 false;对于大小写/别名变体(如 autodeserialize、AUTODESERIALIZE)不命中而原样输出，而 Connector/J 的属性名不区分大小写，重复参数时后出现者生效。
【触发条件与静态路径】攻击者创建/修改 MySQL sink，jdbcUrl 带 autodeserialize=true(或 allowloadlocalinfile=true) → 248 行不匹配 → 252 行不改值 → 255 行原样拼回 URL → 连接时 Connector/J 启用危险特性 → 反序列化 RCE/任
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 17. 10-020 · apache/logging-log4j2 · CWE-502
- 文件:行：log4j-core/src/main/java/org/apache/logging/log4j/core/net/server/ObjectInputStreamLogEventBridge.java:43
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-502 不可信数据反序列化(上游映射 CWE-502)· 日志 Socket 服务器对网络序列化流无类过滤,任意序列化 gadget 链导致 RCE · CVE-2017-5645
- 根因摘要：未修复根因:log4j2 的 SocketServer(TcpSocketServer/UdpSocketServer 的 createSerializedSocketServer)用于接收远程发送的序列化 LogEvent:ObjectInputStreamLogEventBridge.wrapStream 直接 return new ObjectInputStream(inputStream)(旧 43),logEvents 随后执行 logEventListener.log((LogEvent) inputStream.readObject())(旧 36);整个反序列化过程对对象图中出现的类没有任何过滤,攻击者可向日志端口发送任意序列化数据,触发类路径上可用的 gadget 链(如 Commons Collections 等),在服务器进程中执行任意代码(CVE-2017-5645
- 修复策略：禁止原生反序列化；类白名单/PolymorphicTypeValidator；升级依赖
- 验证：恶意序列化流被拒绝；类白名单测试
- 补丁要点：
  - 禁用原生反序列化入口
  - 配置类白名单/PolymorphicTypeValidator
  - 升级受影响依赖版本
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 18. 10-057 · apache/lucene-solr · CWE-611
- 文件:行：solr/core/src/java/org/apache/solr/handler/loader/XMLLoader.java:125
- 风险：严重；建议负责团队：基础架构/依赖治理组；截止：2026-12-15
- 问题：CWE-611 XML 实体处理不当(表内;NVD 为 NVD-CWE-noinfo,不构成冲突)· StAX/SAX 解析未禁用外部实体,更新请求可 XXE 读取文件 · CVE-2012-6612
- 根因摘要：【未修复根因】XMLLoader 用 XMLInputFactory.newInstance() 创建 StAX 工厂，未配置外部实体限制;XSLT 分支把 InputSource 直接包进 new SAXSource(isrc)，使用默认 XMLReader，未挂 EntityResolver，因而会解析消息中的外部实体。
【触发条件与静态路径】攻击者向 Solr 提交带 tr 参数的 XML 更新请求 → 116 行 getTransformer 进入 XSLT 流程 → 125 行 SAXSource 用默认解析器读取 XML → 展开外部实体 → 本地文件内容被并入转换结果或经异常回显。
【修复对应】f230486c(SOLR-3895, SOLR-3614):新增 EmptyEntityResolver 及 SAX_INSTANCE;init 中 EmptyEntityResol
- 修复策略：禁用 DTD 与外部实体；安全解析配置
- 验证：外部实体请求不发起；DTD 禁用
- 补丁要点：
  - 禁用 DOCTYPE/外部实体
  - 设置 XML 安全处理特性
  - 限制解析深度与实体扩展
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 19. 03-139 · apache/pinot · CWE-94
- 文件:行：pinot-broker/src/main/java/org/apache/pinot/broker/requesthandler/BaseBrokerRequestHandler.java:136
- 风险：严重；建议负责团队：数据平台组；截止：2026-12-15
- 问题：CWE-94 代码执行(GROOVY() 查询函数默认启用执行任意脚本;上游映射 CWE-94)· Pinot groovy 查询/摄取函数默认开启 · CVE-2022-26112
- 根因摘要：未修复根因:broker 配置项 pinot.broker.disable.query.groovy 默认 false(136),getHandlerContext 聚合(1036-1039)按默认启用计算,GROOVY() 变换函数可执行任意 Groovy 脚本,未显式防护的部署即 RCE。
触发条件与静态路径:攻击者提交含 GROOVY('{...}','恶意脚本',...) 的查询 -> handleRequest -> getHandlerContext 1036-1039 disableGroovy=false -> 查询执行阶段 Groovy transform 执行脚本。
修复对应:b672af1b 将 broker/controller 的 groovy 默认改为禁用(true)并修正表级 override 聚合逻辑,默认部署不再执行 groovy。
证据边界:未运行 Po
- 修复策略：移除 eval/exec/动态模板；固定映射或白名单执行
- 验证：恶意表达式不执行；回归单测
- 补丁要点：
  - 删除 eval/exec/动态模板调用
  - 改为固定枚举/映射表
  - 对表达式输入做白名单校验
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。

## 20. 03-055 · apache/superset · CWE-89
- 文件:行：superset/jinja_context.py:409
- 风险：严重；建议负责团队：数据平台组；截止：2026-12-15
- 问题：CWE-89 SQL 注入(上游映射 CWE-89)· Superset where_in 宏手工引号转义不充分导致 IN 列表注入 · CVE-2023-49736
- 根因摘要：未修复根因:where_in 的 quote() 只把 mark 字符双写,既不理解 SQL 语法也不按方言转义,411 对引号的处理无法阻止分号、注释符与嵌套引号注入,415-416 把未受控拼接结果直接作为 SQL 片段返回。
触发条件与静态路径:攻击者控制进入模板上下文的列表值 -> Jinja 模板调用 where_in(values) -> 409-413 quote -> 415 join -> 416 返回 IN 列表 -> SQL 执行注入。
修复对应:1d403dab 以 WhereInMacro 取代函数,415-425 新侧用 SQLAlchemy bindparam 并 dialect.compile(literal_binds=True) 生成字面量,由数据库驱动完成转义。
证据边界:未运行 PoC;表内 CWE-89 一致;父 SHA 缺失,行号以补丁旧侧(hu
- 修复策略：参数化查询/预编译；禁止字符串拼接 SQL
- 验证：注入 payload 不改变查询语义
- 补丁要点：
  - 改为参数化查询
  - 动态表名/列名走白名单
  - 补充注入回归用例
- PR 检查：CVE/缺陷链接、恶意输入单测、依赖版本、无路由绑定、验证记录。
