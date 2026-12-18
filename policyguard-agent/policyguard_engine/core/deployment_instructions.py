"""Deployment instructions matching this application's generated artifacts.

Commands are documentation only; generating a package never runs them.
"""

from policyguard_engine.type_aliases import JsonDict

DEPLOYMENT_STEPS = r"""### 一、部署位置与适用条件

本包包含配置建议，不包含 ModSecurity、OpenRASP Agent 或 APISIX 的安装程序。按实际业务架构选择适用的防护方式，不要求同时安装三种产品。以下命令在对应业务入口、应用服务器或网关执行，不在临时防护策略生成工具的 27080 管理页面所在容器内执行。

先阅读《防护报告.md》及本说明开头的“本包可部署内容”，核对目标 Host、请求方法、接口、生成状态和有效期。模板文件位于 templates/，扩展名为 .template.txt；必须补齐真实业务绑定并重新生成，不能改扩展名后直接加载。标为 unsupported、空文件或只有注释的配置不具备对应产品的防护能力。

命令中的路径、业务域名、服务名、路由 ID 和插件文件名均须替换为实际值。以下以 Linux 服务端为例；从 Windows 客户端下载配置包后，应先传到对应服务器。每一步成功后再继续，出现错误停止发布并使用本节给出的撤回方法。

### 二、WAF 部署：ModSecurity 与 Nginx

1. 准备环境。业务流量必须经过这台 Nginx，且 Nginx 已安装与其版本匹配的 ModSecurity v3 连接器及 libmodsecurity。单独安装 Nginx 不会识别 ModSecurity 指令。初次安装应按连接器官方文档完成，再确认动态模块已加载；已经加载的模块不要重复配置。包内 waf/modsecurity.conf 是增量规则，不是完整 Nginx 配置，也不能覆盖现有基础规则或 CRS。

2. 在解压后的配置包目录备份并复制规则。下面固定文件名表示本次临时规则槽；若它已有其他生效策略，先合并评审或改用独立文件名，不能直接覆盖丢失旧策略。

```bash
WAF_BACKUP="/var/backups/temporary-waf/$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d "$WAF_BACKUP" /etc/nginx/modsecurity
sudo cp -a /etc/nginx/nginx.conf "$WAF_BACKUP/nginx.conf"
if [ -f /etc/nginx/modsecurity/main.conf ]; then
  sudo cp -a /etc/nginx/modsecurity/main.conf "$WAF_BACKUP/main.conf"
fi
if [ -f /etc/nginx/modsecurity/temporary-protection.conf ]; then
  sudo cp -a /etc/nginx/modsecurity/temporary-protection.conf "$WAF_BACKUP/temporary-protection.conf"
fi
sudo install -m 0644 waf/modsecurity.conf /etc/nginx/modsecurity/temporary-protection.conf
```

3. 在已有的 ModSecurity 入口文件中加入下列 Include。/etc/modsecurity/modsecurity.conf 只是基础配置路径示例，须改为已安装版本的实际基础配置。基础配置和 CRS 各加载一次；已有 main.conf 时只增补第二条，不重复加载基础文件。

```conf
Include /etc/modsecurity/modsecurity.conf
Include /etc/nginx/modsecurity/temporary-protection.conf
```

在目标业务 server 或 location 中启用连接器并指向上述入口文件；保留原来的证书、proxy_pass 和其他业务配置。

```nginx
modsecurity on;
modsecurity_rules_file /etc/nginx/modsecurity/main.conf;
```

4. 在基础配置中确认 SecRequestBodyAccess On；检查表单或 JSON 时，还需保留相应请求体解析器及大小限制。新装环境先使用 SecRuleEngine DetectionOnly 观察日志；此模式只记录、不拦截。排除误报后，在同一基础配置中将该值改为 On 并再次加载，才执行 deny。不要通过关闭现有防护来测试临时规则。

```bash
sudo nginx -t
sudo nginx -s reload
```

只有 -t 成功才执行 reload；若由 systemd 托管，也可在检查通过后使用实际服务的 reload 命令。检查 Nginx 错误日志与已配置的 ModSecurity 审计日志，按防护报告中的规则 ID 查找记录。主机、方法及接口必须匹配；反向代理若改写 Host，应先统一实际业务绑定。规则 ID 冲突应重新分配或移除旧版本，不能重复加载同一文件。

5. 验证与撤回。先重放授权测试请求，并验证非目标接口及合法调用；临时接口隔离规则可能连同该接口的合法请求一起拒绝，这是需要确认的业务影响。DetectionOnly 不能以“返回正常”认定拦截通过。到期、误报或漏洞修复后，恢复备份的临时规则和 main.conf；若首次新增，则从实际入口删除本次新增的 Include 行。再次执行 nginx -t、reload 并验证业务恢复，只撤回本次增量，不关闭整个 WAF。

### 三、WAF 部署：Apache HTTP Server

Apache 环境使用已安装的 ModSecurity v2 模块；不要直接套用 Nginx 的 modsecurity_rules_file。先确认实际 apachectl/httpd 可列出 security2_module，备份该业务 VirtualHost 及现有 ModSecurity 配置，然后复制规则：

```bash
apachectl -M
sudo install -d /etc/modsecurity/temporary
sudo install -m 0644 waf/modsecurity.conf /etc/modsecurity/temporary/temporary-protection.conf
```

在已有 ModSecurity 规则入口或目标 VirtualHost 增加下面一行，保持原基础配置和 CRS 不变；同样先观察 DetectionOnly，再经验证切为 On。

```apache
Include /etc/modsecurity/temporary/temporary-protection.conf
```

```bash
sudo apachectl configtest
sudo apachectl -k graceful
```

发行版若使用 httpd，应替换为实际服务命令。只在 configtest 成功后 graceful。验收规则命中与业务影响，按审计日志判断实际阻断。撤回时移除本次 Include 或恢复该规则槽的备份，再检查并平滑加载；保留其他安全模块和规则。

### 四、RASP 部署：OpenRASP

1. 确认应用及 Agent 适配。这里针对 OpenRASP Java/PHP Agent；应用语言、JDK/PHP 版本、框架、CPU 和本地库必须满足所用 Agent 的兼容要求。Python、Node.js 等项目不会因为生成了 .js 插件就自动具备 OpenRASP 支持，应使用可适配的 WAF/API 网关或另行实现对应 Agent。包内没有 rasp/*.js 时，本包没有可安装的 OpenRASP 临时插件，不要将 rendered.openrasp 或 algorithm_config 的 JSON 摘要当作插件。

2. Agent 尚未安装时，先取得与目标环境匹配的官方安装包并按官方文档安装。Tomcat 自动安装示例：在已解压的 Java Agent 安装目录执行下列命令，然后按维护流程重启该业务 Tomcat。已有 Agent 时跳过安装，不重复修改启动参数。

```bash
java -jar RaspInstall.jar -install /opt/tomcat
```

对于独立 Java 可执行 JAR，正确放置完整 rasp 目录后，在原启动命令中加入 -javaagent 参数，其他 JVM 与业务参数按原值保留；此例不是额外启动第二个业务实例：

```bash
java -javaagent:/opt/business/rasp/rasp.jar -jar /opt/business/business.jar
```

Windows Java 服务同样将 -javaagent:C:/实际应用路径/rasp/rasp.jar 加入实际服务的 JVM 参数，再按该服务的维护流程重启。不要把 Agent 挂在本工具的 Python 进程上。PHP 单机版可在与 Web SAPI 匹配的安装包目录执行：

```bash
php install.php -d /opt/rasp
```

PHP 须确认实际 PHP-FPM 或 Apache 使用的 INI 已加载 extension=openrasp.so 并设置 openrasp.root_dir=/opt/rasp；CLI 的 php --ini 只能辅助检查，不能替代 Web SAPI 的实际配置。按实际 PHP 服务名称重载或重启。不要使用与 PHP 版本、TS/NTS、CPU 或系统库不匹配的扩展。

3. 选择本包“本包可部署内容”中列出的一个插件，先备份到 plugins 目录之外，再复制到实际 Agent 根目录的 plugins 下。多个插件逐个核对后部署；不要覆盖 official.js，也不要把旧的 .js 备份留在被监控的 plugins 目录中。

```bash
RASP_ROOT='/opt/business/rasp'
PLUGIN_FILE='替换为本包实际插件文件名.js'
RASP_BACKUP="/var/backups/temporary-rasp/$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d "$RASP_BACKUP"
if [ -f "$RASP_ROOT/plugins/$PLUGIN_FILE" ]; then
  sudo cp -a "$RASP_ROOT/plugins/$PLUGIN_FILE" "$RASP_BACKUP/$PLUGIN_FILE"
fi
sudo install -m 0644 "rasp/$PLUGIN_FILE" "$RASP_ROOT/plugins/$PLUGIN_FILE"
```

Agent 进程须有其运行、读取插件及写日志所需的权限；不要为排错直接改成全目录 777。容器化业务应挂载或更新业务容器内的实际 rasp/plugins，并确保更新不会在重建后丢失。本地插件管理模式会监控插件变化；若监控未生效，检查日志后按实际服务流程平滑重载。启用远程管理时，通过相应云控/管理后台发布并核对实际下发，不能仅以本地复制成功作为生效依据。

4. 核对加载和行为。在应用启动日志确认 OpenRASP 引擎已初始化；在 Agent 日志查找本插件输出的 temporary policy loaded 及报告中的 policy_id，再以授权请求触发该类漏洞对应的检测点。插件有 Host、方法、路径和到期检查；代理改写 Host、Agent 缺少该框架的 hook 或目标路径不符时都可能不命中。检查报警日志、响应及正常业务，单看引擎启动成功不能证明插件拦截有效。

5. 撤回。只将本次临时插件从 plugins 移到备份目录；若覆盖过同名旧插件，恢复该备份，再确认热加载/重载日志和业务恢复。插件到期后会返回 ignore，但修复后仍应清理文件；不要删除整个 rasp 目录或卸载官方基础插件。

### 五、API 网关部署：Apache APISIX

1. 本包 gateway/apisix.json 是“产品建议对象的数组”，包含 route、plugins、notes、expires_at_utc 等字段，不能把整个数组直接 PUT 到路由接口。先根据本包清单选择有效条目索引，并确认对应插件在所用 APISIX 版本已启用。这里只说明 APISIX；其他网关不能直接导入此 JSON。

2. 在网关管理主机准备访问参数并备份真正承载目标业务的基础路由。9180 是 APISIX 管理端口示例，9080 通常是代理端口；二者都不是本工具的 27080。使用实际管理密钥，不将默认密钥写入文档或包中。

```bash
APISIX_ADMIN='http://127.0.0.1:9180/apisix/admin'
BASE_ROUTE_ID='替换为现有业务路由ID'
TEMP_ROUTE_ID='temporary-protection-001'
read -r -s -p 'APISIX 管理密钥: ' APISIX_ADMIN_KEY
printf '\n'
curl --fail --silent --show-error -H "X-API-KEY: $APISIX_ADMIN_KEY" \
  "$APISIX_ADMIN/routes/$BASE_ROUTE_ID" -o gateway/original-route.json
```

另行 GET "$APISIX_ADMIN/routes/$TEMP_ROUTE_ID" 并核对 HTTP 状态：仅在该新 ID 不存在（404）时继续；已有记录时换一个 ID，不能覆盖其他人的路由。管理接口只对授权管理网络开放，使用远程 HTTPS 管理地址时按原证书策略访问。

3. 在解压目录运行下面的准备命令。POLICY_ENTRY_INDEX 是本说明开头列出的有效数组索引，从 0 开始。它仅生成待复核 JSON，不发送任何管理请求。脚本复制基础路由并保留其 URI、上游/服务、鉴权和其他插件，通过新增 Host、方法及路径条件收窄范围；碰到不能安全自动合并的限制会停止，而不是删除原有限制。

```bash
export POLICY_ENTRY_INDEX=0
python3 - <<'PY'
import copy, json, os
from pathlib import Path
items = json.loads(Path('gateway/apisix.json').read_text(encoding='utf-8'))
index = int(os.environ['POLICY_ENTRY_INDEX'])
if not isinstance(items, list) or not 0 <= index < len(items):
    raise SystemExit('无此配置条目；模板包需先重新生成')
entry = items[index]
if not entry.get('plugins'):
    raise SystemExit('所选条目没有有效网关插件')
raw = json.loads(Path('gateway/original-route.json').read_text(encoding='utf-8'))
old = raw.get('value') or raw.get('node', {}).get('value')
if not isinstance(old, dict) or not (old.get('uri') or old.get('uris')):
    raise SystemExit('无法读取现有业务路由，请核对备份文件')
if old.get('status', 1) != 1:
    raise SystemExit('基础路由未启用，停止准备')
body = copy.deepcopy(old)
for key in ('id', 'create_time', 'update_time'):
    body.pop(key, None)
scope = entry['route']
planned_hosts = scope.get('hosts', [])
old_hosts = old.get('hosts') or ([old['host']] if old.get('host') else [])
if old_hosts and not set(planned_hosts).issubset(set(old_hosts)):
    raise SystemExit('Host 含不同限制或通配符，请人工收窄且保留原限制')
if planned_hosts:
    body.pop('host', None)
    body['hosts'] = planned_hosts
methods = scope.get('methods')
if methods:
    methods = [m for m in methods if not old.get('methods') or m in old['methods']]
    if not methods:
        raise SystemExit('请求方法与基础路由不相容')
    body['methods'] = methods
path_vars = scope.get('vars') or [['uri', '==', scope['uri']]]
if old.get('vars') and old['vars'] != path_vars:
    raise SystemExit('已有复杂 vars 限制，请人工合并；不能直接覆盖')
body['vars'] = path_vars
plugins = body.setdefault('plugins', {})
for name, config in entry['plugins'].items():
    if name in plugins and plugins[name] != config:
        raise SystemExit('插件冲突，先人工合并：' + name)
    plugins[name] = config
body['name'] = 'temporary-protection'
body['priority'] = int(old.get('priority', 0)) + 1
Path('gateway/route-review.json').write_text(json.dumps(body, ensure_ascii=False, indent=2), encoding='utf-8')
print('已生成 gateway/route-review.json，复核后才能发布')
PY
```

4. 人工复核 route-review.json：确认所选基础路由确实承载目标业务，新的匹配范围只覆盖报告中的 Host、方法及路径；上游、超时、重写和原有鉴权都保留。若存在 service_id、plugin_config_id 或全局插件，须同时检查继承配置及同名插件的覆盖关系。key-auth 需先为合法调用方准备 Consumer 凭据；已有 JWT/Bearer 认证不得直接换成生成的 API Key 建议。相同目标有多个策略时，先合并其插件并解决同名配置冲突，不能为同一匹配条件创建多条竞争路由来代替叠加防护。

5. 复核通过后将文件另存为 gateway/route-deploy.json，再发布到上面确认未使用的临时 ID。新的优先级高于基础路由；基础路由不改写，便于撤回。Admin API 动态生效，不需要重启网关。

```bash
curl --fail --silent --show-error -X PUT -H "X-API-KEY: $APISIX_ADMIN_KEY" \
  -H 'Content-Type: application/json' --data-binary @gateway/route-deploy.json \
  "$APISIX_ADMIN/routes/$TEMP_ROUTE_ID"
curl --fail --silent --show-error -H "X-API-KEY: $APISIX_ADMIN_KEY" \
  "$APISIX_ADMIN/routes/$TEMP_ROUTE_ID"
```

6. 验证并撤回。通过真正的网关代理入口重放授权请求，检查 Host、方法、路径和命中路由，核对 uri-blocker/ip-restriction 的拒绝、limit-count 的限流、response-rewrite 的响应或鉴权结果。临时隔离可能返回 403/503，限流可能返回 429；不能只用某个状态码证明所有防护生效。对照原基线验证其他业务和合法调用。expires_at_utc 是说明元数据，不会让已发布路由自动删除；到期或回退时，只删除本次新建的临时路由，使原业务路由恢复接管：

```bash
curl --fail --silent --show-error -X DELETE -H "X-API-KEY: $APISIX_ADMIN_KEY" \
  "$APISIX_ADMIN/routes/$TEMP_ROUTE_ID"
unset APISIX_ADMIN_KEY
```

若曾人工改写原路由，应按原 ID 恢复其已复核的配置体，不能把包含 value/node 包装的 GET 响应直接 PUT。保留备份和操作记录，并验证撤回后的请求确实由原路由处理。

### 六、共同验收与到期处理

记录包版本、条目、设备/应用、操作者、加载时间、预期影响及撤回方法。先在测试环境检查产品配置语法、模块/Agent 兼容、请求命中和日志，再安排业务入口的受控加载。本工具不会自动登录这些产品或执行本说明中的命令。

核对三个产品所在机器的系统时间和报告中的 UTC 到期时间。默认 72 小时从配置生成时起算，不从复制文件时重新计时；WAF 和 APISIX 必须按约定人工撤回，OpenRASP 临时插件到期忽略但仍需清理。误报、业务异常、加载失败或漏洞修复时按对应产品步骤撤回，不以关闭全部安全功能代替回退。

### 七、产品官方参考

ModSecurity Nginx 连接器：https://github.com/owasp-modsecurity/ModSecurity-nginx
ModSecurity 配置指令：https://modsecurity.org/docs/3-reference-manual/3-2-configuration-directives/
Nginx 配置重载：https://nginx.org/en/docs/beginners_guide.html
OpenRASP 快速接入：https://rasp.baidu.com/doc/install/software.html
OpenRASP 兼容性：https://rasp.baidu.com/doc/install/compat.html
OpenRASP PHP 安装：https://rasp.baidu.com/doc/install/manual/php.html
APISIX Admin API：https://apisix.apache.org/docs/apisix/admin-api/
"""


def package_inventory(result: JsonDict) -> str:
    policies = result.get('policies', [])
    bound = [item for item in policies if item.get('generation_status') not in {'template', 'failed'}]
    templates = sum(item.get('generation_status') == 'template' for item in policies)
    lines = ['### 本包可部署内容', '']
    if templates:
        lines.append(f'- 待绑定模板 {templates} 项：只位于 templates/，不可直接加载；混合包仅部署已经绑定的有效条目。')
    waf = any(any(line.startswith('SecRule ') for line in item.get('rendered', {}).get('modsecurity', '').splitlines()) for item in bound)
    lines.append('- WAF：' + ('waf/modsecurity.conf 含有效规则，按下面的 ModSecurity 步骤加载。' if waf else '本包没有可加载的 WAF 规则；空文件或注释不是有效防护。'))
    plugins = sorted({item.get('rendered', {}).get('openrasp', {}).get('plugin_filename', '')
                      for item in bound if item.get('rendered', {}).get('openrasp', {}).get('plugin_source')})
    lines.append('- RASP：' + ('可用插件为 ' + '、'.join('rasp/' + name for name in plugins) + '。' if plugins else '本包未生成可安装的 rasp/*.js；OpenRASP 部署步骤在本包不适用。'))
    entries = [str(i) for i, item in enumerate(bound) if item.get('rendered', {}).get('apisix', {}).get('plugins')]
    lines.append('- API 网关：' + ('gateway/apisix.json 的有效条目索引为 ' + '、'.join(entries) + '（从 0 开始）。' if entries else '本包没有有效 APISIX 插件条目，不要将空数组或空插件对象发布为防护。'))
    return '\n'.join(lines)
