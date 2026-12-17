# 逐 CWE 修复配方（495 条静态审查配套）

> 这是修复执行参考，不替代对应仓库的代码评审。补丁必须由上游维护者提交；本工作区不直接修改 420 个第三方仓库。

## CWE-79 XSS（92 条）

- 输出到 HTML 上下文时使用框架自动转义（Jinja2/Thymeleaf/React），禁止 `innerHTML`、`dangerouslySetInnerHTML`、字符串拼接。
- 属性、JS、URL 上下文分别编码，不要只做 HTML 实体转义。
- 加 CSP：`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`。
- 验证：反射/存储 payload 不执行；响应头包含 CSP；模板不关闭 autoescape。

```python
# 错误：return "<h1>Hello " + name + "</h1>"
# 正确（Flask/Jinja）：return render_template("hello.html", name=name)
```

## CWE-918 SSRF（67 条）

- 只允许 `http/https`；解析 DNS 后校验所有 A/AAAA 记录，拒绝私网、回环、链路本地、云元数据地址。
- 禁止跟随重定向到私网；每次重定向重新校验。
- 出站走固定代理/白名单域名；设置超时和响应大小上限。
- 验证：`http://169.254.169.254/`、`http://127.0.0.1/`、`http://[::1]/`、十进制/八进制 IP 均被拒绝。

```python
ip = ipaddress.ip_address(socket.gethostbyname(host))
if ip.is_private or ip.is_loopback or ip.is_link_local:
    raise ValueError("blocked destination")
```

## CWE-22 路径穿越（66 条）

- `os.path.realpath`/`Path.resolve()` 后校验结果仍在基目录内；拒绝绝对路径、`..`、NUL、Windows 盘符。
- 解压场景逐条校验 zip/tar 成员路径，禁止符号链接逃逸。
- 验证：`../`、`..%2f`、绝对路径、UNC 路径均被拒绝。

```python
base = Path(base_dir).resolve()
target = (base / user_path).resolve()
if not target.is_relative_to(base):
    raise ValueError("path traversal")
```

## CWE-94 代码注入（44 条）

- 移除 `eval`/`exec`/`Function`/动态模板；改为固定映射表或白名单 DSL。
- 模板表达式使用沙箱/受限上下文；禁止把用户输入作为代码执行。
- 验证：`__import__('os')`、`constructor.constructor` 等 payload 不执行。

## CWE-78 命令注入（27 条）

- 使用参数数组调用（`subprocess.run([...], shell=False)`），禁止 `shell=True` 拼接。
- 命令、参数走白名单；文件路径做规范化。
- 验证：`; id`、`$(id)`、反引号、管道符不执行。

## CWE-502 反序列化（44 条）

- Java：禁用原生 `ObjectInputStream`；Jackson 启用 `PolymorphicTypeValidator` 白名单；Hessian/Kryo 限制类。
- Python：禁止 `pickle.loads` 处理不可信数据；改用 JSON/MessagePack；必须用时用 `RestrictedUnpickler` 白名单。
- 验证：恶意 gadget 流被拒绝；类白名单外抛异常。

## CWE-611 XXE（39 条）

- 禁用 DTD 和外部实体：
  - Java：`factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`，禁用 `external-general-entities`/`external-parameter-entities`。
  - Python lxml：`XMLParser(resolve_entities=False, no_network=True, load_dtd=False)`。
- 验证：外部实体请求不发起；含 DOCTYPE 的文档被拒绝或安全解析。

## CWE-1321 原型污染（44 条）

- 合并/解析对象时拒绝 `__proto__`、`constructor`、`prototype` 键；使用 `Object.create(null)` 或 `Map`。
- 升级受影响库；对深层合并做深度/键白名单。
- 验证：`{"__proto__":{"polluted":true}}` 不污染 `Object.prototype`。

## CWE-89 SQL 注入（13 条）

- 全部改参数化查询/预编译；禁止字符串拼接 SQL。
- 动态表名/列名走白名单映射，不直接拼用户输入。
- 验证：`' OR 1=1 --` 不改变查询语义。

## CWE-862 / CWE-639 授权（22 条）

- 每个敏感操作在服务端校验角色/权限；对象访问校验归属（当前用户/租户）。
- 不依赖前端隐藏菜单或路由；默认拒绝。
- 验证：无权限用户、跨租户/跨用户资源 ID 均返回 403/404。

## CWE-434 文件上传（4 条）

- 扩展名 + MIME + 文件头联合校验；限制大小；随机文件名；存储在 webroot 外。
- 图片二次编码；禁止 SVG/HTML 直接回显。
- 验证：双扩展名、伪造 MIME、超限文件被拒。

## CWE-352 CSRF（9 条）

- 状态变更请求使用 CSRF Token；Cookie 设置 `SameSite=Lax/Strict`；校验 Origin/Referer。
- 验证：跨站表单请求被拒。

## CWE-601 开放重定向（16 条）

- `next`/`return_url` 只允许站内相对路径；拒绝 `//evil.com`、`https://evil.com`、编码变体。
- 验证：外站地址不跳转。

## CWE-1021 点击劫持（1 条）

- 响应头 `X-Frame-Options: DENY` 或 `Content-Security-Policy: frame-ancestors 'none'`。
- 验证：iframe 嵌入被拒绝。

## 通用验收清单

- [ ] 修复对应到具体文件:行和修复提交。
- [ ] 单测覆盖恶意输入（不是只跑正常用例）。
- [ ] 依赖升级记录了版本和 CVE。
- [ ] 无路由样本不做 WAF 路由验证；运行时可达时再评估 RASP。
- [ ] 上游仓库已提交补丁/PR，状态从“待验证”改为“已修复”。
