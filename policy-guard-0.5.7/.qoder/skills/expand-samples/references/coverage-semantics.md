# 0.3.0 覆盖与金标准语义

更新日期：2026-10-26。以源码、固定样本和 `验收口径与边界.md` 为准。

## 输入与请求体

- 已确认记录为输入前提，本工具不自行动态确认漏洞。
- Host/路径与PoC需一致，路径模板可通过target_path_pattern核对，方法有显式范围时需一致。
- `application/x-www-form-urlencoded` 才按表单解析；无Content-Type时允许非JSON/XML等结构化报文的兼容推断。JSON/XML/multipart等保留原始body条件，不将其中的等号当成参数分隔。
- query值和表单参数按已解码值匹配，原始请求体也供hook匹配。
- `exists` 与 `not_exists` 分别表示存在、缺失，请求头名称大小写无关。
- deny/sanitize/log条件要求命中PoC，allow反向判断；无法判断的结构性条件会跳过覆盖度，不能据此声称真实拦截。

## 规则生成

- 无来源IP不凭空生成IP封禁；IPv4/IPv6分别使用正确范围。
- 没有攻击特征时不能编造参数规则或已验证RASP检测点。
- 固定19类均有显式模板组合，未知类型仍可能使用default，不能把通用URI隔离当作精准漏洞修复。
- 候选上传流程另行生成draft隔离包，无PoC，保持candidate和仅结构/冲突校验标签。

## 冲突检查

- 阶段不同按request/response/runtime分开；规则ID重复仍可报告。
- 完全相同谓词A∧A先去重，可与A判等价。不同的同字段合取仍采用保守判断。
- 头字段按大小写无关方式比较；条件子集、部分正则前缀和CIDR可判包含。
- `/api(/.*)?$` 不覆盖 `/api2`。
- 等价动作不同为CONTRADICT，同动作为REDUNDANT；宽窄不同动作为SHADOW，同动作为REDUNDANT。
- 复杂正则、contains包含、优先级及产品实际执行顺序未完整建模，无报告不是完备证明。

## 金标准

策略样本包含policy、可选vuln/existing_rules、expected_integrity_codes摘要、expected_integrity_issues精确列表、expected_conflicts。

精确完整性列表按(rule_id,code,severity)多重集合比较，冲突按(rule_a,rule_b,code)多重集合比较，含重复次数。不得只按码集合或通过/失败一个布尔值评分。

新增确认记录可包含expected_required_strategy_types、expected_forbidden_strategy_types、expected_target_host/path、expected_payload_condition_fields、expected_ip_cidr，评估器都须核对。标签从输入语义先写，输出仅用于观察差异。
