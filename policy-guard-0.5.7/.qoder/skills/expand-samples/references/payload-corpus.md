# 外部 payload 语料库来源

说明：本文件保留2026-10-25的历史来源记录，文中的64条等数量不是0.3.0当前验收分母。当前为104条确认记录、86条策略样本和另设的代码/工作流评估，见项目验收说明。这些来源属于语料参考，未作为运行时Skills加载。

用于扩充 `app/core/extractor.py` 的 ATTACK_PATTERNS 或设计新漏洞样本。均为 GitHub 公开仓库：

- `Pa55w0rd/secknowledge-skill` — references/web-sqli.md、web-xss.md、web-rce.md、web-ssrf-misc.md、web-traversal.md、web-upload.md、web-xxe.md、web-deser.md：按漏洞类型整理的检测方法与 payload（源自 WooYun 案例库）。
- `yaklang/hack-skills` — skills/<topic>/SKILL.md：SSTI polyglot 探针（{{}}、${}、#{}、@{}、*{}）、waf-bypass、cmdi 等手法，适合设计新特征与对抗用例。
- `Eyadkelleh/awesome-skills-security` — skills/security-payloads：payload 列表（以 AV/Flash 为主，web 语料较少）。

## 已实施的融入方式（2026-10-25）

从语料提取保守模式并入 ATTACK_PATTERNS，并将 ssti/xxe/deserialization 加入 VULN_STRATEGY_MAP（param_validate + rasp_hook 组合）：

- sql：ORDER BY N、extractvalue/updatexml、benchmark、WAITFOR DELAY、长 hex 字面量
- xss：onload=、expression(、vbscript:
- rce：反引号命令 `\`cmd\``
- ssrf：`[::1]` IPv6 回环
- path_traversal：盘符绝对路径 `C:\windows`
- file_upload：jspx/phtml/asa/cer/asmx 等扩展名
- unauthorized_access：/swagger、/druid、/phpmyadmin、/debug
- ssti：五种插值语法；xxe：DOCTYPE 实体声明/SYSTEM 协议前缀；deserialization：Java 序列化魔数 rO0AB

## 使用规则

- 只并入可保守匹配的模式；宽泛模式（如裸 `id`、裸 `or`）会破坏生成质量。
- 新特征用现有 64 个漏洞样本跑 run_evaluation 验证无回归后再提交。
- 未能并入的外部资产（a6 的 APISIX 插件配置、hack-skills 的绕过手法）作为参照物：真实产品联调阶段做拦截率对抗测试时使用。
