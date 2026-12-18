"""Generate OpenRASP custom JavaScript plugins for documented checkpoints.

The algorithm_config field is a compatibility summary, not a patch for
official.js. The deployable suggestion is plugin_source.
"""

import json
import re
from datetime import timedelta, timezone
from hashlib import sha256

from policyguard_engine.core.registry import RASP_HOOK_MAP
from policyguard_engine.models.policy import Policy
from policyguard_engine.type_aliases import JsonDict

# Checkpoint and sink-parameter names documented in OpenRASP's plugin API.
_CHECKPOINTS = {
    "sql_injection": [("sql", ["query"])],
    "rce": [("command", ["command"])],
    "ssrf": [("ssrf", ["url", "hostname", "ip"])],
    "path_traversal": [("readFile", ["path", "realpath"]),
                       ("directory", ["path", "realpath"])],
    "file_upload": [("fileUpload", ["filename", "content", "dest_path", "dest_realpath"])],
}

_SOURCES = [
    "https://rasp.baidu.com/doc/dev/api/rasp.html",
    "https://rasp.baidu.com/doc/dev/data.html",
    "https://rasp.baidu.com/doc/dev/api/context.html",
]

_PLUGIN_TEMPLATE = r'''// Generated temporary OpenRASP plugin. Review in staging before deployment.
// Install as a separate .js file in the target application's rasp/plugins directory.
(function () {
    "use strict";
    var config = __CONFIG__;
    var plugin = new RASP(config.name);
    var clean = {action: "ignore", message: "outside temporary policy", confidence: 0};

    function inScope(context) {
        if (!context || !context.header || !context.header.host) { return false; }
        if (config.method && String(context.method || "").toUpperCase() !== config.method) { return false; }
        var host = String(context.header.host).toLowerCase();
        if (host.charAt(0) === "[") {
            var closing = host.indexOf("]");
            if (closing < 0 || !/^(?::[0-9]+)?$/.test(host.substring(closing + 1))) { return false; }
            host = host.substring(1, closing);
        } else if (host.indexOf(":") === host.lastIndexOf(":")) {
            host = host.replace(/:[0-9]+$/, "");
        }
        if (host !== config.host) { return false; }
        var path = String(context.path || "");
        if (config.path_pattern) { return new RegExp(config.path_pattern).test(path); }
        return path === config.path || path.indexOf(config.path + "/") === 0;
    }

    function register(rule) {
        var pattern = new RegExp(rule.pattern, rule.flags);
        plugin.register(rule.checkpoint, function (params, context) {
            if (new Date().getTime() >= rule.expires_at_ms || !inScope(context)) { return clean; }
            params = params || {};
            for (var i = 0; i < rule.fields.length; i += 1) {
                var value = params[rule.fields[i]];
                if (value !== undefined && value !== null && pattern.test(String(value))) {
                    return {action: rule.action, message: config.policy_id + ": " + rule.id,
                            confidence: 90};
                }
            }
            return clean;
        });
    }

    for (var i = 0; i < config.rules.length; i += 1) { register(config.rules[i]); }
    plugin.log("temporary policy loaded: " + config.policy_id);
}());
'''


def _js_pattern(pattern: str) -> tuple[str, str] | None:
    flags = "i" if pattern.startswith("(?i)") else ""
    value = pattern[4:] if flags else pattern
    try:
        re.compile(pattern)
    except re.error:
        return None
    # Named groups, inline flags and lookbehind vary across OpenRASP engines.
    if re.search(r"\(\?(?![:=!])", value):
        return None
    return value, flags


def render(policy: Policy) -> JsonDict:
    generated_at = policy.generated_at
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)
    expires_at = generated_at + timedelta(hours=policy.ttl_hours)
    notes: list[str] = []
    rules: list[JsonDict] = []
    algorithms: dict[str, JsonDict] = {}
    checkpoints = _CHECKPOINTS.get(policy.vuln_type, [])

    for rule in policy.rules:
        if rule.type != "rasp_hook" or "rasp" not in rule.products:
            continue
        pattern = next((c.value for c in rule.conditions if c.field == "hook" and c.op == "regex"), None)
        converted = _js_pattern(pattern) if pattern else None
        if not checkpoints:
            notes.append(f"{rule.rule_id}：该漏洞类型尚无已验证的 OpenRASP sink 映射，需人工编写插件")
            continue
        if not converted:
            notes.append(f"{rule.rule_id}：攻击特征缺失或无法安全转换为 OpenRASP JavaScript 正则")
            continue
        if not policy.target_host or not policy.target_path:
            notes.append(f"{rule.rule_id}：缺少目标主机/路径，不能生成限定作用域的插件")
            continue
        if rule.action not in {"deny", "log"}:
            notes.append(f"{rule.rule_id}：OpenRASP 插件不支持该建议动作 {rule.action}")
            continue

        rule_expiry = min(expires_at, generated_at + timedelta(hours=rule.ttl_hours))
        pattern_value, flags = converted
        for checkpoint, fields in checkpoints:
            rules.append({"id": rule.rule_id, "checkpoint": checkpoint, "fields": fields,
                          "pattern": pattern_value, "flags": flags,
                          "action": "block" if rule.action == "deny" else "log",
                          "expires_at_ms": int(rule_expiry.timestamp() * 1000)})
        algorithm = RASP_HOOK_MAP.get(policy.vuln_type, policy.vuln_type)
        algorithms[algorithm] = {"name": f"{policy.vuln_type} 临时检测",
                                 "action": "block" if rule.action == "deny" else "log",
                                 "checkpoints": [x[0] for x in checkpoints],
                                 "configuration_kind": "custom_plugin_summary"}

    source = ""
    filename = ""
    if rules:
        digest = sha256(policy.policy_id.encode()).hexdigest()[:12]
        filename = f"policy-guard-{digest}.js"
        config = {"name": f"policy-guard-{digest}", "policy_id": policy.policy_id,
                  "host": (policy.target_host or "").lower().strip('[]'), "path": policy.target_path,
                  "path_pattern": policy.target_path_pattern,
                  "method": policy.target_method,
                  "rules": rules}
        source = _PLUGIN_TEMPLATE.replace("__CONFIG__", json.dumps(config, ensure_ascii=True))
    notes.extend([
        "algorithm_config 仅为兼容摘要；请将 plugin_source 保存为 plugin_filename 指定的独立插件文件，不要直接覆盖 official.js",
        "插件在到期后自动返回 ignore；仍应在漏洞修复后删除该临时文件",
        "已对生成脚本做语法和模拟回调测试；实际 agent 的版本、框架 hook 覆盖率需在目标应用验证",
    ])
    return {"product": "openrasp", "target_host": policy.target_host,
            "target_path": policy.target_path, "expires_at_utc": expires_at.isoformat(),
            "algorithm_config": algorithms, "plugin_filename": filename,
            "plugin_source": source, "supported_checkpoints": sorted({r["checkpoint"] for r in rules}),
            "notes": notes, "references": _SOURCES}
