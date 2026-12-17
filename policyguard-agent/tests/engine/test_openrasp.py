"""Exercise generated OpenRASP callbacks with a small documented-API harness."""

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone

import pytest

from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.renderers.openrasp import render


def _policy(vuln_type="sql_injection", pattern=r"(?i)union\s+select"):
    return Policy(
        policy_id="P-SQL", vuln_id="V", vuln_type=vuln_type,
        target_host="app.example.com", target_path="/api/search",
        generated_at=datetime(2026, 10, 26, tzinfo=timezone.utc),
        rules=[PolicyRule(rule_id="hook", type="rasp_hook", products=["rasp"],
                          conditions=[Condition(field="hook", op="regex", value=pattern)])],
    )


def test_rasp_plugin_uses_documented_sink_and_no_undocumented_algorithm_patch():
    result = render(_policy())
    assert result["supported_checkpoints"] == ["sql"]
    assert result["plugin_filename"].endswith(".js")
    assert "new RASP" in result["plugin_source"]
    assert result["algorithm_config"]["sql_userinput"]["configuration_kind"] == "custom_plugin_summary"
    assert "params" not in result["algorithm_config"]["sql_userinput"]


def test_unsupported_rasp_mapping_is_explicit():
    result = render(_policy("xss", r"<script"))
    assert not result["plugin_source"]
    assert not result["algorithm_config"]
    assert any("尚无已验证" in note for note in result["notes"])


def test_generated_rasp_plugin_blocks_only_scoped_live_sink_matches():
    node = os.environ.get("POLICY_GUARD_NODE") or shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for the generated JavaScript callback test")
    result = render(_policy())
    live_time = int(datetime(2026, 10, 27, tzinfo=timezone.utc).timestamp() * 1000)
    expired_time = int(datetime(2026, 10, 30, tzinfo=timezone.utc).timestamp() * 1000)
    context = {"header": {"host": "APP.EXAMPLE.COM:443"}, "path": "/api/search"}
    cases = [
        {"time": live_time, "params": {"query": "1 UNION SELECT password"}, "context": context},
        {"time": live_time, "params": {"query": "select name from users"}, "context": context},
        {"time": live_time, "params": {"query": "UNION SELECT password"},
         "context": {"header": {"host": "other.example.com"}, "path": "/api/search"}},
        {"time": live_time, "params": {"query": "UNION SELECT password"},
         "context": {"header": {"host": "app.example.com"}, "path": "/other"}},
        {"time": expired_time, "params": {"query": "UNION SELECT password"}, "context": context},
    ]
    harness = r'''
const vm = require("node:vm");
const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const callbacks = {};
let clock = 0;
function RASP() {
    this.register = function (checkpoint, callback) { callbacks[checkpoint] = callback; };
    this.log = function () {};
}
function TestDate() { this.getTime = function () { return clock; }; }
vm.runInNewContext(input.source, {RASP: RASP, Date: TestDate});
const actions = input.cases.map(function (item) {
    clock = item.time;
    return callbacks.sql(item.params, item.context).action;
});
process.stdout.write(JSON.stringify(actions));
'''
    process = subprocess.run([node, "-e", harness],
                             input=json.dumps({"source": result["plugin_source"], "cases": cases}),
                             text=True, capture_output=True, check=True)
    assert json.loads(process.stdout) == ["block", "ignore", "ignore", "ignore", "ignore"]
