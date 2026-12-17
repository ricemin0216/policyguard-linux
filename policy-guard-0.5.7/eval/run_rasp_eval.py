"""Load generated OpenRASP plugins in a minimal Node API harness.

This checks JavaScript syntax, RegExp construction and registration. It does
not emulate Java/PHP hooks or prove product-side blocking effectiveness.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.core.generator import generate_policy
from app.models.vuln import VulnRecord
from app.renderers.openrasp import render

HARNESS = r'''
const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const vm = require("node:vm");
const results = input.map(item => {
    const checkpoints = [];
    function RASP() {
        this.register = (name, fn) => { if (typeof fn !== "function") throw Error("invalid callback"); checkpoints.push(name); };
        this.log = () => {};
    }
    try { vm.runInNewContext(item.source, {RASP: RASP}, {timeout: 1000});
          return {sample: item.sample, ok: true, checkpoints: checkpoints}; }
    catch (error) { return {sample: item.sample, ok: false, error: String(error)}; }
});
process.stdout.write(JSON.stringify(results));
'''


def evaluate(node: str) -> dict:
    sources = []
    manual = []
    without_rules = []
    files = sorted((ROOT / "samples" / "vulns").glob("*.json"))
    for path in files:
        policy = generate_policy(VulnRecord(**json.loads(path.read_text(encoding="utf-8"))))
        result = render(policy)
        if result["plugin_source"]:
            sources.append({"sample": path.stem, "source": result["plugin_source"]})
        elif any(r.type == "rasp_hook" for r in policy.rules):
            manual.append(path.stem)
        else:
            without_rules.append(path.stem)
    process = subprocess.run([node, "-e", HARNESS], input=json.dumps(sources), text=True,
                             capture_output=True, check=True, timeout=30)
    details = json.loads(process.stdout)
    return {"version": "0.3.0", "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
            "node_version": subprocess.check_output([node, "--version"], text=True).strip(),
            "total_vulnerability_samples": len(files), "plugin_supported_samples": len(sources),
            "plugin_load_passed": sum(i["ok"] for i in details),
            "registered_callback_count": sum(len(i.get("checkpoints", [])) for i in details),
            "manual_rasp_suggestion_samples": len(manual), "samples_without_rasp_rule": len(without_rules),
            "scope": "Node vm syntax/RegExp construction/registration only; actual OpenRASP agent integration remains untested",
            "details": details, "manual_samples": manual, "no_rasp_rule_samples": without_rules}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", default=os.environ.get("POLICY_GUARD_NODE") or shutil.which("node"))
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "openrasp-acceptance-0.3.0.json")
    args = parser.parse_args()
    if not args.node:
        parser.error("需要 Node.js；请设置 POLICY_GUARD_NODE 或 --node")
    result = evaluate(args.node)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("total_vulnerability_samples", "plugin_supported_samples", "plugin_load_passed", "registered_callback_count", "manual_rasp_suggestion_samples", "samples_without_rasp_rule")}, ensure_ascii=False))
    raise SystemExit(0 if result["plugin_load_passed"] == result["plugin_supported_samples"] else 1)
