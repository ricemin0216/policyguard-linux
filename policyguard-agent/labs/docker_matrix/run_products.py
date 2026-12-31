#!/usr/bin/env python3
"""Additional product validation lab: APISIX gateway container + OpenRASP plugin harness.

Complements ``run_matrix.py`` (ModSecurity):
1. APISIX: starts an APISIX container in standalone YAML mode
   (``APISIX_STAND_ALONE=true``), loads the *generated* APISIX route/plugins
   (from ``policyguard_engine.renderers.apisix``) plus a fallback route to the
   lab app, and probes control / active / host-mismatch configurations.
2. OpenRASP: runs the *generated* ``plugin_source`` inside a Node ``vm``
   sandbox with a stub ``RASP`` runtime (``rasp_harness.js``) and checks
   attack blocked / benign ignored / wrong host / wrong path / expired.

Writes ``results/products_<timestamp>.{json,md}``.
Run with the agent venv (engine import) and Docker + Node available:
    policyguard-agent/.venv/Scripts/python.exe labs/docker_matrix/run_products.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB_DIR = Path(__file__).resolve().parent
AGENT_ROOT = LAB_DIR.parents[1]
sys.path.insert(0, str(AGENT_ROOT))
sys.path.insert(0, str(LAB_DIR))

import run_matrix as rm  # noqa: E402
from policyguard_engine.renderers import apisix as apisix_renderer  # noqa: E402
from policyguard_engine.renderers import openrasp as openrasp_renderer  # noqa: E402

APISIX_IMAGE = os.environ.get("PG_APISIX_IMAGE", "docker.m.daocloud.io/apache/apisix:3.9.1-debian")
APISIX_CONTAINER = "pg-matrix-apisix"
APISIX_HOST_PORT = 18091
APISIX_CONFIG = (
    "deployment:\n"
    "  role: data_plane\n"
    "  role_data_plane:\n"
    "    config_provider: yaml\n"
)
RASP_CHECKPOINTS: dict[str, tuple[str, list[str]]] = {
    "sql_injection": ("sql", ["query"]),
    "path_traversal": ("readFile", ["path", "realpath"]),
    "command_injection": ("command", ["command"]),
}
FUTURE_NOW_MS = 4_102_444_800_000  # 2100-01-01, beyond any generated TTL


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "null"
    return json.dumps(value, ensure_ascii=False)


def _yaml_lines(value: Any, indent: int) -> list[str]:
    pad = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, dict):
                lines.append(f"{pad}{key}:")
                lines.extend(_yaml_lines(item, indent + 2))
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(item)}")
        return lines
    return [f"{pad}{_yaml_scalar(value)}"]


def apisix_standalone_yaml(rendered: dict[str, Any], upstream_node: str) -> str:
    """Wrap the generated APISIX route/plugins into a standalone YAML config."""
    route = dict(rendered.get("route") or {})
    plugins = dict(rendered.get("plugins") or {})
    lines = [
        "upstreams:",
        "  - id: 1",
        "    type: roundrobin",
        "    nodes:",
        f"      {json.dumps(upstream_node)}: 1",
        "routes:",
        "  - id: 1",
        "    priority: 10",
        "    upstream_id: 1",
    ]
    for key in ("uri", "uris", "hosts", "methods", "vars", "remote_addr"):
        if key in route and route[key] is not None:
            lines.append(f"    {key}: {_yaml_scalar(route[key])}")
    if plugins:
        lines.append("    plugins:")
        lines.extend(_yaml_lines(plugins, 6))
    lines += [
        "  - id: 2",
        "    priority: 0",
        "    uri: \"/*\"",
        "    upstream_id: 1",
        "#END",
        "",
    ]
    return "\n".join(lines)


def start_apisix(yaml_text: str) -> Path:
    config_dir = Path(tempfile.mkdtemp(prefix="pg-apisix-"))
    (config_dir / "config.yaml").write_text(APISIX_CONFIG, encoding="utf-8")
    (config_dir / "apisix.yaml").write_text(yaml_text, encoding="utf-8")
    rm.run(["docker", "rm", "-f", APISIX_CONTAINER], check=False)
    rm.run([
        "docker", "run", "-d", "--name", APISIX_CONTAINER, "--network", rm.NETWORK,
        "-p", f"127.0.0.1:{APISIX_HOST_PORT}:9080",
        "-e", "APISIX_STAND_ALONE=true",
        "-v", f"{config_dir / 'config.yaml'}:/usr/local/apisix/conf/config.yaml",
        "-v", f"{config_dir / 'apisix.yaml'}:/usr/local/apisix/conf/apisix.yaml:ro",
        APISIX_IMAGE,
    ])
    deadline = time.monotonic() + 35
    last = ""
    while time.monotonic() < deadline:
        try:
            status, _ = rm.http_get(APISIX_HOST_PORT, "/health", timeout=2)
            if status == 200:
                return config_dir
            last = f"status {status}"
        except OSError as exc:
            last = str(exc)
        time.sleep(0.4)
    logs = rm.run(["docker", "logs", APISIX_CONTAINER], check=False).stderr[-1500:]
    raise RuntimeError(f"APISIX container not ready: {last}\n{logs}")


def apisix_configs(active: rm.Policy, pool: rm.Policy) -> list[tuple[str, set[str], rm.Policy, bool]]:
    active_types = set(rm.waf_types(active))
    mismatch = active.model_copy(update={"target_host": "other-host.invalid"})
    return [
        ("control(无策略)", set(), rm.subset_policy(pool, set()), False),
        ("active(实际下发)", active_types, active, False),
        ("host_mismatch(active)@other-host.invalid", active_types, mismatch, True),
    ]


def run_openrasp(spec: dict[str, str], active: rm.Policy, node: str) -> dict[str, Any]:
    rendered = openrasp_renderer.render(active)
    plugin_source = rendered.get("plugin_source")
    result: dict[str, Any] = {
        "key": spec["key"],
        "plugin_filename": rendered.get("plugin_filename"),
        "supported_checkpoints": rendered.get("supported_checkpoints"),
        "notes": rendered.get("notes"),
        "checkpoints": [],
        "cases": [],
        "all_passed": False,
    }
    if not isinstance(plugin_source, str) or not plugin_source.strip():
        result["error"] = "no plugin_source generated"
        return result
    checkpoint, fields = RASP_CHECKPOINTS[spec["key"]]
    context = {"header": {"host": "matrix-app:8000"}, "method": "GET", "path": spec["path"]}
    attack = {field: spec["attack_value"] for field in fields}
    benign = {field: spec["benign_value"] for field in fields}
    cases = [
        {"name": "attack", "checkpoint": checkpoint, "params": attack, "context": context,
         "expect": "block"},
        {"name": "benign", "checkpoint": checkpoint, "params": benign, "context": context,
         "expect": "ignore"},
        {"name": "wrong_host", "checkpoint": checkpoint, "params": attack,
         "context": {**context, "header": {"host": "other-host.invalid"}}, "expect": "ignore"},
        {"name": "wrong_path", "checkpoint": checkpoint, "params": attack,
         "context": {**context, "path": "/other"}, "expect": "ignore"},
        {"name": "expired", "checkpoint": checkpoint, "params": attack, "context": context,
         "expect": "ignore", "expired": True},
    ]
    payload = {"plugin_source": plugin_source, "future_now_ms": FUTURE_NOW_MS, "cases": cases}
    done = subprocess.run(
        [node, str(LAB_DIR / "rasp_harness.js")],
        input=json.dumps(payload, ensure_ascii=False),
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
    )
    if done.returncode != 0:
        result["error"] = f"node harness failed: {(done.stderr or done.stdout)[-500:]}"
        return result
    output = json.loads(done.stdout)
    result["checkpoints"] = output.get("checkpoints", [])
    result["cases"] = output.get("results", [])
    result["all_passed"] = bool(result["cases"]) and all(bool(c.get("pass")) for c in result["cases"])
    return result


def main() -> int:
    if not shutil.which("docker"):
        raise SystemExit("docker CLI not found")
    node = shutil.which("node")
    if not node:
        raise SystemExit("node runtime not found (required for the OpenRASP plugin harness)")
    rm.run(["docker", "info"], timeout=30)
    if rm.run(["docker", "image", "inspect", APISIX_IMAGE], check=False).returncode != 0:
        raise SystemExit(
            f"APISIX image {APISIX_IMAGE} not found; run: docker pull {APISIX_IMAGE}")
    print("[1/4] building/starting lab app ...", flush=True)
    rm.run(["docker", "build", "-t", rm.APP_IMAGE, "-f", str(LAB_DIR / "apps" / "Dockerfile"),
            str(LAB_DIR / "apps")], cwd=LAB_DIR)
    rm.run(["docker", "rm", "-f", rm.APP_CONTAINER], check=False)
    rm.run(["docker", "network", "rm", rm.NETWORK], check=False)
    rm.run(["docker", "network", "create", rm.NETWORK])
    rm.run(["docker", "run", "-d", "--name", rm.APP_CONTAINER, "--network", rm.NETWORK,
            "--network-alias", rm.APP_HOST, "-p", f"127.0.0.1:{rm.APP_HOST_PORT}:{rm.APP_PORT}",
            rm.APP_IMAGE])
    deadline = time.monotonic() + 20
    while True:
        try:
            if rm.http_get(rm.APP_HOST_PORT, "/health", timeout=2)[0] == 200:
                break
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError("lab app did not become ready")
        time.sleep(0.3)

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "app_image": rm.APP_IMAGE,
        "apisix": {"image": APISIX_IMAGE, "inputs": []},
        "openrasp": {"inputs": []},
    }
    apisix_total = apisix_passed = rasp_total = rasp_passed = 0
    try:
        print("[2/4] running APISIX standalone matrix ...", flush=True)
        for spec in rm.INPUTS:
            vuln = rm.build_vuln(spec)
            active, pool, _alts = rm.build_real_policy(vuln, spec["path"])
            entry: dict[str, Any] = {"key": spec["key"], "route": spec["path"], "configs": []}
            for label, types, variant, mismatch in apisix_configs(active, pool):
                rendered = apisix_renderer.render(variant)
                yaml_text = apisix_standalone_yaml(rendered, f"{rm.APP_HOST}:{rm.APP_PORT}")
                config_dir = start_apisix(yaml_text)
                try:
                    probes = rm.run_probes(APISIX_HOST_PORT, spec)
                finally:
                    rm.run(["docker", "rm", "-f", APISIX_CONTAINER], check=False)
                    shutil.rmtree(config_dir, ignore_errors=True)
                for probe_name, probe in probes.items():
                    expect_block = rm.expected_for(types, mismatch, probe_name)
                    expected = "BLOCKED" if expect_block else "ALLOWED"
                    actual = "BLOCKED" if probe["blocked"] else "ALLOWED"
                    ok = actual == expected
                    if probe_name == "attack":
                        exploited = bool(probe["exploit_marker"])
                        probe["exploited"] = exploited
                        ok = ok and (exploited != expect_block)
                    probe["expected"] = expected
                    probe["pass"] = ok
                all_ok = all(bool(p["pass"]) for p in probes.values())
                apisix_total += 1
                apisix_passed += int(all_ok)
                entry["configs"].append({
                    "config": label,
                    "plugins": sorted((rendered.get("plugins") or {}).keys()),
                    "block_rules": [
                        rule for rule in
                        (rendered.get("plugins") or {}).get("uri-blocker", {}).get("block_rules", [])
                    ],
                    "probes": probes,
                    "all_passed": all_ok,
                })
                print(f"  apisix  {spec['key']:18s} {label:48s} {'PASS' if all_ok else 'FAIL'}",
                      flush=True)
            report["apisix"]["inputs"].append(entry)

        print("[3/4] running OpenRASP plugin harness ...", flush=True)
        for spec in rm.INPUTS:
            vuln = rm.build_vuln(spec)
            active, _pool, _alts = rm.build_real_policy(vuln, spec["path"])
            result = run_openrasp(spec, active, node)
            rasp_total += len(result["cases"])
            rasp_passed += sum(1 for case in result["cases"] if case.get("pass"))
            report["openrasp"]["inputs"].append(result)
            print(f"  openrasp {spec['key']:17s} checkpoints={result['checkpoints']} "
                  f"{'PASS' if result['all_passed'] else 'FAIL'}", flush=True)
    finally:
        rm.run(["docker", "rm", "-f", APISIX_CONTAINER], check=False)
        rm.run(["docker", "rm", "-f", rm.APP_CONTAINER], check=False)
        rm.run(["docker", "network", "rm", rm.NETWORK], check=False)

    report["summary"] = {
        "apisix_combos": apisix_total, "apisix_passed": apisix_passed,
        "openrasp_cases": rasp_total, "openrasp_passed": rasp_passed,
    }
    results_dir = LAB_DIR / "results"
    results_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = results_dir / f"products_{stamp}.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# APISIX 与 OpenRASP 渲染验证结果",
        "",
        f"- 生成时间（UTC）：{report['generated_at']}",
        f"- 应用镜像：`{rm.APP_IMAGE}`；APISIX 镜像：`{APISIX_IMAGE}`（standalone YAML 模式）",
        f"- APISIX 组合：{apisix_total}，通过 {apisix_passed}；OpenRASP 模拟用例：{rasp_total}，通过 {rasp_passed}",
        "",
        "## APISIX（真实容器加载生成的 route/plugins）",
        "",
    ]
    for entry in report["apisix"]["inputs"]:
        lines += [
            f"### {entry['key']}（`{entry['route']}`）",
            "",
            "| 配置 | 插件 | block_rules | attack | benign+Referer | benign 无 Referer | /health | 结果 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for combo in entry["configs"]:
            cells = []
            for probe_name in ("attack", "benign_route_referer",
                               "benign_route_no_referer", "benign_other"):
                probe = combo["probes"][probe_name]
                text = f"{probe['status']} {probe['expected']}"
                if probe_name == "attack":
                    text += "（利用标记" + ("命中" if probe["exploited"] else "未命中") + "）"
                text += " PASS" if probe["pass"] else " FAIL"
                cells.append(text)
            lines.append(
                f"| `{combo['config']}` | {', '.join(combo['plugins']) or '—'} | "
                f"{'<br>'.join(combo['block_rules']) or '—'} | " + " | ".join(cells) + " | "
                + ("PASS" if combo["all_passed"] else "FAIL") + " |")
        lines.append("")
    lines += ["## OpenRASP（Node vm 模拟 RASP 运行时加载生成的 plugin_source）", ""]
    for entry in report["openrasp"]["inputs"]:
        lines += [
            f"### {entry['key']}（插件 `{entry.get('plugin_filename')}`，注册检查点 {entry['checkpoints']}）",
            "",
            "| 用例 | 检查点 | 期望 | 实际 | 结果 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for case in entry["cases"]:
            lines.append(f"| {case['name']} | {case['checkpoint']} | {case['expect']} | "
                         f"{case['actual']} | {'PASS' if case['pass'] else 'FAIL'} |")
        if entry.get("error"):
            lines.append(f"\n错误：{entry['error']}")
        lines.append("")
    md_path = results_dir / f"products_{stamp}.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[4/4] results written: {json_path.name}, {md_path.name}", flush=True)
    print(f"summary: apisix {apisix_passed}/{apisix_total}, openrasp {rasp_passed}/{rasp_total}")
    return 0 if apisix_passed == apisix_total and rasp_passed == rasp_total else 1


if __name__ == "__main__":
    raise SystemExit(main())
