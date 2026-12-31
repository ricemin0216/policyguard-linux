#!/usr/bin/env python3
"""PolicyGuard docker matrix lab (requirement 5).

For three vulnerable test inputs (SQL injection, path traversal, command
injection) this script:

1. builds a zero-dependency lab app image (python:3.12-slim) exposing the
   vulnerable routes plus /health;
2. generates PolicyGuard protection policies from VulnRecord inputs with the
   shared engine (same deterministic generator/renderer as the server);
3. starts a real ModSecurity container (owasp/modsecurity-crs nginx, CRS
   rules excluded so only the generated rules run) for every rule-type
   combination (block_uri / param_validate / header_validate subsets, plus
   empty control and host-mismatch config) and probes attack/benign requests;
4. writes results/matrix_<timestamp>.{json,md}.

Run with the agent venv (engine import) from the repo:
    policyguard-agent/.venv/Scripts/python.exe labs/docker_matrix/run_matrix.py
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

LAB_DIR = Path(__file__).resolve().parent
AGENT_ROOT = LAB_DIR.parents[1]
sys.path.insert(0, str(AGENT_ROOT))

from policyguard_engine.core.code_workflow import route_pattern  # noqa: E402
from policyguard_engine.core.generator import generate_policy  # noqa: E402
from policyguard_engine.core.http_scope import (  # noqa: E402
    scoped_conditions,
    separate_covered_alternatives,
)
from policyguard_engine.models.policy import Policy  # noqa: E402
from policyguard_engine.models.vuln import VulnRecord  # noqa: E402
from policyguard_engine.renderers import modsecurity  # noqa: E402

APP_IMAGE = "pg-matrix-app:lab"
MODSEC_IMAGE = os.environ.get("PG_MODSEC_IMAGE", "pg-modsecurity-crs:lab")
MODSEC_SOURCE_DEFAULT = "0141ad826b50"  # local owasp/modsecurity-crs (untagged) image id
NETWORK = "pg-matrix-net"
APP_CONTAINER = "pg-matrix-app"
MODSEC_CONTAINER = "pg-matrix-modsec"
APP_HOST = "matrix-app"
APP_PORT = 8000
APP_HOST_PORT = 18080
MODSEC_HOST_PORT = 18090
WAF_RENDERABLE = ("block_uri", "param_validate", "header_validate")

INPUTS = [
    {
        "key": "sql_injection",
        "vuln_type": "sql_injection",
        "cwe": "CWE-89",
        "title": "SQL 注入 /search?q=",
        "path": "/search",
        "param": "q",
        "attack_value": "' OR '1'='1",
        "benign_value": "apple",
        "exploit_marker": "banana",
    },
    {
        "key": "path_traversal",
        "vuln_type": "path_traversal",
        "cwe": "CWE-22",
        "title": "路径遍历 /file?name=",
        "path": "/file",
        "param": "name",
        "attack_value": "../secret.txt",
        "benign_value": "ok.txt",
        "exploit_marker": "LAB-SECRET-CANARY",
    },
    {
        "key": "command_injection",
        "vuln_type": "rce",
        "cwe": "CWE-78",
        "title": "命令注入 /ping?host=",
        "path": "/ping",
        "param": "host",
        "attack_value": "127.0.0.1;id",
        "benign_value": "127.0.0.1",
        "exploit_marker": "uid=",
    },
]

SETUP_TEMPLATE = (
    "# PolicyGuard docker matrix lab: only generated rules, OWASP CRS excluded\n"
    "Include /etc/modsecurity.d/modsecurity.conf\n"
    "Include /etc/modsecurity.d/modsecurity-override.conf\n"
)


def run(cmd: list[str], *, cwd: Path | None = None, check: bool = True,
        timeout: int = 180) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and done.returncode != 0:
        raise RuntimeError(f"command failed ({done.returncode}): {' '.join(cmd)}\n"
                           f"{done.stdout[-2000:]}\n{done.stderr[-2000:]}")
    return done


def http_get(port: int, path: str, extra: dict[str, str] | None = None,
             timeout: float = 8.0) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {
        "Host": f"{APP_HOST}:{APP_PORT}",
        "User-Agent": "PolicyGuard-Lab/1.0",
        "Accept": "*/*",
        "Connection": "close",
    }
    if extra:
        headers.update(extra)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read().decode("utf-8", errors="replace")
        return response.status, body
    finally:
        conn.close()


def ensure_modsec_image() -> None:
    if run(["docker", "image", "inspect", MODSEC_IMAGE], check=False).returncode == 0:
        return
    if run(["docker", "image", "inspect", MODSEC_SOURCE_DEFAULT], check=False).returncode != 0:
        raise SystemExit(
            f"ModSecurity image {MODSEC_IMAGE} not found and source image "
            f"{MODSEC_SOURCE_DEFAULT} is missing; set PG_MODSEC_IMAGE to a local "
            "owasp/modsecurity-crs image id/tag")
    run(["docker", "tag", MODSEC_SOURCE_DEFAULT, MODSEC_IMAGE])


def build_vuln(spec: dict[str, str]) -> VulnRecord:
    attack_query = urlencode({spec["param"]: spec["attack_value"]})
    return VulnRecord(
        vuln_id=f"LAB-{spec['key'].upper()}",
        vuln_type=spec["vuln_type"],
        cwe=spec["cwe"],
        title=spec["title"],
        severity="high",
        target={"scheme": "http", "host": APP_HOST, "port": APP_PORT},
        poc={
            "method": "GET",
            "uri": f"http://{APP_HOST}:{APP_PORT}{spec['path']}?{attack_query}",
            "headers": {"Host": f"{APP_HOST}:{APP_PORT}",
                        "User-Agent": "PolicyGuard-Lab/1.0"},
            "query": {spec["param"]: spec["attack_value"]},
        },
        description=f"PolicyGuard docker matrix lab input: {spec['title']}",
    )


def waf_types(policy: Policy) -> list[str]:
    kinds = {rule.type for rule in policy.rules if "waf" in rule.products}
    return [name for name in WAF_RENDERABLE if name in kinds]


def build_real_policy(vuln: VulnRecord, route: str) -> tuple[Policy, Policy, list[dict[str, object]]]:
    """Mirror the server pipeline: scope rules to the route, split covered alternatives."""
    policy = generate_policy(vuln)
    policy.target_path_pattern = route_pattern(route)
    policy.target_method = "GET"
    for rule in policy.rules:
        rule.conditions = scoped_conditions(rule.conditions, policy.target_path_pattern,
                                            policy.target_method)
    alternatives = separate_covered_alternatives(policy)
    pool_rules = list(policy.rules) + [
        type(policy.rules[0]).model_validate(item["rule"]) for item in alternatives
    ]
    pool = policy.model_copy(update={"rules": pool_rules})
    return policy, pool, alternatives


def subset_policy(policy: Policy, types: set[str] | None, *, host: str | None = None) -> Policy:
    update: dict[str, object] = {}
    if types is not None:
        update["rules"] = [r for r in policy.rules if r.type in types]
    if host is not None:
        update["target_host"] = host
    return policy.model_copy(update=update)


def config_combos(active: Policy, pool: Policy) -> list[tuple[str, set[str], Policy, bool]]:
    available = waf_types(pool)
    active_types = set(waf_types(active))
    combos: list[tuple[str, set[str], Policy, bool]] = [
        ("control(无策略)", set(), subset_policy(pool, set()), False),
        ("active(实际下发)", active_types, active, False),
    ]
    for mask in range(1, 1 << len(available)):
        chosen = {name for index, name in enumerate(available) if mask >> index & 1}
        if chosen == active_types:
            continue
        label = "备选子集:" + "+".join(name for name in available if name in chosen)
        combos.append((label, chosen, subset_policy(pool, chosen), False))
    full = set(available)
    combos.append(("host_mismatch(" + "+".join(available) + ")@other-host.invalid",
                   full, subset_policy(pool, None, host="other-host.invalid"), True))
    return combos


def expected_for(types: set[str], mismatch: bool, probe: str) -> bool:
    """Return whether the probe is expected to be blocked (403)."""
    if mismatch:
        return False
    if probe == "attack":
        return bool(types)
    if probe == "benign_route_referer":
        return "block_uri" in types
    if probe == "benign_route_no_referer":
        return "block_uri" in types or "header_validate" in types
    return False  # benign_other


def run_probes(port: int, spec: dict[str, str]) -> dict[str, dict[str, object]]:
    attack_query = urlencode({spec["param"]: spec["attack_value"]})
    benign_query = urlencode({spec["param"]: spec["benign_value"]})
    referer = {"Referer": f"http://{APP_HOST}:{APP_PORT}/"}
    probes = [
        ("attack", f"{spec['path']}?{attack_query}", {}),
        ("benign_route_referer", f"{spec['path']}?{benign_query}", referer),
        ("benign_route_no_referer", f"{spec['path']}?{benign_query}", {}),
        ("benign_other", "/health", {}),
    ]
    results: dict[str, dict[str, object]] = {}
    for name, path, extra in probes:
        status, body = http_get(port, path, extra)
        results[name] = {
            "status": status,
            "blocked": status == 403,
            "exploit_marker": spec["exploit_marker"] in body,
        }
    return results


def start_modsec(rules_text: str) -> Path:
    config_dir = Path(tempfile.mkdtemp(prefix="pg-matrix-"))
    (config_dir / "setup.conf.template").write_text(SETUP_TEMPLATE, encoding="utf-8")
    body = rules_text.strip() + "\n" if rules_text.strip() else "# no generated rules\n"
    (config_dir / "modsecurity-override.conf.template").write_text(
        "# PolicyGuard docker matrix generated rules\n" + body, encoding="utf-8")
    run(["docker", "rm", "-f", MODSEC_CONTAINER], check=False)
    run([
        "docker", "run", "-d", "--name", MODSEC_CONTAINER,
        "--network", NETWORK,
        "-p", f"127.0.0.1:{MODSEC_HOST_PORT}:8080",
        "-e", f"BACKEND=http://{APP_HOST}:{APP_PORT}",
        "-e", f"SERVER_NAME={APP_HOST}",
        "-v", f"{config_dir / 'setup.conf.template'}:/etc/nginx/templates/modsecurity.d/setup.conf.template:ro",
        "-v", f"{config_dir / 'modsecurity-override.conf.template'}"
              ":/etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template:ro",
        MODSEC_IMAGE,
    ])
    deadline = time.monotonic() + 30
    last = ""
    while time.monotonic() < deadline:
        try:
            status, _ = http_get(MODSEC_HOST_PORT, "/health", timeout=2)
            if status == 200:
                return config_dir
            last = f"status {status}"
        except OSError as exc:
            last = str(exc)
        time.sleep(0.3)
    logs = run(["docker", "logs", MODSEC_CONTAINER], check=False).stderr[-1500:]
    raise RuntimeError(f"ModSecurity container not ready: {last}\n{logs}")


def main() -> int:
    if not shutil.which("docker"):
        raise SystemExit("docker CLI not found")
    run(["docker", "info"], timeout=30)
    ensure_modsec_image()
    print("[1/4] building lab app image ...", flush=True)
    run(["docker", "build", "-t", APP_IMAGE, "-f", str(LAB_DIR / "apps" / "Dockerfile"),
         str(LAB_DIR / "apps")], cwd=LAB_DIR)
    run(["docker", "rm", "-f", APP_CONTAINER], check=False)
    run(["docker", "network", "rm", NETWORK], check=False)
    run(["docker", "network", "create", NETWORK])
    print("[2/4] starting lab app container ...", flush=True)
    run(["docker", "run", "-d", "--name", APP_CONTAINER, "--network", NETWORK,
         "--network-alias", APP_HOST, "-p", f"127.0.0.1:{APP_HOST_PORT}:{APP_PORT}",
         APP_IMAGE])
    deadline = time.monotonic() + 20
    while True:
        try:
            if http_get(APP_HOST_PORT, "/health", timeout=2)[0] == 200:
                break
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError("lab app did not become ready")
        time.sleep(0.3)

    report: dict[str, object] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "app_image": APP_IMAGE,
        "modsecurity_image": MODSEC_IMAGE,
        "inputs": [],
    }
    total = passed = 0
    try:
        print("[3/4] running rule-combination matrix ...", flush=True)
        for spec in INPUTS:
            vuln = build_vuln(spec)
            active_policy, pool_policy, alternatives = build_real_policy(vuln, spec["path"])
            entry: dict[str, object] = {
                "key": spec["key"],
                "vuln_type": vuln.vuln_type,
                "route": spec["path"],
                "param": spec["param"],
                "attack_value": spec["attack_value"],
                "policy_rules": [
                    {"type": r.type, "products": r.products} for r in active_policy.rules
                ],
                "alternative_rules": [
                    {"type": item["rule"]["type"], "covered_by": item["covered_by"]}
                    for item in alternatives
                ],
                "combos": [],
            }
            for label, types, variant, mismatch in config_combos(active_policy, pool_policy):
                rules_text = modsecurity.render(variant)
                config_dir = start_modsec(rules_text)
                try:
                    probes = run_probes(MODSEC_HOST_PORT, spec)
                finally:
                    run(["docker", "rm", "-f", MODSEC_CONTAINER], check=False)
                    shutil.rmtree(config_dir, ignore_errors=True)
                for probe_name, probe in probes.items():
                    expect_block = expected_for(types, mismatch, probe_name)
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
                total += 1
                passed += int(all_ok)
                entry["combos"].append({
                    "config": label,
                    "rule_types": sorted(types) if not label.startswith("control") else [],
                    "rendered_rule_lines": sum(
                        1 for line in rules_text.splitlines() if line.startswith("SecRule")),
                    "probes": probes,
                    "all_passed": all_ok,
                })
                print(f"  {spec['key']:18s} {label:52s} {'PASS' if all_ok else 'FAIL'}", flush=True)
            report["inputs"].append(entry)
    finally:
        run(["docker", "rm", "-f", MODSEC_CONTAINER], check=False)
        run(["docker", "rm", "-f", APP_CONTAINER], check=False)
        run(["docker", "network", "rm", NETWORK], check=False)

    report["summary"] = {"total_combos": total, "passed": passed, "failed": total - passed}
    results_dir = LAB_DIR / "results"
    results_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = results_dir / f"matrix_{stamp}.json"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# Docker 靶场矩阵结果",
        "",
        f"- 生成时间（UTC）：{report['generated_at']}",
        f"- 应用镜像：`{APP_IMAGE}`（python:3.12-slim + 漏洞应用）",
        f"- 防护镜像：`{MODSEC_IMAGE}`（owasp/modsecurity-crs，仅加载生成的 SecRule）",
        f"- 组合总数：{total}，通过 {passed}，失败 {total - passed}",
        "",
    ]
    for entry in report["inputs"]:
        lines += [
            f"## {entry['key']}（{entry['vuln_type']}，`{entry['route']}?{entry['param']}=`）",
            "",
            "| 配置组合 | attack | benign+Referer | benign 无 Referer | /health | 结果 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for combo in entry["combos"]:
            cells = []
            for probe_name in ("attack", "benign_route_referer",
                               "benign_route_no_referer", "benign_other"):
                probe = combo["probes"][probe_name]
                text = f"{probe['status']} {probe['expected']}"
                if probe_name == "attack":
                    text += "（利用标记" + ("命中" if probe["exploited"] else "未命中") + "）"
                text += " PASS" if probe["pass"] else " FAIL"
                cells.append(text)
            lines.append(f"| `{combo['config']}` | " + " | ".join(cells) + " | "
                         + ("PASS" if combo["all_passed"] else "FAIL") + " |")
        lines.append("")
    md_path = results_dir / f"matrix_{stamp}.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[4/4] results written: {json_path.name}, {md_path.name}")
    print(f"summary: {passed}/{total} combos passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
