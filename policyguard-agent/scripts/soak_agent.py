"""Long-running soak test for the PolicyGuard agent with fault injection.

Runs cycles of unique defects for a fixed duration through a local fault proxy
that periodically returns 503 or resets connections on status polls, and
injects unsupported defects at a fixed cadence. Expected permanent failures
(UNSUPPORTED_DEFECT_TYPE) are counted separately from unexpected failures.
Does not print the token.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import psutil

from policyguard_agent.client import PolicyGuardClient
from policyguard_agent.config import AgentConfig
from policyguard_agent.models import Defect
from policyguard_agent.orchestrator import Orchestrator

EXPECTED_PREFIX = "FAULT-UNSUP-"
DEFAULT_ENV_CANDIDATES = ("deploy/linux/.env", "deploy/prod/.env", "deploy/windows/.env")


def default_env_file(base: Path | None = None) -> str:
    root = Path(base) if base else Path(".")
    for candidate in DEFAULT_ENV_CANDIDATES:
        if (root / candidate).is_file():
            return candidate
    return DEFAULT_ENV_CANDIDATES[0]


def read_token(env_file: Path | None):
    if os.environ.get("PG_AGENT_TOKEN"):
        return os.environ["PG_AGENT_TOKEN"]
    if env_file and env_file.exists():
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            if line.startswith("PG_PROXY_TOKEN="):
                return line.split("=", 1)[1].strip()
    return None


def find_services():
    pg, gw = [], []
    for proc in psutil.process_iter(["pid", "cmdline", "memory_info"]):
        try:
            cmd = " ".join(proc.info["cmdline"] or [])
        except Exception:
            continue
        if "uvicorn app.main:app" in cmd:
            pg.append(proc)
        elif "policyguard_agent.gateway" in cmd:
            gw.append(proc)
    return pg, gw


def rss_mb(procs):
    total = 0
    for proc in procs:
        try:
            total += proc.memory_info().rss
        except Exception:
            pass
    return round(total / 1024 / 1024, 1)


def make_defects(cycle: int, count: int, inject_unsupported: bool):
    out = []
    for i in range(count):
        if i % 2 == 0:
            rule, cwe, line = "sql_injection", "CWE-89", 11
        else:
            rule, cwe, line = "xss", "CWE-79", 17
        out.append(Defect.from_mapping({
            "defectId": f"SOAK-{cycle:03d}-{i:03d}",
            "filePath": "app.py", "lineNum": line, "ruleName": rule, "cweId": cwe,
        }))
    if inject_unsupported:
        out.append(Defect.from_mapping({
            "defectId": f"{EXPECTED_PREFIX}{cycle:03d}",
            "filePath": "app.py",
            "lineNum": 11,
            "ruleName": "unsupported_injection",
            "cweId": "CWE-9998",
        }))
    return out


def classify_outcomes(outcomes) -> dict:
    """Separate expected injected failures from unexpected failures."""
    injected = [o for o in outcomes if o.defect.defect_id.startswith(EXPECTED_PREFIX)]
    expected = [o for o in injected if o.status == "FAILED" and o.error_kind == "permanent"]
    expected_indexes = {id(o) for o in expected}
    mismatches = [o for o in injected if id(o) not in expected_indexes]
    expected_defect_ids = {o.defect.defect_id for o in expected}
    unexpected = [
        o for o in outcomes
        if o.status in {"FAILED", "TIMEOUT", "ERROR", "CANCELED"}
        and o.defect.defect_id not in expected_defect_ids
    ]
    packages = sum(1 for o in outcomes if o.package_dir and Path(o.package_dir).exists())
    return {
        "injected": injected,
        "expected": expected,
        "mismatches": mismatches,
        "unexpected": unexpected,
        "packages": packages,
    }


class FaultProxy:
    """Local HTTP reverse proxy injecting faults into task status polls only."""

    def __init__(self, target: str, *, verify_tls: bool, fail_every: int, reset_every: int):
        self.target = target.rstrip("/")
        self.fail_every = max(0, fail_every)
        self.reset_every = max(0, reset_every)
        self._client = httpx.Client(
            base_url=self.target,
            verify=verify_tls,
            timeout=httpx.Timeout(60.0, connect=10.0),
            follow_redirects=False,
        )
        self._lock = threading.Lock()
        self.stats = {"status_requests": 0, "injected_503": 0, "injected_reset": 0, "upstream_errors": 0}
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def finish(self):
                try:
                    super().finish()
                except (OSError, ValueError):
                    pass

            def do_GET(self):
                self._serve("GET")

            def do_POST(self):
                self._serve("POST")

            def _reset(self):
                try:
                    self.connection.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                except OSError:
                    pass
                self.close_connection = True
                try:
                    self.connection.close()
                except OSError:
                    pass

            def _serve(self, method: str):
                path = self.path.split("?", 1)[0]
                is_status = (
                    method == "GET"
                    and "/task/" in path
                    and path.endswith("/status")
                    and "__pg_agent_probe__" not in path
                )
                if is_status:
                    fault = proxy.next_fault()
                    if fault == "reset":
                        self._reset()
                        return
                    if fault == "503":
                        body = b'{"detail": "injected 503"}'
                        self.send_response(503)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                body = self.rfile.read(length) if length else None
                headers = {
                    key: value
                    for key, value in self.headers.items()
                    if key.lower() not in {"host", "content-length", "connection"}
                }
                try:
                    upstream = proxy._client.request(method, self.path, headers=headers, content=body)
                except httpx.HTTPError:
                    with proxy._lock:
                        proxy.stats["upstream_errors"] += 1
                    self.send_error(502)
                    return
                payload = upstream.content
                self.send_response(upstream.status_code)
                for key, value in upstream.headers.multi_items():
                    if key.lower() in {"content-length", "content-encoding", "transfer-encoding", "connection"}:
                        continue
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def next_fault(self):
        with self._lock:
            self.stats["status_requests"] += 1
            count = self.stats["status_requests"]
            if self.reset_every and count % self.reset_every == 0:
                self.stats["injected_reset"] += 1
                return "reset"
            if self.fail_every and count % self.fail_every == 0:
                self.stats["injected_503"] += 1
                return "503"
        return None

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self.stats)

    def start(self) -> "FaultProxy":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._client.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="https://127.0.0.1:8443")
    parser.add_argument("--source", default="examples/demo_project/source.zip")
    parser.add_argument("--minutes", type=float, default=10)
    parser.add_argument("--batch-size", type=int, default=12)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--sleep", type=float, default=2.0)
    parser.add_argument("--env-file", default=os.environ.get("PG_AGENT_ENV_FILE") or default_env_file())
    parser.add_argument("--out", default="runs/soak")
    parser.add_argument("--no-verify-tls", action="store_true")
    parser.add_argument("--json", default="")
    parser.add_argument("--report", default="")
    parser.add_argument("--fault-proxy", action="store_true")
    parser.add_argument("--fault-target", default="https://127.0.0.1:8443")
    parser.add_argument("--fault-503-every", type=int, default=0)
    parser.add_argument("--fault-reset-every", type=int, default=0)
    parser.add_argument("--inject-unsupported-every", type=int, default=0)
    args = parser.parse_args()

    token = read_token(Path(args.env_file)) if args.env_file else None
    base_url = args.base_url
    proxy = None
    if args.fault_proxy and (args.fault_503_every or args.fault_reset_every):
        proxy = FaultProxy(
            args.fault_target,
            verify_tls=not args.no_verify_tls,
            fail_every=args.fault_503_every,
            reset_every=args.fault_reset_every,
        ).start()
        base_url = proxy.base_url
        print(f"fault proxy: {base_url} -> {args.fault_target} "
              f"(503 every {args.fault_503_every}, reset every {args.fault_reset_every})")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    wall_start = time.monotonic()
    deadline = wall_start + max(10.0, args.minutes * 60)
    cycles = []
    health_failures = 0
    total_tasks = total_packages = 0
    total_expected = total_unexpected = 0
    status_totals = {}
    injected_total = 0
    expected_ids: list[str] = []
    mismatches: list[dict] = []
    fault_before = proxy.snapshot() if proxy else {}

    def fault_delta(before: dict, after: dict) -> dict:
        return {key: after.get(key, 0) - before.get(key, 0) for key in after}

    try:
        while time.monotonic() < deadline:
            cycle = len(cycles) + 1
            project = f"soak-{stamp}-c{cycle:03d}"
            config = AgentConfig(
                base_url=base_url, token=token, verify_tls=not args.no_verify_tls,
                workers=args.workers, poll_initial=0.1, poll_max=0.5, task_timeout=120,
                retries=1, approval="strict", output_dir=Path(args.out),
            )
            pg_procs, gw_procs = find_services()
            pg_rss, gw_rss = rss_mb(pg_procs), rss_mb(gw_procs)
            inject_unsupported = bool(
                args.inject_unsupported_every and cycle % args.inject_unsupported_every == 0
            )
            faults_before = proxy.snapshot() if proxy else {}
            orch = Orchestrator(config)
            start = time.monotonic()
            try:
                summary = orch.run(project, args.source, make_defects(cycle, args.batch_size, inject_unsupported))
            finally:
                orch.close()
            elapsed = time.monotonic() - start
            faults = fault_delta(faults_before, proxy.snapshot()) if proxy else {}
            counts = dict(summary.counts)
            split = classify_outcomes(summary.outcomes)
            injected = split["injected"]
            expected = split["expected"]
            mismatch = split["mismatches"]
            bad = split["unexpected"]
            packages = split["packages"]
            try:
                with PolicyGuardClient(config) as client:
                    health = client.health()
                healthy = health.get("probeStatus") == 404
            except Exception:
                healthy = False
            if not healthy:
                health_failures += 1
            for key, value in counts.items():
                if key not in {"total", "reused"}:
                    status_totals[key] = status_totals.get(key, 0) + value
            total_tasks += counts.get("total", 0)
            total_expected += len(expected)
            total_unexpected += len(bad)
            total_packages += packages
            injected_total += len(injected)
            expected_ids.extend(o.defect.defect_id for o in expected)
            for outcome in mismatch:
                mismatches.append({
                    "defectId": outcome.defect.defect_id,
                    "status": outcome.status,
                    "errorKind": outcome.error_kind,
                    "error": outcome.error_message[:200],
                })
            record = {
                "cycle": cycle, "seconds": round(elapsed, 3), "tasks": counts.get("total", 0),
                "counts": counts, "expected": len(expected), "unexpected": len(bad),
                "packages": packages, "healthy": healthy,
                "pg_rss_mb": pg_rss, "gw_rss_mb": gw_rss,
                "faults": faults, "run_dir": summary.run_dir,
            }
            cycles.append(record)
            fault_text = f" 503={faults.get('injected_503', 0)} reset={faults.get('injected_reset', 0)}" if faults else ""
            if not healthy:
                print(f"cycle={cycle} health=FAIL")
            else:
                print(f"cycle={cycle} tasks={record['tasks']} sec={record['seconds']} "
                      f"unexpected={len(bad)} expected={len(expected)} pkg={packages}/{record['tasks']} "
                      f"pg={pg_rss}MB gw={gw_rss}MB{fault_text}")
            if health_failures >= 3:
                print("stopping: 3 consecutive health failures")
                break
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(args.sleep, remaining))
    finally:
        if proxy:
            proxy.stop()

    fault_after = proxy.snapshot() if proxy else {}
    fault_total = fault_delta(fault_before, fault_after) if proxy else {}
    total_elapsed = sum(c["seconds"] for c in cycles)
    wall_elapsed = time.monotonic() - wall_start
    summary = {
        "started": stamp, "minutes_target": args.minutes, "cycles": len(cycles),
        "total_tasks": total_tasks, "total_expected_failures": total_expected,
        "total_unexpected_failures": total_unexpected, "total_packages": total_packages,
        "status_totals": status_totals, "health_failures": health_failures,
        "avg_seconds_per_cycle": round(total_elapsed / len(cycles), 3) if cycles else 0,
        "avg_tasks_per_sec": round(total_tasks / total_elapsed, 3) if total_elapsed else 0,
        "wall_seconds": round(wall_elapsed, 3),
        "wall_tasks_per_sec": round(total_tasks / wall_elapsed, 3) if wall_elapsed else 0,
        "rss_first": {"pg": cycles[0]["pg_rss_mb"], "gw": cycles[0]["gw_rss_mb"]} if cycles else {},
        "rss_last": {"pg": cycles[-1]["pg_rss_mb"], "gw": cycles[-1]["gw_rss_mb"]} if cycles else {},
        "rss_max": {"pg": max((c["pg_rss_mb"] for c in cycles), default=0),
                    "gw": max((c["gw_rss_mb"] for c in cycles), default=0)},
        "fault_injection": {
            "enabled": proxy is not None,
            "target": args.fault_target if proxy else None,
            "fault_503_every": args.fault_503_every,
            "fault_reset_every": args.fault_reset_every,
            "inject_unsupported_every": args.inject_unsupported_every,
            "status_requests": fault_total.get("status_requests", 0),
            "injected_503": fault_total.get("injected_503", 0),
            "injected_reset": fault_total.get("injected_reset", 0),
            "upstream_errors": fault_total.get("upstream_errors", 0),
            "unsupported_injected": injected_total,
            "unsupported_expected_failed": len(expected_ids),
            "unsupported_mismatches": mismatches,
        },
        "cycles": cycles,
    }
    if args.json:
        Path(args.json).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.report:
        fault = summary["fault_injection"]
        lines = [
            "# Agent 长时间 soak 测试记录（含失败注入）", "",
            f"- 时间：{stamp}",
            f"- 目标时长：{args.minutes} 分钟；实际 cycles：{len(cycles)}",
            f"- 每轮缺陷：{args.batch_size}；Agent 并发：{args.workers}",
            f"- 入口：{base_url}" + ("（本地故障代理）" if proxy else ""),
            f"- 故障代理目标：{fault['target']}" if proxy else "- 故障代理：未启用",
            "",
            "| 指标 | 数值 |",
            "| --- | --- |",
            f"| 总任务 | {total_tasks} |",
            f"| 预期失败（UNSUPPORTED 注入） | {total_expected}/{injected_total} |",
            f"| 非预期异常 | {total_unexpected} |",
            f"| 包完整 | {total_packages}/{total_tasks - total_expected} |",
            f"| 状态汇总 | {status_totals} |",
            f"| 健康失败 | {health_failures} |",
            f"| 平均每轮耗时 | {summary['avg_seconds_per_cycle']}s |",
            f"| 纯编排吞吐 | {summary['avg_tasks_per_sec']} 任务/s |",
            f"| 含上传/健康/休眠的整体吞吐 | {summary['wall_tasks_per_sec']} 任务/s（{summary['wall_seconds']}s） |",
            f"| PolicyGuard RSS 首/末/峰值 | {summary['rss_first'].get('pg')} / {summary['rss_last'].get('pg')} / {summary['rss_max'].get('pg')} MB |",
            f"| Gateway RSS 首/末/峰值 | {summary['rss_first'].get('gw')} / {summary['rss_last'].get('gw')} / {summary['rss_max'].get('gw')} MB |",
            "",
            "## 失败注入",
            "",
            "| 注入项 | 次数/结果 |",
            "| --- | --- |",
            f"| status 请求总数（经代理） | {fault['status_requests']} |",
            f"| 注入 503 | {fault['injected_503']} |",
            f"| 注入连接 reset | {fault['injected_reset']} |",
            f"| 代理上游错误 | {fault['upstream_errors']} |",
            f"| UNSUPPORTED 缺陷注入 | {injected_total} |",
            f"| 按预期永久失败 | {len(expected_ids)} |",
            f"| 注入误判（非 FAILED/permanent） | {len(mismatches)} |",
            "",
            "说明：503/reset 只注入到任务 status 轮询（不含健康探针），由客户端重试吸收；",
            "UNSUPPORTED 缺陷应稳定返回 FAILED + permanent，不重试、不下载包。",
            "",
            "## 每轮明细",
            "",
            "| cycle | 任务 | 耗时(s) | 包完整 | 非预期 | 预期失败 | 503 | reset | healthy | PG MB | GW MB |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |",
        ]
        for c in cycles:
            lines.append(
                f"| {c['cycle']} | {c['tasks']} | {c['seconds']} | {c['packages']}/{c['tasks']} | "
                f"{c['unexpected']} | {c['expected']} | {c['faults'].get('injected_503', 0)} | "
                f"{c['faults'].get('injected_reset', 0)} | {c['healthy']} | {c['pg_rss_mb']} | {c['gw_rss_mb']} |"
            )
        lines += ["", "说明：本地测试域名/示例源码；TEMPLATE 表示没有 targetBaseUrl；不代表生产容量。"]
        Path(args.report).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"done cycles={len(cycles)} tasks={total_tasks} unexpected={total_unexpected} "
          f"expected={total_expected} packages={total_packages}")
    if proxy:
        print(f"faults: 503={fault_total.get('injected_503', 0)} "
              f"reset={fault_total.get('injected_reset', 0)} "
              f"status_requests={fault_total.get('status_requests', 0)}")
    if total_unexpected or mismatches or health_failures:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
