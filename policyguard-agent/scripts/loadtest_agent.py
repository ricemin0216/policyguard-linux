"""Concurrency load test for the PolicyGuard agent against a real local gateway.

Example (Linux gateway: deploy/linux/.env; Windows gateway: deploy/windows/.env):
  python scripts/loadtest_agent.py --sizes 8,24,48 --concurrency 4,8,16 \
    --env-file deploy/linux/.env --no-verify-tls

Multi-client high concurrency:
  python scripts/loadtest_agent.py --sizes 64,128,256 --concurrency 16,16,16 \
    --clients 1,4,8 --env-file deploy/linux/.env --no-verify-tls
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from policyguard_agent.config import AgentConfig
from policyguard_agent.models import Defect
from policyguard_agent.orchestrator import Orchestrator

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
        text = env_file.read_text(encoding="utf-8-sig")
        for line in text.splitlines():
            if line.startswith("PG_PROXY_TOKEN="):
                return line.split("=", 1)[1].strip()
    return None


def make_defects(batch: int, count: int, offset: int = 0):
    out = []
    for i in range(count):
        index = offset + i
        if index % 2 == 0:
            rule, cwe, line = "sql_injection", "CWE-89", 11
        else:
            rule, cwe, line = "xss", "CWE-79", 17
        out.append(Defect.from_mapping({
            "defectId": f"LOAD-{batch}-{index:04d}",
            "filePath": "app.py",
            "lineNum": line,
            "ruleName": rule,
            "cweId": cwe,
        }))
    return out


def split_defects(batch: int, size: int, clients: int):
    base, rem = divmod(size, clients)
    groups = []
    offset = 0
    for i in range(clients):
        count = base + (1 if i < rem else 0)
        groups.append(make_defects(batch, count, offset))
        offset += count
    return groups


def _run_client(base_url, token, verify_tls, workers, out_dir, project, source, defects, progress):
    config = AgentConfig(
        base_url=base_url, token=token, verify_tls=verify_tls,
        workers=workers, poll_initial=0.1, poll_max=0.5, task_timeout=180,
        retries=1, approval="strict", output_dir=Path(out_dir),
    )
    orchestrator = Orchestrator(config)
    try:
        summary = orchestrator.run(project, source, defects)
    except Exception as exc:  # keep the batch alive
        return {"error": f"{type(exc).__name__}: {exc}", "counts": {}, "bad": len(defects),
                "packages_ok": 0, "run_dir": ""}
    finally:
        orchestrator.close()
    counts = dict(summary.counts)
    bad = sum(1 for o in summary.outcomes if o.status in {"FAILED", "TIMEOUT", "ERROR", "CANCELED"})
    packages_ok = sum(1 for o in summary.outcomes if o.package_dir and Path(o.package_dir).exists())
    if progress is not None:
        with progress["lock"]:
            progress["done"] += len(summary.outcomes)
            progress["last"] = len(summary.outcomes)
    return {"counts": counts, "bad": bad, "packages_ok": packages_ok, "run_dir": summary.run_dir}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="https://127.0.0.1:8443")
    parser.add_argument("--source", default="examples/demo_project/source.zip")
    parser.add_argument("--sizes", default="8,24,48")
    parser.add_argument("--concurrency", default="4,8,16")
    parser.add_argument("--clients", default="1",
                        help="并发 Agent 客户端数；单值应用到所有批次，或与 --sizes 等长")
    parser.add_argument("--env-file", default=os.environ.get("PG_AGENT_ENV_FILE") or default_env_file())
    parser.add_argument("--out", default="runs/loadtest")
    parser.add_argument("--no-verify-tls", action="store_true")
    parser.add_argument("--json", default="")
    parser.add_argument("--report", default="")
    args = parser.parse_args()

    sizes = [int(x) for x in args.sizes.split(",") if x.strip()]
    concurrency = [int(x) for x in args.concurrency.split(",") if x.strip()]
    clients_list = [int(x) for x in args.clients.split(",") if x.strip()]
    if len(concurrency) == 1:
        concurrency *= len(sizes)
    if len(clients_list) == 1:
        clients_list *= len(sizes)
    if len(sizes) != len(concurrency) or len(sizes) != len(clients_list):
        raise SystemExit("--sizes、--concurrency、--clients 数量必须一致或为单值")
    if any(c < 1 for c in clients_list) or any(w < 1 for w in concurrency):
        raise SystemExit("并发数/客户端数必须 >= 1")

    token = read_token(Path(args.env_file)) if args.env_file else None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results = []
    for batch, (size, workers, clients) in enumerate(zip(sizes, concurrency, clients_list), 1):
        effective_clients = min(clients, size)
        groups = split_defects(batch, size, effective_clients)
        total_workers = workers * effective_clients
        progress = {"lock": threading.Lock(), "done": 0, "last": 0}
        print(f"batch={batch} size={size} workers={workers} clients={effective_clients} "
              f"total_workers={total_workers}", flush=True)
        start = time.monotonic()
        client_results = []
        with ThreadPoolExecutor(max_workers=min(effective_clients, 16)) as pool:
            futures = []
            for idx, defects in enumerate(groups):
                project = f"loadtest-{stamp}-{size}w{workers}c{effective_clients}-p{idx}"
                futures.append(pool.submit(
                    _run_client, args.base_url, token, not args.no_verify_tls,
                    workers, args.out, project, args.source, defects, progress,
                ))
            for fut in as_completed(futures):
                client_results.append(fut.result())
        elapsed = time.monotonic() - start
        counts = {}
        bad = 0
        packages_ok = 0
        errors = []
        for item in client_results:
            for key, value in (item.get("counts") or {}).items():
                counts[key] = counts.get(key, 0) + value
            bad += item.get("bad", 0)
            packages_ok += item.get("packages_ok", 0)
            if item.get("error"):
                errors.append(item["error"])
        result = {
            "batch": batch, "size": size, "workers": workers,
            "clients": effective_clients, "total_workers": total_workers,
            "seconds": round(elapsed, 3),
            "tasks_per_sec": round(size / elapsed, 3) if elapsed else 0,
            "counts": counts, "bad": bad, "packages_ok": packages_ok,
            "client_errors": errors[:5],
            "run_dirs": [item.get("run_dir") for item in client_results],
        }
        results.append(result)
        print(f"size={size:3d} workers={workers:2d} clients={effective_clients:2d} "
              f"seconds={elapsed:6.2f} tps={result['tasks_per_sec']:6.2f} "
              f"counts={counts} bad={bad} packages={packages_ok}/{size}", flush=True)

    if args.json:
        Path(args.json).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.report:
        lines = [
            "# Agent 并发压测记录", "",
            f"- 时间：{stamp}",
            f"- 入口：{args.base_url}",
            f"- 源码：{args.source}",
            "",
            "| 批次 | 缺陷数 | Agent 并发/客户端 | 客户端数 | 总并发 | 耗时(s) | 吞吐(任务/s) | 状态计数 | 异常 | 包完整 |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |",
        ]
        for r in results:
            lines.append(
                f"| {r['batch']} | {r['size']} | {r['workers']} | {r['clients']} | "
                f"{r['total_workers']} | {r['seconds']} | {r['tasks_per_sec']} | {r['counts']} | "
                f"{r['bad']} | {r['packages_ok']}/{r['size']} |"
            )
        lines += ["", "说明：本地测试域名/示例源码；不代表生产容量。"]
        Path(args.report).write_text("\n".join(lines) + "\n", encoding="utf-8")
    if any(r["bad"] for r in results):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
