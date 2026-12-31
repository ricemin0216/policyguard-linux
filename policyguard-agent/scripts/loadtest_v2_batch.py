#!/usr/bin/env python3
"""v2 batch concurrency load/soak test against a running PolicyGuard service.

Builds a synthetic project (source ZIP + dynamic-verification handoff with one
valid TP evidence bundle per defect), submits a vulnerability list batch with
Idempotency-Key, polls progress, checks idempotent replay and downloads/validates
the delivery ZIP. Repeat with ``--rounds`` for soak runs.

Example (deployed local system, 16 workers):
  python scripts/loadtest_v2_batch.py --base-url http://127.0.0.1:27080 \
    --defects 32 --rounds 1 --out docs/v2_batch_loadtest_2026-12-31.json
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

SOURCE = (
    'from flask import Flask\n'
    'app = Flask(__name__)\n'
    '@app.get("/run")\n'
    'def run():\n'
    '    return "ok"\n'
)


def _zip(entries: list[tuple[str, bytes]]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def _evidence_bundle(task_id: str) -> bytes:
    payload = {"schema": "investigation-result-v1", "task_id": task_id, "verdict": "TP",
               "validation_level": "L3"}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    manifest = {
        "format": "sast-evidence-bundle-v2", "report_schema": "session-report-v2",
        "package": "session", "entries": {"result": "result.json"},
        "files": {"result.json": {"size_bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest()}},
    }
    return _zip([("session/manifest.json", json.dumps(manifest).encode("utf-8")),
                 ("session/result.json", data)])


def _handoff(project: str, archive_sha: str, job: str, defect_ids: list[str]) -> bytes:
    entries: list[tuple[str, bytes]] = []
    manifest: dict[str, Any] = {
        "format": "cobot-verification-handoff", "schemaVersion": "1.0",
        "projectId": project, "dynamicVerifyJobId": job,
        "sourceArchiveSha256": archive_sha, "evidence": [],
    }
    for index, defect_id in enumerate(defect_ids, 1):
        bundle = _evidence_bundle(f"dv-{defect_id}")
        path = f"dynamic-verification-evidence/evidence-{index}.zip"
        entries.append((path, bundle))
        manifest["evidence"].append({
            "defectId": defect_id, "dynamicVerificationTaskId": f"dv-{defect_id}",
            "path": path, "sha256": hashlib.sha256(bundle).hexdigest(),
        })
    return _zip([("manifest.json", json.dumps(manifest, ensure_ascii=False).encode("utf-8"))] + entries)


def _defects(defect_ids: list[str]) -> list[dict[str, Any]]:
    return [{
        "defectId": defect_id, "filePath": "app.py", "lineNum": 5, "ruleName": "命令执行",
        "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP",
        "dynamicVerificationTaskId": f"dv-{defect_id}",
    } for defect_id in defect_ids]


def run_round(client: httpx.Client, project: str, round_index: int, count: int,
              poll_interval: float, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    source = _zip([("app.py", SOURCE)])
    upload = client.post("/api/v2/project/upload", data={"externalProjectId": project},
                         files={"file": ("source.zip", source, "application/zip")})
    upload.raise_for_status()
    archive = upload.json()
    ids = [f"LOADV2-{round_index}-{index:04d}" for index in range(count)]
    job = f"dv-job-load-{round_index}-{int(time.time())}"
    handoff = _handoff(project, archive["sha256"], job, ids)
    package_resp = client.post(f"/api/v2/project/{project}/verification-package",
                               data={"sourceArchiveId": archive["sourceArchiveId"]},
                               files={"file": ("handoff.zip", handoff, "application/zip")})
    package_resp.raise_for_status()
    package = package_resp.json()
    payload = {
        "sourceArchiveId": archive["sourceArchiveId"],
        "verificationPackageId": package["verificationPackageId"],
        "dynamicVerifyJobId": job,
        "defects": _defects(ids),
    }
    key = f"load-{project}-{round_index}"
    created = client.post(f"/api/v2/task/{project}/create-batch", json=payload,
                          headers={"Idempotency-Key": key})
    created.raise_for_status()
    task_id = created.json()["taskId"]
    replay = client.post(f"/api/v2/task/{project}/create-batch", json=payload,
                         headers={"Idempotency-Key": key})
    replay_ok = replay.status_code == 200 and replay.json().get("taskId") == task_id
    samples: list[dict[str, Any]] = []
    last_processed = -1
    final: dict[str, Any] = {}
    deadline = time.monotonic() + timeout
    while True:
        response = client.get(f"/api/v2/task/{task_id}/status")
        response.raise_for_status()
        final = response.json()
        progress = (final.get("data") or {}).get("progress") or {}
        processed = int(progress.get("processed") or 0)
        if processed != last_processed:
            samples.append({"t": round(time.monotonic() - started, 2),
                            "status": final.get("status"), "processed": processed,
                            "succeeded": int(progress.get("succeeded") or 0)})
            last_processed = processed
        if final.get("status") not in {"PENDING", "RUNNING"}:
            break
        if time.monotonic() >= deadline:
            raise TimeoutError(f"batch {task_id} did not finish within {timeout}s")
        time.sleep(poll_interval)
    elapsed = round(time.monotonic() - started, 2)
    result: dict[str, Any] = {
        "round": round_index, "project": project, "taskId": task_id,
        "defects": count, "status": final.get("status"), "message": final.get("message", ""),
        "elapsedSeconds": elapsed, "idempotentReplay": replay_ok,
        "progress": (final.get("data") or {}).get("progress"),
        "packageAvailable": bool((final.get("data") or {}).get("packageAvailable")),
        "progressSamples": samples, "packageBytes": 0, "manifestOk": False,
        "allSuccess": False,
    }
    if final.get("status") in {"SUCCESS", "PARTIAL_SUCCESS"}:
        package_download = client.get(f"/api/v2/task/{task_id}/package")
        package_download.raise_for_status()
        result["packageBytes"] = len(package_download.content)
        with zipfile.ZipFile(io.BytesIO(package_download.content)) as delivery:
            manifest = json.loads(delivery.read("manifest.json"))
            results = manifest.get("results") or []
            result["manifestOk"] = (
                manifest.get("format") == "cobot-temp-protection-delivery"
                and manifest.get("schemaVersion") == "1.0"
                and manifest.get("taskId") == task_id
                and len(results) == count
                and all(entry.get("status") == "SUCCESS" for entry in results)
                and all(f"policies/item-{index:04d}.zip" in delivery.namelist()
                        for index in range(1, count + 1))
            )
    result["allSuccess"] = final.get("status") == "SUCCESS" and result["manifestOk"]
    return result


def run_cancel_check(client: httpx.Client, project: str, count: int,
                     poll_interval: float, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    source = _zip([("app.py", SOURCE)])
    upload = client.post("/api/v2/project/upload", data={"externalProjectId": project},
                         files={"file": ("source.zip", source, "application/zip")})
    upload.raise_for_status()
    archive = upload.json()
    ids = [f"LOADV2-CANCEL-{index:04d}" for index in range(count)]
    job = f"dv-job-cancel-{int(time.time())}"
    handoff = _handoff(project, archive["sha256"], job, ids)
    package_resp = client.post(f"/api/v2/project/{project}/verification-package",
                               data={"sourceArchiveId": archive["sourceArchiveId"]},
                               files={"file": ("handoff.zip", handoff, "application/zip")})
    package_resp.raise_for_status()
    package = package_resp.json()
    payload = {"sourceArchiveId": archive["sourceArchiveId"],
               "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": job, "defects": _defects(ids)}
    created = client.post(f"/api/v2/task/{project}/create-batch", json=payload,
                          headers={"Idempotency-Key": f"cancel-check-{project}-{int(time.time())}"})
    created.raise_for_status()
    task_id = created.json()["taskId"]
    cancel = client.post(f"/api/v2/task/{task_id}/cancel")
    final: dict[str, Any] = {}
    deadline = time.monotonic() + timeout
    while True:
        response = client.get(f"/api/v2/task/{task_id}/status")
        response.raise_for_status()
        final = response.json()
        if final.get("status") not in {"PENDING", "RUNNING"}:
            break
        if time.monotonic() >= deadline:
            raise TimeoutError(f"cancel check batch {task_id} did not finish within {timeout}s")
        time.sleep(poll_interval)
    package_after = client.get(f"/api/v2/task/{task_id}/package")
    data = final.get("data") or {}
    results = data.get("results") or []
    counts = {status: sum(1 for item in results if item.get("status") == status)
              for status in ("SUCCESS", "FAILED", "SKIPPED", "CANCELED")}
    json_package = package_after.headers.get("content-type", "").startswith("application/json")
    ok = (
        cancel.status_code in (200, 202)
        and final.get("status") == "CANCELED"
        and bool(data.get("cancellationRequested"))
        and package_after.status_code == 409
        and bool(data.get("packageAvailable")) is False
    )
    return {
        "taskId": task_id, "defects": count, "cancelHttpStatus": cancel.status_code,
        "cancelBody": cancel.json() if cancel.headers.get("content-type", "").startswith("application/json") else None,
        "finalStatus": final.get("status"), "cancellationRequested": bool(data.get("cancellationRequested")),
        "progress": data.get("progress"), "resultCounts": counts,
        "packageStatusAfterCancel": package_after.status_code,
        "packageErrorCode": package_after.json().get("code") if json_package else None,
        "elapsedSeconds": round(time.monotonic() - started, 2), "ok": ok,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:27080")
    parser.add_argument("--project", default="v2-loadtest")
    parser.add_argument("--defects", type=int, default=32)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--poll-interval", type=float, default=0.25)
    parser.add_argument("--timeout", type=float, default=600.0)
    parser.add_argument("--cancel-check", action="store_true",
                        help="额外执行一次创建后立即取消的并发取消检查")
    parser.add_argument("--cancel-defects", type=int, default=12)
    parser.add_argument("--out", help="可选：JSON 结果路径（同时写同名 .md）")
    args = parser.parse_args()
    base_url = args.base_url.rstrip("/")
    started = datetime.now(timezone.utc)
    report: dict[str, Any] = {
        "startedAt": started.isoformat(), "baseUrl": base_url,
        "project": args.project, "defectsPerRound": args.defects, "rounds": args.rounds,
        "roundResults": [],
    }
    with httpx.Client(base_url=base_url, timeout=60.0) as client:
        for round_index in range(1, args.rounds + 1):
            result = run_round(client, args.project, round_index, args.defects,
                               args.poll_interval, args.timeout)
            report["roundResults"].append(result)
            print(f"round {round_index}: {result['status']} defects={result['defects']} "
                  f"elapsed={result['elapsedSeconds']}s replay={result['idempotentReplay']} "
                  f"manifestOk={result['manifestOk']} package={result['packageBytes']}B", flush=True)
        if args.cancel_check:
            cancel_result = run_cancel_check(client, args.project, args.cancel_defects,
                                             args.poll_interval, args.timeout)
            report["cancelCheck"] = cancel_result
            print(f"cancel-check: final={cancel_result['finalStatus']} "
                  f"cancelHttp={cancel_result['cancelHttpStatus']} "
                  f"packageHttp={cancel_result['packageStatusAfterCancel']} "
                  f"elapsed={cancel_result['elapsedSeconds']}s ok={cancel_result['ok']}", flush=True)
    total = sum(item["defects"] for item in report["roundResults"])
    succeeded = sum(item["defects"] for item in report["roundResults"] if item["allSuccess"])
    cancel_ok = bool(report.get("cancelCheck", {}).get("ok", True))
    report["summary"] = {
        "rounds": args.rounds, "totalDefects": total, "allSuccessDefects": succeeded,
        "allRoundsOk": all(item["allSuccess"] for item in report["roundResults"]),
        "totalElapsedSeconds": round(sum(item["elapsedSeconds"] for item in report["roundResults"]), 2),
        "cancelCheckOk": cancel_ok,
    }
    finished = datetime.now(timezone.utc)
    report["finishedAt"] = finished.isoformat()
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"))
        lines = [
            "# v2 批次并发压测/soak 结果", "",
            f"- 时间（UTC）：{report['startedAt']} ~ {report['finishedAt']}",
            f"- 服务：`{base_url}`；项目：`{args.project}`；每轮漏洞数：{args.defects}；轮次：{args.rounds}",
            f"- 汇总：{succeeded}/{total} 条成功，全部轮次通过：{report['summary']['allRoundsOk']}，总耗时 {report['summary']['totalElapsedSeconds']}s",
            "",
            "| 轮次 | 条目 | 状态 | 耗时(s) | 进度(成功/失败/跳过/取消) | 幂等重放 | 交付包字节 | 清单校验 |",
            "| ---: | ---: | --- | ---: | --- | --- | ---: | --- |",
        ]
        for item in report["roundResults"]:
            progress = item.get("progress") or {}
            lines.append(
                f"| {item['round']} | {item['defects']} | {item['status']} | {item['elapsedSeconds']} | "
                f"{progress.get('succeeded')}/{progress.get('failed')}/{progress.get('skipped')}/{progress.get('canceled')} | "
                f"{'是' if item['idempotentReplay'] else '否'} | {item['packageBytes']} | "
                f"{'通过' if item['manifestOk'] else '失败'} |")
        cancel = report.get("cancelCheck")
        if cancel:
            lines += [
                "", "## 并发取消检查", "",
                f"- 批次 `{cancel['taskId']}`，{cancel['defects']} 条缺陷；创建后立即取消：HTTP {cancel['cancelHttpStatus']}",
                f"- 终态：{cancel['finalStatus']}，cancellationRequested={cancel['cancellationRequested']}，"
                f"progress={cancel['progress']}，结果分布={cancel['resultCounts']}",
                f"- 取消后取包：HTTP {cancel['packageStatusAfterCancel']}（{cancel['packageErrorCode']}），"
                f"耗时 {cancel['elapsedSeconds']}s，通过：{cancel['ok']}",
            ]
        md_path = out_path.with_suffix(".md")
        md_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        print(f"written: {out_path}, {md_path}")
    print(json.dumps(report["summary"], ensure_ascii=False))
    return 0 if report["summary"]["allRoundsOk"] and report["summary"]["cancelCheckOk"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
