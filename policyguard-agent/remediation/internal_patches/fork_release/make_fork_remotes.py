"""Generate fork remote mapping, publish waves and optional fork availability.

Reads release_index.json and upstream_repos.json, applies fork_push_config.json
(owner/host/protocol), writes fork_remotes.csv and publish_waves.csv. With
--check it probes each fork URL read-only via `git ls-remote --heads` (never
pushes, never prints credentials) and writes fork_preflight.json.

Fork names follow the canonical upstream repository name (some upstreams were
renamed or transferred; see upstream_repos.json).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent

MAP_FIELDS = [
    "repo", "fork_url", "upstream_url", "upstream_canonical",
    "wave", "language", "fork_exists", "check_error", "note",
]
WAVE_FIELDS = ["repo", "wave", "language", "files", "cve", "branch", "tag"]


def language(row):
    exts = {Path(new).suffix.lower() for _, new in row["files"]}
    if ".java" in exts:
        return "Java"
    if ".js" in exts or ".ts" in exts:
        return "Node"
    if ".py" in exts:
        return "Python"
    if ".cs" in exts:
        return ".NET"
    if ".php" in exts:
        return "PHP"
    return "Other"


def wave(row, lang):
    files = len(row["files"])
    if lang in {"Node", "Python"} and files <= 2:
        return 1
    if lang in {"Node", "Python"}:
        return 2
    if lang in {"Java", ".NET"} and files <= 3:
        return 3
    return 4


def fork_url_for(config, canonical):
    name = canonical.split("/", 1)[1]
    if config.get("protocol", "ssh") == "https":
        return f"https://{config['host']}/{config['owner']}/{name}.git"
    return f"git@{config['host']}:{config['owner']}/{name}.git"


def check_fork(url, timeout=20):
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    if url.startswith("git@") or url.startswith("ssh://"):
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes -o ConnectTimeout=8"
    try:
        proc = subprocess.run(
            ["git", "ls-remote", "--heads", url],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except OSError as exc:
        return False, str(exc)[:200]
    if proc.returncode == 0:
        return True, ""
    lines = [line.strip() for line in (proc.stderr or proc.stdout).splitlines() if line.strip()]
    first = next(
        (line for line in lines if line.lower().startswith(("error", "fatal", "remote:"))),
        lines[0] if lines else f"git ls-remote exit {proc.returncode}",
    )
    return False, first[:240]


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=str(BASE / "fork_push_config.json"))
    parser.add_argument("--index", default=str(BASE / "release_index.json"))
    parser.add_argument("--upstreams", default=str(BASE / "upstream_repos.json"))
    parser.add_argument("--out", default=str(BASE / "fork_remotes.csv"))
    parser.add_argument("--waves-out", default=str(BASE / "publish_waves.csv"))
    parser.add_argument("--preflight-out", default=str(BASE / "fork_preflight.json"))
    parser.add_argument("--check", action="store_true", help="probe fork URLs with git ls-remote")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--timeout", type=int, default=20)
    args = parser.parse_args()

    config = load_json(args.config)
    for key in ("owner", "host"):
        if not config.get(key):
            raise SystemExit(f"config missing {key}: {args.config}")
    if config.get("protocol", "ssh") not in ("ssh", "https"):
        raise SystemExit("config protocol must be ssh or https")
    config.setdefault("protocol", "ssh")

    index = load_json(args.index)
    upstreams = {row["repo"]: row for row in load_json(args.upstreams).get("repos", [])}
    missing = [row["repo"] for row in index if row["repo"] not in upstreams]
    if missing:
        raise SystemExit("upstream mapping missing: " + ", ".join(missing))

    rows = []
    wave_rows = []
    for row in index:
        upstream = upstreams[row["repo"]]
        canonical = upstream["canonical"]
        lang = language(row)
        wave_no = wave(row, lang)
        note = f"upstream renamed: {row['repo']} -> {canonical}" if upstream.get("renamed") else ""
        rows.append({
            "repo": row["repo"],
            "fork_url": fork_url_for(config, canonical),
            "upstream_url": upstream["upstream_url"],
            "upstream_canonical": canonical,
            "wave": wave_no,
            "language": lang,
            "fork_exists": "unknown",
            "check_error": "",
            "note": note,
        })
        wave_rows.append({
            "repo": row["repo"], "wave": wave_no, "language": lang,
            "files": len(row["files"]), "cve": row["cve"],
            "branch": row["branch"], "tag": row["tag"],
        })
    rows.sort(key=lambda r: (r["wave"], r["language"], r["repo"]))
    wave_rows.sort(key=lambda r: (r["wave"], r["language"], r["repo"]))

    preflight = None
    if args.check:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            checks = list(pool.map(lambda r: check_fork(r["fork_url"], args.timeout), rows))
        results = []
        available = 0
        for row, (ok, error) in zip(rows, checks):
            row["fork_exists"] = "yes" if ok else "no"
            row["check_error"] = error
            if ok:
                available += 1
            results.append({
                "repo": row["repo"], "fork_url": row["fork_url"],
                "exists": ok, "error": error,
            })
        preflight = {
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "total": len(rows),
            "available": available,
            "missing": len(rows) - available,
            "results": results,
        }
        Path(args.preflight_out).write_text(
            json.dumps(preflight, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    with Path(args.out).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=MAP_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    with Path(args.waves_out).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=WAVE_FIELDS)
        writer.writeheader()
        writer.writerows(wave_rows)

    print(f"wrote {args.out} ({len(rows)} repos), {args.waves_out}")
    if preflight is not None:
        print(f"fork check: {preflight['available']}/{preflight['total']} reachable; {args.preflight_out}")
    else:
        print("fork check: skipped (pass --check to probe fork URLs)")


if __name__ == "__main__":
    main()
