"""Publish prepared backport branches to an internal fork.

Default is a dry run: prints what would be executed and validates the bundle
checksum. With --execute it creates a temporary clone, checks out the recorded
base commit, applies the patch with `git am` (fallback: `git apply --index`),
pushes the branch and tag to the fork, and records the result.

The fork must already mirror the upstream base commit. This script never
rewrites existing branches and never force-pushes.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_map(path: Path):
    out = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            repo = (row.get("repo") or "").strip()
            url = (row.get("fork_url") or "").strip()
            if repo:
                out[repo] = url
    return out


def load_waves(path: Path):
    waves = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            repo = (row.get("repo") or "").strip()
            try:
                wave = int((row.get("wave") or "").strip())
            except ValueError:
                continue
            if repo:
                waves[repo] = wave
    return waves


def sanitize_url(url: str) -> str:
    # never echo credentials embedded in a remote URL
    return re.sub(r"//[^/@]+@", "//***@", url)


def run(cmd, cwd=None, timeout=300):
    env = dict(os.environ)
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "core.longpaths"
    env["GIT_CONFIG_VALUE_0"] = "true"
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, env=env)


def publish(row, fork_url, execute, push_tags, work_root):
    repo = row["repo"]
    bundle = BASE / "repos" / repo.replace("/", "__")
    patch = bundle / row["patch_name"]
    result = {
        "repo": repo,
        "branch": row["branch"],
        "tag": row["tag"],
        "fork": sanitize_url(fork_url),
        "status": "dry_run",
        "commit": "",
        "error": "",
        "at": datetime.now(timezone.utc).isoformat(),
    }
    if not patch.exists():
        result.update(status="failed", error="patch missing")
        return result
    actual = sha256(patch)
    if actual != row["sha256"]:
        result.update(status="failed", error="patch sha256 mismatch")
        return result
    if not fork_url or "example" in fork_url:
        result.update(status="failed", error="fork URL is empty or a placeholder")
        return result

    branch = row["branch"]
    tag = row["tag"]
    parent = row["parent"]
    commands = [
        ["git", "init", "-q"],
        ["git", "remote", "add", "origin", fork_url],
        ["git", "fetch", "--depth=1", "origin", parent],
        ["git", "-c", "advice.detachedHead=false", "checkout", "-B", branch, "FETCH_HEAD"],
        ["git", "-c", "user.name=PolicyGuard Release", "-c", "user.email=policyguard@localhost", "am", "--3way", str(patch)],
        ["git", "push", "origin", f"HEAD:refs/heads/{branch}"],
    ]
    if push_tags:
        commands += [
            ["git", "-c", "user.name=PolicyGuard Release", "-c", "user.email=policyguard@localhost", "tag", "-a", tag, "-m", f"PolicyGuard backport {row['cve']} from {row['fix']}"],
            ["git", "push", "origin", f"refs/tags/{tag}"],
        ]
    if not execute:
        result["commands"] = [sanitize_url(" ".join(c)) for c in commands]
        return result

    work = Path(tempfile.mkdtemp(prefix="pg-publish-", dir=str(work_root)))
    try:
        for cmd in commands[:4]:
            proc = run(cmd, cwd=work)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()
                if cmd[1:3] == ["fetch", "--depth=1"] and ("not our ref" in err or "unadvertised" in err):
                    proc = run(["git", "fetch", "origin", parent], cwd=work)
                if proc.returncode != 0:
                    result.update(status="failed", error=sanitize_url(f"base commit unavailable in fork: {err[:240]}"))
                    return result
        # apply patch (fallback to git apply if am fails)
        am = run(commands[4], cwd=work)
        if am.returncode != 0:
            run(["git", "am", "--abort"], cwd=work)
            apply = run(["git", "apply", "--index", str(patch)], cwd=work)
            if apply.returncode != 0:
                result.update(status="failed", error=f"patch apply failed: {(apply.stderr or apply.stdout).strip()[:240]}")
                return result
            commit = run(
                ["git", "-c", "user.name=PolicyGuard Release", "-c", "user.email=policyguard@localhost", "commit", "-m", f"Apply upstream fix {row['fix'][:8]} ({row['cve']})"],
                cwd=work,
            )
            if commit.returncode != 0:
                result.update(status="failed", error="commit failed")
                return result

        head = run(["git", "rev-parse", "HEAD"], cwd=work)
        result["commit"] = head.stdout.strip()
        push = run(commands[5], cwd=work)
        if push.returncode != 0:
            result.update(status="failed", error=f"push failed: {sanitize_url((push.stderr or push.stdout).strip())[:240]}")
            return result
        if push_tags:
            tag_proc = run(commands[6], cwd=work)
            tag_push = run(commands[7], cwd=work) if tag_proc.returncode == 0 else tag_proc
            if tag_push.returncode != 0:
                result["error"] = f"branch pushed; tag failed: {(tag_push.stderr or tag_push.stdout).strip()[:200]}"
        result["status"] = "published"
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if work.exists():  # Windows can keep .git handles briefly
            subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(work)], capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--map", default=str(BASE / "fork_remotes.csv"))
    parser.add_argument("--index", default=str(BASE / "release_index.json"))
    parser.add_argument("--waves", default=str(BASE / "publish_waves.csv"))
    parser.add_argument("--wave", type=int, default=0, help="only publish rows in this wave (1-4)")
    parser.add_argument("--only", default="", help="comma-separated repos")
    parser.add_argument("--execute", action="store_true", help="actually push; default dry-run")
    parser.add_argument("--no-tags", action="store_true")
    parser.add_argument("--results", default=str(BASE / "publish_results.json"))
    args = parser.parse_args()

    map_path = Path(args.map)
    if not map_path.exists():
        raise SystemExit(f"fork map not found: {map_path} (start from fork_remotes.example.csv)")
    remotes = load_map(map_path)
    rows = json.loads(Path(args.index).read_text(encoding="utf-8"))
    only = {s.strip() for s in args.only.split(",") if s.strip()}
    if only:
        rows = [r for r in rows if r["repo"] in only]
    if args.wave:
        waves_path = Path(args.waves)
        if not waves_path.exists():
            raise SystemExit(f"wave map not found: {waves_path} (run make_fork_remotes.py)")
        waves = load_waves(waves_path)
        rows = [r for r in rows if waves.get(r["repo"]) == args.wave]
    if not rows:
        raise SystemExit("no repositories selected")

    results = []
    for i, row in enumerate(rows, 1):
        url = remotes.get(row["repo"], "")
        result = publish(row, url, args.execute, not args.no_tags, BASE)
        results.append(result)
        print(f"[{i}/{len(rows)}] {row['repo']} -> {result['status']} {result['error']}")

    Path(args.results).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = sum(1 for r in results if r["status"] in {"published", "dry_run"})
    print(f"done {ok}/{len(results)} (execute={args.execute}); results: {args.results}")


if __name__ == "__main__":
    main()
