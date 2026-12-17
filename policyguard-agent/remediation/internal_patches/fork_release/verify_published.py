"""Verify published backport branches against the prepared release manifest.

Read-only checks for each repo with a fork mapping:
  * branch exists and tag exists (unless --no-tags)
  * branch tip's parent equals the recorded base commit
  * `git patch-id` of the branch diff equals the patch file's patch-id

Writes a results JSON; never pushes or modifies the fork.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent


def sanitize(text: str) -> str:
    return re.sub(r"//[^/@]+@", "//***@", str(text))


def run(cmd, cwd=None, input_text=None, timeout=300):
    return subprocess.run(cmd, cwd=cwd, input=input_text, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def load_map(path: Path):
    import csv

    out = {}
    with path.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            repo = (row.get("repo") or "").strip()
            if repo:
                out[repo] = (row.get("fork_url") or "").strip()
    return out


def patch_id(text: str):
    proc = run(["git", "patch-id", "--stable"], input_text=text)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ""
    return proc.stdout.split()[0]


def split_patch_commits(text: str):
    """Split a format-patch file into per-commit chunks (supports multi-commit patches)."""
    parts = re.split(r"(?m)^(?=From [0-9a-f]{40} Mon Sep 17 00:00:00 2001)", text)
    return [part for part in parts if part.strip().startswith("From ")]


def verify(row, fork_url, check_tags, timeout):
    bundle = BASE / "repos" / row["repo"].replace("/", "__")
    patch = bundle / row["patch_name"]
    result = {
        "repo": row["repo"],
        "branch": row["branch"],
        "tag": row["tag"],
        "fork": sanitize(fork_url),
        "status": "failed",
        "tip": "",
        "parent": "",
        "commits": 0,
        "patch_id_match": False,
        "error": "",
        "at": datetime.now(timezone.utc).isoformat(),
    }
    if not fork_url or "example" in fork_url:
        result["error"] = "fork URL is empty or a placeholder"
        return result
    if not patch.exists():
        result["error"] = "patch missing"
        return result

    ls = run(["git", "ls-remote", "--heads", "--tags", fork_url], timeout=timeout)
    if ls.returncode != 0:
        result["error"] = sanitize((ls.stderr or ls.stdout).strip())[:240]
        return result
    refs = {}
    for line in ls.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2:
            refs[parts[1]] = parts[0]
    tip = refs.get(f"refs/heads/{row['branch']}")
    if not tip:
        result["error"] = "branch not found in fork"
        return result
    result["tip"] = tip
    if check_tags:
        tag_sha = refs.get(f"refs/tags/{row['tag']}^{{}}") or refs.get(f"refs/tags/{row['tag']}")
        if not tag_sha:
            result["error"] = "tag not found in fork"
            return result
        if tag_sha != tip:
            result["error"] = f"tag points to {tag_sha[:12]}, branch tip is {tip[:12]}"
            return result

    work = Path(tempfile.mkdtemp(prefix="pg-verify-"))
    try:
        run(["git", "init", "-q"], cwd=work)
        run(["git", "remote", "add", "origin", fork_url], cwd=work)
        patch_text = patch.read_text(encoding="utf-8", errors="replace")
        chunks = split_patch_commits(patch_text) or [patch_text]
        count = len(chunks)
        fetch = run(["git", "fetch", f"--depth={count + 2}", "origin", f"refs/heads/{row['branch']}"],
                    cwd=work, timeout=timeout)
        if fetch.returncode != 0:
            result["error"] = sanitize((fetch.stderr or fetch.stdout).strip())[:240]
            return result
        base = run(["git", "rev-parse", f"FETCH_HEAD~{count}"], cwd=work)
        if base.returncode != 0:
            result["error"] = "cannot resolve branch parent (shallow?)"
            return result
        result["parent"] = base.stdout.strip()
        if result["parent"] != row["parent"]:
            result["error"] = f"parent mismatch: {result['parent'][:12]} != {row['parent'][:12]}"
            return result
        revs = run(["git", "rev-list", "--reverse", f"FETCH_HEAD~{count}..FETCH_HEAD"], cwd=work)
        commits = [line.strip() for line in revs.stdout.splitlines() if line.strip()]
        result["commits"] = len(commits)
        if revs.returncode != 0 or len(commits) != count:
            result["error"] = f"branch commit count {len(commits)} != patch commit count {count}"
            return result
        branch_ids = []
        for sha in commits:
            diff = run(["git", "show", "--pretty=format:", "--no-color", sha], cwd=work)
            branch_ids.append(patch_id(diff.stdout))
        file_ids = [patch_id(chunk) for chunk in chunks]
        result["patch_id_match"] = bool(all(branch_ids) and branch_ids == file_ids)
        if not result["patch_id_match"]:
            result["error"] = "patch-id mismatch"
            return result
        result["status"] = "verified"
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if work.exists():
            subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(work)], capture_output=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--map", default=str(BASE / "fork_remotes.csv"))
    parser.add_argument("--index", default=str(BASE / "release_index.json"))
    parser.add_argument("--only", default="")
    parser.add_argument("--no-tags", action="store_true")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--results", default=str(BASE / "verify_results.json"))
    args = parser.parse_args()

    map_path = Path(args.map)
    if not map_path.exists():
        raise SystemExit(f"fork map not found: {map_path}")
    remotes = load_map(map_path)
    rows = json.loads(Path(args.index).read_text(encoding="utf-8"))
    only = {s.strip() for s in args.only.split(",") if s.strip()}
    if only:
        rows = [r for r in rows if r["repo"] in only]
    if not rows:
        raise SystemExit("no repositories selected")

    results = []
    for i, row in enumerate(rows, 1):
        result = verify(row, remotes.get(row["repo"], ""), not args.no_tags, args.timeout)
        results.append(result)
        print(f"[{i}/{len(rows)}] {row['repo']} -> {result['status']} {result['error']}")
    Path(args.results).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = sum(1 for r in results if r["status"] == "verified")
    print(f"verified {ok}/{len(results)}; results: {args.results}")
    if ok != len(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
