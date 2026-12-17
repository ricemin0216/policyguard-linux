"""Invariants for the 28 fork-ready internal patch bundles."""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parents[1]
RELEASE = BASE / "remediation" / "internal_patches" / "fork_release"


def test_release_index_and_bundles():
    rows = json.loads((RELEASE / "release_index.json").read_text(encoding="utf-8"))
    assert len(rows) == 28
    assert len({r["repo"] for r in rows}) == 28
    assert len({r["branch"] for r in rows}) == 28
    assert all(r["verification"]["apply_ok"] for r in rows)
    assert all(len(r["parent"]) == 40 for r in rows)

    for row in rows:
        bundle = RELEASE / "repos" / row["repo"].replace("/", "__")
        patch = bundle / row["patch_name"]
        assert patch.exists(), row["repo"]
        assert (bundle / "metadata.json").exists()
        assert (bundle / "RELEASE.md").exists()
        assert (bundle / "SHA256SUMS").exists()


def test_merge_patches_use_patch_source_parent():
    rows = {r["repo"]: r for r in json.loads((RELEASE / "release_index.json").read_text(encoding="utf-8"))}
    assert rows["korzio/djv"]["fix"].startswith("c2a5adef")
    assert rows["korzio/djv"]["patch_source"].startswith("48fe9544")
    assert rows["korzio/djv"]["parent"].startswith("5227a063")
    assert rows["garimpeiro-it/node-key-sender"]["patch_source"].startswith("07f00574")
    assert rows["mikeerickson/cd-messenger"]["patch_source"].startswith("f59ae545")
    assert rows["TupleAustin/access-policy"]["patch_source"].startswith("9f6301fd")


def test_patch_sha256_matches_index():
    rows = json.loads((RELEASE / "release_index.json").read_text(encoding="utf-8"))
    for row in rows:
        patch = RELEASE / "repos" / row["repo"].replace("/", "__") / row["patch_name"]
        assert hashlib.sha256(patch.read_bytes()).hexdigest() == row["sha256"], row["repo"]


def test_publish_dry_run_does_not_push(tmp_path):
    mapping = tmp_path / "remotes.csv"
    mapping.write_text("repo,fork_url\nadi928/ipycache,https://git.internal.invalid/ipycache.git\n", encoding="utf-8")
    results = tmp_path / "results.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(RELEASE / "publish_internal_fork.py"),
            "--map", str(mapping),
            "--only", "adi928/ipycache",
            "--results", str(results),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(results.read_text(encoding="utf-8"))
    assert data[0]["status"] == "dry_run"
    assert data[0]["commands"]


def test_verify_published_supports_multi_commit_patches():
    import importlib.util

    spec = importlib.util.spec_from_file_location("verify_published_test", RELEASE / "verify_published.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    access = RELEASE / "repos" / "TupleAustin__access-policy" / "b5b12e22.patch"
    assert len(module.split_patch_commits(access.read_text(encoding="utf-8"))) == 4
    ipycache = RELEASE / "repos" / "adi928__ipycache" / "c73a7267.patch"
    assert len(module.split_patch_commits(ipycache.read_text(encoding="utf-8"))) == 2
    nodedf = RELEASE / "repos" / "adriano-di-giovanni__node-df" / "72bcceab.patch"
    assert len(module.split_patch_commits(nodedf.read_text(encoding="utf-8"))) == 2


def test_backport_correction_evidence():
    fixes = json.loads((RELEASE / "backport_fix_results.json").read_text(encoding="utf-8"))
    rows = {r["repo"]: r for r in fixes["results"]}
    assert set(rows) == {
        "adriano-di-giovanni/node-df",
        "TupleAustin/access-policy",
        "adi928/ipycache",
    }
    assert all(r["status"] == "verified" and r["new_tip"] != r["previous_tip"] for r in rows.values())
    assert rows["TupleAustin/access-policy"]["commits"] == 4
    assert rows["adi928/ipycache"]["commits"] == 2
    assert rows["adriano-di-giovanni/node-df"]["commits"] == 2


def test_release_gate_plan_and_scripts():
    gate = RELEASE / "release_gate"
    with (gate / "ci_plan.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 28
    assert all(r["test_command"] for r in rows)
    assert (gate / "github-actions.yml").exists()
    assert (gate / "gitlab-ci.yml").exists()
    script = gate / "run_repo_tests.sh"
    assert script.exists()
    git = shutil.which("git")
    bash = None
    if git:
        git_path = Path(git).resolve()
        for root in (git_path.parent.parent, git_path.parent.parent.parent):
            candidate = root / "bin" / "bash.exe"
            if candidate.exists():
                bash = str(candidate)
                break
    if not bash:
        pytest.skip("Git Bash not available")
    proc = subprocess.run([bash, "-n", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert (RELEASE / "verify_published.py").exists()
