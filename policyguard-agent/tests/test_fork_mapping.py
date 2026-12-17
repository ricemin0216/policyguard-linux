"""Fork push configuration, 28-repo mapping and wave filters."""

from __future__ import annotations

import csv
import importlib.util
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
RELEASE = BASE / "remediation" / "internal_patches" / "fork_release"


def load_module():
    spec = importlib.util.spec_from_file_location("make_fork_remotes", RELEASE / "make_fork_remotes.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def test_fork_mapping_and_config():
    config = json.loads((RELEASE / "fork_push_config.json").read_text(encoding="utf-8"))
    assert config["owner"] == "ricemin0216"
    assert config["host"] == "github.com"
    assert all("token" not in key.lower() and "secret" not in key.lower() for key in config)

    rows = read_csv(RELEASE / "fork_remotes.csv")
    index = json.loads((RELEASE / "release_index.json").read_text(encoding="utf-8"))
    assert len(rows) == 28
    assert {r["repo"] for r in rows} == {r["repo"] for r in index}
    assert len({r["fork_url"] for r in rows}) == 28
    assert all(r["fork_url"].startswith("git@github.com:ricemin0216/") for r in rows)
    assert all(r["fork_url"].endswith(".git") for r in rows)
    assert all("example" not in r["fork_url"] for r in rows)
    assert all(r["upstream_url"].startswith("https://github.com/") for r in rows)
    assert Counter(r["wave"] for r in rows) == {"1": 14, "2": 7, "3": 6, "4": 1}
    assert all(r["fork_exists"] in {"yes", "no", "unknown"} for r in rows)

    by_repo = {r["repo"]: r for r in rows}
    assert by_repo["rohe/pysaml2"]["upstream_canonical"] == "IdentityPython/pysaml2"
    assert by_repo["rohe/pysaml2"]["fork_url"] == "git@github.com:ricemin0216/pysaml2.git"
    assert by_repo["nuxeo/richfaces"]["fork_url"].endswith("/richfaces-3.3.git")
    assert by_repo["adi928/ipycache"]["upstream_canonical"] == "adi928/ipycache"

    upstreams = json.loads((RELEASE / "upstream_repos.json").read_text(encoding="utf-8"))
    assert len(upstreams["repos"]) == 28
    assert sum(1 for r in upstreams["repos"] if r["renamed"]) == 8


def test_make_fork_remotes_custom_target(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(json.dumps({
        "owner": "internal-org", "host": "git.example.internal", "protocol": "https",
    }), encoding="utf-8")
    out = tmp_path / "remotes.csv"
    waves = tmp_path / "waves.csv"
    preflight = tmp_path / "preflight.json"
    proc = subprocess.run(
        [sys.executable, str(RELEASE / "make_fork_remotes.py"),
         "--config", str(config), "--out", str(out), "--waves-out", str(waves),
         "--preflight-out", str(preflight)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    rows = read_csv(out)
    assert len(rows) == 28
    assert all(r["fork_url"].startswith("https://git.example.internal/internal-org/") for r in rows)
    assert all(r["fork_exists"] == "unknown" for r in rows)
    assert not preflight.exists()
    wave_rows = read_csv(waves)
    assert len(wave_rows) == 28
    assert Counter(r["wave"] for r in wave_rows) == {"1": 14, "2": 7, "3": 6, "4": 1}


def test_publish_wave_filter_dry_run(tmp_path):
    results = tmp_path / "results_wave1.json"
    proc = subprocess.run(
        [sys.executable, str(RELEASE / "publish_internal_fork.py"),
         "--wave", "1", "--results", str(results)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(results.read_text(encoding="utf-8"))
    assert len(data) == 14
    assert all(r["status"] == "dry_run" for r in data)
    assert any(r["repo"] == "adi928/ipycache" for r in data)

    results4 = tmp_path / "results_wave4.json"
    proc = subprocess.run(
        [sys.executable, str(RELEASE / "publish_internal_fork.py"),
         "--wave", "4", "--results", str(results4)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data4 = json.loads(results4.read_text(encoding="utf-8"))
    assert [r["repo"] for r in data4] == ["nuxeo/richfaces"]


def test_wave1_publish_verify_and_pr_evidence():
    published = json.loads((RELEASE / "publish_results.json").read_text(encoding="utf-8"))
    assert len(published) == 14
    assert all(r["status"] == "published" and r["commit"] for r in published)
    wave1 = [r for r in csv.DictReader((RELEASE / "publish_waves.csv").open(encoding="utf-8-sig")) if r["wave"] == "1"]
    assert {r["repo"] for r in published} == {r["repo"] for r in wave1}
    verified = json.loads((RELEASE / "verify_results.json").read_text(encoding="utf-8"))
    assert len(verified) == 14
    assert all(r["status"] == "verified" and r["patch_id_match"] for r in verified)
    prs = json.loads((RELEASE / "wave1_pr_results.json").read_text(encoding="utf-8"))
    assert len(prs["results"]) == 14
    assert all(r["status"] == "created" and r["pr_number"] for r in prs["results"])
    assert all(r["html_url"].startswith("https://github.com/ricemin0216/") for r in prs["results"])


def test_wave2_publish_verify_and_pr_evidence():
    published = json.loads((RELEASE / "wave2_publish_results.json").read_text(encoding="utf-8"))
    assert len(published) == 7
    assert all(r["status"] == "published" and r["commit"] for r in published)
    verified = json.loads((RELEASE / "wave2_verify_results.json").read_text(encoding="utf-8"))
    assert len(verified) == 7
    assert all(r["status"] == "verified" and r["patch_id_match"] for r in verified)
    access = next(r for r in verified if r["repo"] == "TupleAustin/access-policy")
    assert access["commits"] == 4
    assert access["parent"].startswith("64d9bdbc")
    prs = json.loads((RELEASE / "wave2_pr_results.json").read_text(encoding="utf-8"))
    assert len(prs["results"]) == 7
    assert all(r["status"] in ("created", "exists") and r["pr_number"] for r in prs["results"])
    assert all(r["html_url"].startswith("https://github.com/ricemin0216/") for r in prs["results"])


def test_wave3_publish_verify_and_pr_evidence():
    published = json.loads((RELEASE / "wave3_publish_results.json").read_text(encoding="utf-8"))
    assert len(published) == 6
    assert all(r["status"] == "published" and r["commit"] for r in published)
    verified = json.loads((RELEASE / "wave3_verify_results.json").read_text(encoding="utf-8"))
    assert len(verified) == 6
    assert all(r["status"] == "verified" and r["patch_id_match"] for r in verified)
    prs = json.loads((RELEASE / "wave3_pr_results.json").read_text(encoding="utf-8"))["results"]
    assert len(prs) == 6
    created = [r for r in prs if r["status"] in ("created", "exists")]
    assert len(created) == 6
    assert all(r["pr_number"] and r["html_url"].startswith("https://github.com/ricemin0216/") for r in created)
    vul4j = next(r for r in prs if r["repo"] == "tuhh-softsec/Vul4J")
    assert vul4j["status"] in ("created", "exists")
    assert vul4j["base"] == "VUL4J-24"
    assert vul4j["pr_number"] == 1


def test_wave4_and_cumulative_publish_evidence():
    published = json.loads((RELEASE / "wave4_publish_results.json").read_text(encoding="utf-8"))
    assert len(published) == 1
    assert published[0]["repo"] == "nuxeo/richfaces" and published[0]["status"] == "published"
    verified = json.loads((RELEASE / "wave4_verify_results.json").read_text(encoding="utf-8"))
    assert len(verified) == 1
    assert verified[0]["status"] == "verified" and verified[0]["patch_id_match"]
    prs = json.loads((RELEASE / "wave4_pr_results.json").read_text(encoding="utf-8"))["results"]
    assert len(prs) == 1 and prs[0]["status"] == "created" and prs[0]["pr_number"]

    pub_files = ("publish_results.json", "wave2_publish_results.json", "wave3_publish_results.json", "wave4_publish_results.json")
    ver_files = ("verify_results.json", "wave2_verify_results.json", "wave3_verify_results.json", "wave4_verify_results.json")
    pr_files = ("wave1_pr_results.json", "wave2_pr_results.json", "wave3_pr_results.json", "wave4_pr_results.json")
    assert sum(len(json.loads((RELEASE / f).read_text(encoding="utf-8"))) for f in pub_files) == 28
    assert sum(len(json.loads((RELEASE / f).read_text(encoding="utf-8"))) for f in ver_files) == 28
    created = sum(
        1 for f in pr_files
        for r in json.loads((RELEASE / f).read_text(encoding="utf-8"))["results"]
        if r["status"] in ("created", "exists")
    )
    assert created == 28


def test_check_fork_helper_local(tmp_path):
    module = load_module()
    bare = tmp_path / "fork.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True, text=True)
    ok, error = module.check_fork(str(bare))
    assert ok is True and error == ""
    missing_ok, missing_error = module.check_fork(str(tmp_path / "missing.git"))
    assert missing_ok is False
    assert missing_error
