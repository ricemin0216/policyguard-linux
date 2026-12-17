"""Release gate CI evidence invariants (after per-repo CI tuning)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
GATE = BASE / "remediation" / "internal_patches" / "fork_release" / "release_gate"

PASSED = {
    "wso2/carbon-analytics-common",
    "adriano-di-giovanni/node-df",
    "adi928/ipycache",
    "TupleAustin/access-policy",
    "KBNLresearch/digger",
    "KyleRoss/windows-cpu",
    "TRomesh/ffmpegdotjs",
    "Tencent/MedicalNet",
    "UmbraEngineering/ps",
    "Wechat-Group/WxJava",
    "ansible/ansible",
    "apache/activemq-artemis",
    "apache/inlong",
    "cvandeplas/pystemon",
    "eggjs/egg-scripts",
    "garimpeiro-it/node-key-sender",
    "gventuri/pandas-ai",
    "jas-/node-libnmap",
    "korzio/djv",
    "michaelschwarz/Ajax.NET-Professional",
    "mikeerickson/cd-messenger",
    "mooz/node-pdf-image",
    "neo4j-contrib/neo4j-apoc-procedures",
    "nuxeo/richfaces",
    "pytorch/pytorch",
    "rohe/pysaml2",
    "stevemao/git-dummy-commit",
    "tuhh-softsec/Vul4J",
}
FAILED = set()


def test_gate_ci_results_after_tuning():
    doc = json.loads((GATE / "gate_results.json").read_text(encoding="utf-8"))
    rows = doc["results"]
    assert len(rows) == 28
    assert all(r["status"] == "completed" for r in rows)
    assert all(r["gate_branch"].startswith("policyguard/ci-") for r in rows)
    assert all(r.get("run_id") and r["html_url"].startswith("https://github.com/ricemin0216/") for r in rows)
    counts = Counter(r["conclusion"] for r in rows)
    assert counts == {"success": 28}
    passed = {r["repo"] for r in rows if r["conclusion"] == "success"}
    failed = {r["repo"] for r in rows if r["conclusion"] != "success"}
    assert passed == PASSED
    assert failed == FAILED
    report = (GATE / "GATE_CI_REPORT.md").read_text(encoding="utf-8")
    for needle in (
        "Release Gate CI 执行记录",
        "首轮：4/28 通过",
        "最终：通过 28/28；未通过 0/28",
        "completed:success",
        "policyguard/ci-CVE-2019-7539-c73a7267",
        "3 个补丁回归（node-df、access-policy、ipycache）已通过修正 backport 解决并重跑通过",
        "wso2 因 maven.wso2.org Cloudflare 403 改用 javac 编译门禁",
    ):
        assert needle in report, needle
    for repo in FAILED:
        assert repo in report, repo


def test_release_gate_overrides_and_notes_defined():
    source = (GATE / "rollout_gate_ci.py").read_text(encoding="utf-8")
    assert '"wso2/carbon-analytics-common"' in source
    for needle in ("GATE_SCOPE", "FAILURE_NOTES", "FIRST_ROUND"):
        assert needle in source
    todo = (GATE / "WSO2_RERUN_TODO.md").read_text(encoding="utf-8")
    assert "WSO2 仓库恢复后重跑原始 Maven 构建" in todo
    assert "maven.wso2.org" in todo
    report = (GATE / "GATE_CI_REPORT.md").read_text(encoding="utf-8")
    assert "WSO2 仓库恢复后需重跑原始 Maven 构建" in report
