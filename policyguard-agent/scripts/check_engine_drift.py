#!/usr/bin/env python3
"""Check semantic drift between system PolicyGuard app/ and vendored policyguard_engine/."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AGENT_ROOT))

from policyguard_agent.engine_drift import check_drift, render_drift_text  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="检查系统 app/ 与 vendored policyguard_engine/ 的资产/语义漂移"
    )
    parser.add_argument("--engine-root", help="vendored 引擎目录（默认 policyguard-agent/policyguard_engine）")
    parser.add_argument("--app-root", help="系统 app 目录（默认 ../policy-guard-0.5.7/app）")
    parser.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")
    args = parser.parse_args(argv)
    report = check_drift(engine_root=args.engine_root, app_root=args.app_root)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_drift_text(report))
    return 0 if report.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
