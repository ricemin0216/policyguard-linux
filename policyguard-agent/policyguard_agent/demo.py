"""Self-contained offline demo: stub PolicyGuard + full agent run."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import TextIO

from .config import AgentConfig
from .models import RunSummary, load_defects
from .orchestrator import Orchestrator
from .stub import start_stub, stop_stub

DEMO_SOURCE = """from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.get("/search")
def search():
    q = request.args.get("q", "")
    conn = sqlite3.connect("demo.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM items WHERE name = '" + q + "'")
    return str(cur.fetchall())
"""

DEMO_DEFECTS = [
    {
        "defectId": "D-OK-001",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "sql_injection",
        "cweId": "CWE-89",
    },
    {
        "defectId": "D-OK-002",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "xss",
        "cweId": "CWE-79",
    },
    {
        "defectId": "D-TEMPLATE-003",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "TEMPLATE rce",
        "cweId": "CWE-78",
    },
    {
        "defectId": "D-UNSUPPORTED-004",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "unsupported-demo",
        "cweId": "CWE-9999",
    },
    {
        "defectId": "D-FLAKY-005",
        "filePath": "app.py",
        "lineNum": 13,
        "ruleName": "FLAKY rce",
        "cweId": "CWE-94",
    },
]


def build_demo_assets(root: str | Path) -> tuple[Path, Path]:
    base = Path(root)
    base.mkdir(parents=True, exist_ok=True)
    source_py = base / "app.py"
    source_py.write_text(DEMO_SOURCE, encoding="utf-8")
    zip_path = base / "source.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(source_py, "app.py")
    defects_path = base / "defects_stub.json"
    defects_path.write_text(json.dumps(DEMO_DEFECTS, ensure_ascii=False, indent=2), encoding="utf-8")
    return zip_path, defects_path


def run_demo(out_dir: str | Path = "demo_run", stream: TextIO | None = None) -> RunSummary:
    out = Path(out_dir)
    assets = out / "assets"
    zip_path, defects_path = build_demo_assets(assets)
    defects = load_defects(defects_path)
    server, base_url, _thread = start_stub()
    print(f"[demo] 本地 stub 已启动：{base_url}", file=stream)
    try:
        config = AgentConfig(
            base_url=base_url,
            engine="remote",
            workers=3,
            poll_initial=0.1,
            poll_max=0.4,
            task_timeout=5.0,
            retries=2,
            approval="strict",
            output_dir=out / "runs",
        )
        orchestrator = Orchestrator(config, stream=stream)
        try:
            summary = orchestrator.run(
                project_id="demo-project",
                zip_path=zip_path,
                defects=defects,
                run_dir=out / "run",
            )
        finally:
            orchestrator.close()
        print(f"[demo] 结果：{summary.counts}", file=stream)
        return summary
    finally:
        stop_stub(server)
