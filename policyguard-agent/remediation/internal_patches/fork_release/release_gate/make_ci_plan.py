"""Generate a CI plan for the 28 backport branches from changed file types."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent
RELEASE = BASE.parent


def classify(files):
    exts = {Path(f[1]).suffix.lower() for f in files}
    if ".py" in exts:
        return "Python", "pytest/pip", "python -m pytest -q"
    if ".js" in exts or ".ts" in exts:
        return "Node", "npm", "npm ci && npm test --if-present"
    if ".java" in exts:
        return "Java", "Maven/Gradle", "mvn -B -ntp test"
    if ".cs" in exts:
        return ".NET", "dotnet", "dotnet test"
    if ".php" in exts:
        return "PHP", "composer", "composer install && vendor/bin/phpunit"
    return "Other", "unknown", "echo unsupported language; exit 2"


def main():
    rows = json.loads((RELEASE / "release_index.json").read_text(encoding="utf-8"))
    out = []
    for r in rows:
        language, build, command = classify(r["files"])
        if r["repo"] == "neo4j-contrib/neo4j-apoc-procedures":
            build, command = "Gradle", "./gradlew test"
        if r["repo"] == "Tencent/MedicalNet":
            command = "python -m py_compile model.py  # research code has no test suite"
        out.append({
            "repo": r["repo"],
            "branch": r["branch"],
            "language": language,
            "build_system": build,
            "test_command": command,
            "sbom_command": "syft dir:. -o cyclonedx-json=sbom.cdx.json",
        })
    with (BASE / "ci_plan.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        writer.writeheader()
        writer.writerows(out)
    print("wrote", BASE / "ci_plan.csv", len(out))


if __name__ == "__main__":
    main()
