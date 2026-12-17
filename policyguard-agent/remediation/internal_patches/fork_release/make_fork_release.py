"""Build fork-ready release bundles for the 28 internal patches.

Steps per repository:
  1. read the upstream fix commit and locate its parent from the GitHub
     commit page (cached; API fallback on failure)
  2. download only the files touched by the patch at the parent commit
  3. run `git apply --check` and `git apply` on that parent snapshot
  4. run cheap syntax checks for Python/JS/PHP files
  5. write a per-repo bundle (patch, metadata, release notes, checksums)
     plus a consolidated index

Nothing is pushed anywhere. The bundles are inputs for
`publish_internal_fork.py`.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date
from pathlib import Path
from urllib.parse import quote

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

BASE = Path(__file__).resolve().parent
PATCH_ROOT = BASE.parent
WORKSPACE = PATCH_ROOT.parents[1]
PLAN = PATCH_ROOT / "internal_patch_plan.csv"
DATASET = Path(r"D:\monitor\漏洞数据集收集情况_仓库说明补充.xlsx")
CACHE = BASE / "cache"
REPOS = BASE / "repos"
UA = {"User-Agent": "Mozilla/5.0 PolicyGuard-Agent"}
DIFF = re.compile(r"^diff --git a/(.+?) b/(.+)$", re.M)


def load_cves():
    wb = load_workbook(DATASET, read_only=True)
    ws = wb["样本明细"]
    out = {}
    for row in ws.iter_rows(min_row=5, values_only=True):
        if row[0]:
            out[str(row[0])] = {
                "cve": str(row[2] or ""),
                "announcement": str(row[19] or ""),
            }
    wb.close()
    return out


def fetch_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def commit_info(repo: str, sha: str):
    cache = CACHE / f"{sha}.json"
    if cache.exists():
        cached = json.loads(cache.read_text(encoding="utf-8"))
        if cached.get("parent"):
            return cached
    parent = ""
    committed = ""
    subject = ""
    error = ""
    try:
        html = fetch_text(f"https://github.com/{repo}/commit/{sha}")
        m = re.search(r'"parents":\[([^\]]*)\]', html)
        if m:
            parents = re.findall(r"[0-9a-f]{40}", m.group(1))
            parent = parents[0] if parents else ""
        d = re.search(r'"committedDate":"([^"]+)"', html)
        if d:
            committed = d.group(1)
        s = re.search(r'"shortMessageMarkdown":"(.{0,400}?)"', html)
        if s:
            subject = s.group(1)
    except Exception as exc:
        error = str(exc)
    if not parent:
        try:
            data = json.loads(
                fetch_text(f"https://api.github.com/repos/{repo}/commits/{sha}")
            )
            parent = data.get("parents", [{}])[0].get("sha", "")
            committed = committed or data.get("commit", {}).get("committer", {}).get("date", "")
            subject = subject or data.get("commit", {}).get("message", "").splitlines()[0]
            error = ""
        except Exception as api_exc:
            error = f"{error}; api: {api_exc}"
    info = {"repo": repo, "fix": sha, "parent": parent, "committed": committed, "subject": subject, "error": error}
    CACHE.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    return info


def patch_files(patch_text: str):
    files = []
    new = set()
    deleted = set()
    for block in re.split(r"(?=^diff --git )", patch_text, flags=re.M):
        m = DIFF.search(block)
        if not m:
            continue
        old, new_path = m.group(1), m.group(2)
        files.append((old, new_path))
        if "new file mode" in block:
            new.add(old)
        if "deleted file mode" in block:
            deleted.add(old)
    return files, new, deleted


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_parent_snapshot(repo: str, parent: str, files, new, workdir: Path):
    missing = []
    for old, new_path in files:
        target = (workdir / old).resolve()
        if workdir.resolve() not in target.parents:
            missing.append(f"{old}: unsafe path")
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://raw.githubusercontent.com/{repo}/{parent}/{quote(old)}"
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=30) as resp:
                target.write_bytes(resp.read())
        except Exception as exc:
            if old in new:
                continue
            missing.append(f"{old}: {exc}")
    return missing


def syntax_checks(workdir: Path, files):
    checked = 0
    warnings = []
    for _, new_path in files:
        target = workdir / new_path
        if not target.exists():
            continue
        suffix = target.suffix.lower()
        cmd = None
        if suffix == ".py":
            cmd = [sys.executable, "-m", "py_compile", str(target)]
        elif suffix == ".js" and shutil.which("node"):
            cmd = ["node", "--check", str(target)]
        elif suffix == ".php" and shutil.which("php"):
            cmd = ["php", "-l", str(target)]
        if not cmd:
            continue
        checked += 1
        try:
            proc = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, timeout=40)
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout).strip().splitlines()
                warnings.append(f"{new_path}: {msg[-1][:180] if msg else 'failed'}")
        except Exception as exc:
            warnings.append(f"{new_path}: {type(exc).__name__}")
    return checked, warnings


def verify_patch(repo: str, parent: str, patch: Path):
    text = patch.read_text(encoding="utf-8", errors="replace")
    files, new, _ = patch_files(text)
    result = {"apply_ok": False, "files": len(files), "missing": [], "syntax_checked": 0, "syntax_warnings": [], "error": ""}
    with tempfile.TemporaryDirectory(prefix="pg-fork-") as tmp:
        work = Path(tmp)
        result["missing"] = fetch_parent_snapshot(repo, parent, files, new, work)
        if result["missing"]:
            result["error"] = "parent files unavailable"
            return result
        proc = subprocess.run(["git", "apply", "--check", str(patch)], cwd=work, capture_output=True, text=True)
        if proc.returncode != 0:
            result["error"] = (proc.stderr or proc.stdout).strip()[:300]
            return result
        proc = subprocess.run(["git", "apply", str(patch)], cwd=work, capture_output=True, text=True)
        if proc.returncode != 0:
            result["error"] = (proc.stderr or proc.stdout).strip()[:300]
            return result
        result["apply_ok"] = True
        checked, warnings = syntax_checks(work, files)
        result["syntax_checked"] = checked
        result["syntax_warnings"] = warnings
    return result


def branch_name(cve: str, sample: str, sha8: str) -> str:
    label = cve or sample
    label = re.sub(r"[^A-Za-z0-9._-]", "-", label)
    return f"policyguard/{label}-{sha8}"


def release_md(row, meta, verification):
    parent = meta["parent"] or "<parent unavailable>"
    branch = meta["branch"]
    tag = branch.replace("/", "-")
    lines = [
        f"# Internal fork backport: {meta['repo']}",
        "",
        f"- 漏洞：{meta.get('cve') or 'n/a'} / {meta.get('cwe')} / 样本 {meta.get('sample')}",
        f"- 上游修复提交（数据集）：`{meta['fix']}`",
        f"- 补丁来源提交：`{meta.get('patch_source') or meta['fix']}`",
        f"- 父提交（base）：`{parent}`",
        f"- 提交日期：{meta.get('committed') or 'n/a'}",
        f"- 分支：`{branch}`",
        f"- 建议 tag：`{tag}`",
        f"- 补丁：`{meta['patch_name']}`（SHA256 `{meta['sha256']}`）",
        "",
        "## 变更文件",
        "",
    ]
    for old, new in meta["files"]:
        suffix = "" if old == new else f" (renamed from {old})"
        lines.append(f"- `{new}`{suffix}")
    lines += [
        "",
        "## 应用与发布",
        "",
        "```bash",
        "git clone <internal-fork-url> repo",
        "cd repo",
        f"git fetch origin {parent}   # fork 必须已镜像该父提交",
        f"git checkout -B {branch} FETCH_HEAD",
        f"git am --3way {meta['patch_name']}",
        "# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit",
        "# 运行该仓库单测/构建/恶意输入回归，生成 SBOM",
        f"git push -u origin {branch}",
        f"git tag {tag} && git push origin {tag}",
        "```",
        "",
        "## 本地产物校验",
        "",
        f"- 父快照应用：{'通过' if verification['apply_ok'] else '失败'}（{verification['files']} 个文件）",
        f"- 语法检查：{verification['syntax_checked']} 个文件",
    ]
    for warning in verification["syntax_warnings"]:
        lines.append(f"  - 警告：{warning}")
    if verification.get("error"):
        lines.append(f"- 错误：{verification['error']}")
    lines += [
        "",
        "## 边界",
        "",
        "- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。",
        "- 合并后保留上游作者信息；发布说明中注明上游修复提交。",
        "- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。",
        "",
    ]
    return "\n".join(lines)


def main():
    cves = load_cves()
    with PLAN.open(encoding="utf-8-sig", newline="") as f:
        plan = list(csv.DictReader(f))

    rows = []
    for idx, row in enumerate(plan, 1):
        repo = row["仓库"]
        sample = row["样本号"]
        fix = row["修复提交"]
        patch = WORKSPACE / row["补丁文件"].replace("\\", "/")
        patch = patch.resolve()
        if not patch.exists():
            raise FileNotFoundError(patch)
        text = patch.read_text(encoding="utf-8", errors="replace")
        files, new, _ = patch_files(text)
        from_match = re.match(r"From ([0-9a-f]{40})", text)
        patch_source = from_match.group(1) if from_match else fix
        # For merge commits the GitHub .patch is based on one parent branch.
        # Use the patch's own source commit parent, not the merge's first parent.
        source_info = commit_info(repo, patch_source)
        parent = source_info["parent"]
        if not parent:
            raise RuntimeError(f"{repo}: parent not found for {patch_source} ({source_info['error']})")
        verification = verify_patch(repo, parent, patch)
        cve = cves.get(sample, {}).get("cve", "")
        sha8 = fix[:8]
        branch = branch_name(cve, sample, sha8)
        digest = sha256(patch)

        repo_dir = REPOS / repo.replace("/", "__")
        repo_dir.mkdir(parents=True, exist_ok=True)
        patch_name = f"{sha8}.patch"
        shutil.copy2(patch, repo_dir / patch_name)
        record = {
            "repo": repo,
            "cve": cve,
            "cwe": row["CWE"],
            "sample": sample,
            "fix": fix,
            "patch_source": patch_source,
            "parent": parent,
            "committed": source_info["committed"],
            "subject": source_info["subject"],
            "branch": branch,
            "tag": branch.replace("/", "-"),
            "patch_name": patch_name,
            "sha256": digest,
            "files": files,
            "verification": verification,
            "status": "待发布",
        }
        (repo_dir / "metadata.json").write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        (repo_dir / "RELEASE.md").write_text(release_md(row, record, verification), encoding="utf-8")
        sums = [f"{digest}  {patch_name}"]
        for name in ("metadata.json", "RELEASE.md"):
            sums.append(f"{sha256(repo_dir / name)}  {name}")
        (repo_dir / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
        rows.append(record)
        print(f"[{idx:02d}/28] {repo} apply={verification['apply_ok']} files={len(files)} parent={parent[:12]}")

    # index
    headers = ["序号", "仓库", "CVE", "CWE", "样本号", "修复提交", "补丁来源", "父提交", "提交日期", "分支", "补丁文件", "变更文件数", "补丁SHA256", "父快照应用", "语法检查", "发布状态", "备注"]
    with (BASE / "release_index.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for i, r in enumerate(rows, 1):
            v = r["verification"]
            writer.writerow([
                i, r["repo"], r["cve"], r["cwe"], r["sample"], r["fix"], r["patch_source"], r["parent"], r["committed"],
                r["branch"], r["patch_name"], len(r["files"]), r["sha256"],
                "通过" if v["apply_ok"] else "失败",
                f"{v['syntax_checked']} checked / {len(v['syntax_warnings'])} warning",
                r["status"], "需 fork 映射与凭据",
            ])
    (BASE / "release_index.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")

    wb = load_workbook(BASE / "release_index_template.xlsx") if (BASE / "release_index_template.xlsx").exists() else None
    if wb is None:
        from openpyxl import Workbook

        wb = Workbook()
        ws = wb.active
        ws.title = "Fork发布"
        ws.append(headers)
        fill = PatternFill("solid", fgColor="1F3864")
        font = Font(color="FFFFFF", bold=True)
        for cell in ws[1]:
            cell.fill = fill
            cell.font = font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        widths = [5, 34, 18, 10, 10, 44, 44, 44, 26, 46, 16, 10, 68, 12, 24, 12, 24]
        for i, width in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = width
        for i, r in enumerate(rows, 1):
            v = r["verification"]
            ws.append([
                i, r["repo"], r["cve"], r["cwe"], r["sample"], r["fix"], r["patch_source"], r["parent"], r["committed"],
                r["branch"], r["patch_name"], len(r["files"]), r["sha256"],
                "通过" if v["apply_ok"] else "失败",
                f"{v['syntax_checked']} checked / {len(v['syntax_warnings'])} warning",
                r["status"], "需 fork 映射与凭据",
            ])
        ws.freeze_panes = "A2"
        wb.save(BASE / "release_index.xlsx")
    else:
        ws = wb.active
        for i, r in enumerate(rows, 1):
            v = r["verification"]
            ws.append([
                i, r["repo"], r["cve"], r["cwe"], r["sample"], r["fix"], r["patch_source"], r["parent"], r["committed"],
                r["branch"], r["patch_name"], len(r["files"]), r["sha256"],
                "通过" if v["apply_ok"] else "失败",
                f"{v['syntax_checked']} checked / {len(v['syntax_warnings'])} warning",
                r["status"], "需 fork 映射与凭据",
            ])
        wb.save(BASE / "release_index.xlsx")

    with (BASE / "fork_remotes.example.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["repo", "fork_url"])
        for r in rows:
            writer.writerow([r["repo"], f"git@git.internal.example:mirrors/{r['repo']}.git"])

    stats = Counter("apply_ok" if r["verification"]["apply_ok"] else "apply_failed" for r in rows)
    print("done", dict(stats), "index rows", len(rows))


if __name__ == "__main__":
    main()
