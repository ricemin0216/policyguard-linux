"""Agent-layer extension rules: reviewed taint rules for additional weakness types.

The vendored engine ruleset stays byte-identical to the system assets; extension
rules live in ``assets/rules/extension.yml`` and are merged at scan time so agent
scans cover vulnerability types beyond the frozen ruleset. Set
``PG_AGENT_EXTENSION_RULES=0`` (or ``POLICY_GUARD_EXTENSION_RULES=0``) to scan
with the base ruleset only.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from policyguard_engine.paths import engine_root
from policyguard_engine.scanning import ScannerError

from .type_aliases import JsonDict

EXTENSION_ENV_VARS = ("PG_AGENT_EXTENSION_RULES", "POLICY_GUARD_EXTENSION_RULES")
_DISABLED_VALUES = {"0", "false", "no", "off"}


def extension_rules_path() -> Path | None:
    """Bundled extension ruleset file, or None when not installed."""
    roots = [Path(__file__).resolve().parent]
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        roots = [base / "policyguard_agent", base]
    for root in roots:
        candidate = root / "assets" / "rules" / "extension.yml"
        if candidate.is_file():
            return candidate
    return None


def extension_enabled() -> bool:
    """Whether agent scans merge the bundled extension ruleset (default: enabled)."""
    for name in EXTENSION_ENV_VARS:
        value = os.environ.get(name)
        if value not in (None, ""):
            return value.strip().lower() not in _DISABLED_VALUES
    return True


def _load_rules(path: Path) -> list[JsonDict]:
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
        raw: Any = data["rules"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ScannerError("rules_unavailable", "本地扫描规则无法读取") from exc
    if not isinstance(raw, list):
        raise ScannerError("rules_unavailable", "本地扫描规则结构无效")
    rules: list[JsonDict] = []
    for rule in raw:
        if not isinstance(rule, dict) or not rule.get("id"):
            raise ScannerError("rules_unavailable", "本地扫描规则结构无效")
        rules.append(rule)
    return rules


def merge_rules(base_rules: list[JsonDict], extension_rules: list[JsonDict]) -> list[JsonDict]:
    """Append extension rules whose ids do not collide with the base ruleset."""
    merged = list(base_rules)
    seen = {str(rule["id"]) for rule in merged}
    for rule in extension_rules:
        rule_id = str(rule["id"])
        if rule_id in seen:
            continue
        seen.add(rule_id)
        merged.append(rule)
    return merged


@contextmanager
def agent_rule_path(rule_path: Path | None = None) -> Iterator[Path | None]:
    """Yield the rules path for one scan: base+extension merged, or caller/default path."""
    if rule_path is not None or not extension_enabled():
        yield rule_path
        return
    extension_path = extension_rules_path()
    if extension_path is None:
        yield None
        return
    base_rules = _load_rules(engine_root() / "assets" / "rules" / "scanning.yml")
    extension_rules = _load_rules(extension_path)
    merged = merge_rules(base_rules, extension_rules)
    with tempfile.TemporaryDirectory(prefix="pg-agent-rules-") as tmp:
        merged_path = Path(tmp) / "rules.yml"
        merged_path.write_text(json.dumps({"rules": merged}, ensure_ascii=False), encoding="utf-8")
        yield merged_path
