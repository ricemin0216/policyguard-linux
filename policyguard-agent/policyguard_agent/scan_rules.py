"""Agent-layer extension rules: reviewed taint and config rules for additional weakness types.

The vendored engine ruleset stays byte-identical to the system assets; extension
rules live in ``assets/rules/extension.yml`` (28 taint rules plus 6 config/search
rules for explicitly disabled CSRF and clickjacking protections) and are merged
at scan time so agent scans cover vulnerability types beyond the frozen ruleset.
Set ``PG_AGENT_EXTENSION_RULES=0`` (or ``POLICY_GUARD_EXTENSION_RULES=0``) to
scan with the base ruleset only.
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

# Additional sanitizers for vendored base rules. They are merged in memory at
# scan time so the base ruleset asset stays byte-identical to the system copy.
BASE_SANITIZER_OVERLAYS: dict[str, list[JsonDict]] = {
    "policy-guard.java.xss": [
        {"pattern-either": [
            {"pattern": "HTMLFilter.filter(...)"},
            {"pattern": "org.apache.catalina.filters.HTMLFilter.filter(...)"},
            {"pattern": "ESAPI.encoder().encodeForHTML(...)"},
            {"pattern": "ESAPI.encoder().encodeForHTMLAttribute(...)"},
            {"pattern": "Encode.forHtmlContent(...)"},
            {"pattern": "Encode.forHtmlAttribute(...)"},
            {"pattern": "org.owasp.encoder.Encode.forHtmlContent(...)"},
            {"pattern": "org.owasp.encoder.Encode.forHtmlAttribute(...)"},
        ]}
    ],
    "policy-guard.java.xss.script_context": [
        {"pattern-either": [
            {"pattern": "Encode.forJavaScript(...)"},
            {"pattern": "org.owasp.encoder.Encode.forJavaScript(...)"},
            {"pattern": "ESAPI.encoder().encodeForJavaScript(...)"},
        ]}
    ],
    "policy-guard.java.path_traversal": [
        {"pattern-either": [
            {"pattern": "FilenameUtils.getName(...)"},
            {"pattern": "org.apache.commons.io.FilenameUtils.getName(...)"},
        ]}
    ],
    "policy-guard.javascript.xss": [
        {"pattern-either": [
            {"pattern": "DOMPurify.sanitize(...)"},
            {"pattern": "dompurify.sanitize(...)"},
            {"pattern": "sanitizeHtml(...)"},
            {"pattern": "filterXSS(...)"},
            {"pattern": "he.encode(...)"},
            {"pattern": "_.escape(...)"},
            {"pattern": "lodash.escape(...)"},
        ]}
    ],
    "policy-guard.javascript.path_traversal": [
        {"pattern-either": [
            {"pattern": "path.basename(...)"},
            {"pattern": "path.win32.basename(...)"},
            {"pattern": "path.posix.basename(...)"},
        ]}
    ],
    "policy-guard.python.xss": [
        {"pattern-either": [
            {"pattern": "markupsafe.escape(...)"},
            {"pattern": "Markup.escape(...)"},
            {"pattern": "bleach.clean(...)"},
        ]}
    ],
    "policy-guard.python.path_traversal": [
        {"pattern-either": [
            {"pattern": "os.path.basename(...)"},
            {"pattern": "posixpath.basename(...)"},
            {"pattern": "werkzeug.utils.secure_filename(...)"},
        ]}
    ],
    "policy-guard.python.rce": [
        {"pattern-either": [
            {"pattern": "shlex.quote(...)"},
            {"pattern": "pipes.quote(...)"},
        ]}
    ],
    "policy-guard.php.path_traversal": [
        {"pattern": "basename(...)"},
    ],
    "policy-guard.csharp.xss": [
        {"pattern-either": [
            {"pattern": "HttpUtility.HtmlEncode(...)"},
            {"pattern": "System.Web.HttpUtility.HtmlEncode(...)"},
            {"pattern": "WebUtility.HtmlEncode(...)"},
            {"pattern": "System.Net.WebUtility.HtmlEncode(...)"},
        ]}
    ],
    "policy-guard.csharp.path_traversal": [
        {"pattern-either": [
            {"pattern": "Path.GetFileName(...)"},
            {"pattern": "System.IO.Path.GetFileName(...)"},
        ]}
    ],
}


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


def _apply_sanitizer_overlays(rule: JsonDict) -> JsonDict:
    overlays = BASE_SANITIZER_OVERLAYS.get(str(rule.get("id")))
    if not overlays:
        return rule
    existing = rule.get("pattern-sanitizers")
    sanitizers: list[Any] = list(existing) if isinstance(existing, list) else []
    serialized = {json.dumps(item, sort_keys=True) for item in sanitizers}
    changed = False
    for overlay in overlays:
        key = json.dumps(overlay, sort_keys=True)
        if key not in serialized:
            sanitizers.append(overlay)
            serialized.add(key)
            changed = True
    if not changed:
        return rule
    updated = dict(rule)
    updated["pattern-sanitizers"] = sanitizers
    return updated


def merge_rules(base_rules: list[JsonDict], extension_rules: list[JsonDict]) -> list[JsonDict]:
    """Append extension rules whose ids do not collide with the base ruleset.

    Base rules with registered overlays get extra sanitizers attached; input
    rule dicts are never mutated.
    """
    merged = [_apply_sanitizer_overlays(rule) for rule in base_rules]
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
