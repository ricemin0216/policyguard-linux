"""2026-12-29 expansion: explicit mappings and category semantics for ten previously unmapped types."""

import json
import re
import time
from pathlib import Path

import pytest

from policyguard_engine.core import finding_labels, visual_report
from policyguard_engine.core.defect_adapter import CWE_TYPES, TaskFailure, defect_type
from policyguard_engine.core.extractor import ATTACK_PATTERNS
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.registry import RASP_HOOK_MAP, STRATEGY_TYPES, VULN_STRATEGY_MAP
from policyguard_engine.core.upload_contract import DESCRIPTION_ALIASES, _description_vuln_type, validate_description
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.scanning.category_analysis import find_category_findings

SAMPLE = Path(__file__).resolve().parent / "data" / "samples" / "vulns" / "sql_injection_query.json"

NEW_STRATEGIES = {
    "integer_overflow": ["block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"],
    "use_after_free": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "session_fixation": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "sensitive_data_exposure": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "weak_randomness": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "postmessage_origin": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "insecure_tls": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "business_logic": ["block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"],
    "race_condition": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "redos": ["block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"],
}
NEW_HOOKS = {
    "integer_overflow": "integer_overflow",
    "use_after_free": "use_after_free",
    "session_fixation": "session_fixation",
    "sensitive_data_exposure": "sensitive_data_leak",
    "weak_randomness": "weak_randomness",
    "postmessage_origin": "postmessage_origin",
    "insecure_tls": "tls_verification",
    "business_logic": "business_logic",
    "race_condition": "race_condition",
    "redos": "regex_dos",
}
NEW_CWES = {
    "CWE-190": "integer_overflow", "CWE-191": "integer_overflow", "CWE-416": "use_after_free",
    "CWE-384": "session_fixation", "CWE-532": "sensitive_data_exposure",
    "CWE-338": "weak_randomness", "CWE-330": "weak_randomness", "CWE-346": "postmessage_origin",
    "CWE-295": "insecure_tls", "CWE-297": "insecure_tls", "CWE-840": "business_logic",
    "CWE-841": "business_logic", "CWE-367": "race_condition", "CWE-362": "race_condition",
    "CWE-1333": "redos",
}
NEW_ALIASES = {
    "整数溢出": "integer_overflow", "释放后使用": "use_after_free", "会话固定": "session_fixation",
    "敏感信息泄露": "sensitive_data_exposure", "弱随机数": "weak_randomness",
    "消息来源校验缺失": "postmessage_origin", "不安全TLS配置": "insecure_tls",
    "业务逻辑漏洞": "business_logic", "竞态条件": "race_condition", "正则表达式拒绝服务": "redos",
}
NEW_LABELS = {
    "integer_overflow": "整数溢出", "use_after_free": "释放后使用", "session_fixation": "会话固定",
    "sensitive_data_exposure": "敏感信息泄露", "weak_randomness": "弱随机数",
    "postmessage_origin": "postMessage来源校验缺失", "insecure_tls": "不安全TLS配置",
    "business_logic": "业务逻辑漏洞", "race_condition": "竞态条件", "redos": "正则表达式拒绝服务",
}


def _record(vuln_type: str, query: dict[str, str] | None = None) -> VulnRecord:
    sample = json.loads(SAMPLE.read_text(encoding="utf-8"))
    sample.update({"vuln_type": vuln_type, "cwe": "CWE-000", "vuln_id": "VULN-2026-9001"})
    if query is not None:
        sample["poc"]["query"] = query
    return VulnRecord.model_validate(sample)


def test_newly_mapped_types_have_strategy_lists_and_rasp_hooks():
    mapped = set(VULN_STRATEGY_MAP) - {"default"}
    assert len(mapped) == 32
    assert set(NEW_STRATEGIES) <= mapped
    for vuln_type, strategies in NEW_STRATEGIES.items():
        assert VULN_STRATEGY_MAP[vuln_type] == strategies
        assert set(strategies) <= set(STRATEGY_TYPES)
        assert RASP_HOOK_MAP[vuln_type] == NEW_HOOKS[vuln_type]
    assert "default" in VULN_STRATEGY_MAP


def test_cwe_mapping_reaches_new_types_and_keeps_buffer_overflow_unmapped():
    for cwe, vuln_type in NEW_CWES.items():
        number = int(cwe.removeprefix("CWE-"))
        assert CWE_TYPES[number] == vuln_type
        assert defect_type({"cweId": cwe}) == vuln_type
    for still_unmapped in ("CWE-125", "CWE-787", "CWE-457", "CWE-119"):
        with pytest.raises(TaskFailure) as error:
            defect_type({"cweId": still_unmapped})
        assert "UNSUPPORTED_DEFECT_TYPE" in str(error.value)
    with pytest.raises(TaskFailure) as by_name:
        defect_type({"ruleName": "buffer_overflow"})
    assert "UNSUPPORTED_DEFECT_TYPE" in str(by_name.value)


def test_description_aliases_and_labels_cover_new_types(tmp_path):
    for alias, vuln_type in NEW_ALIASES.items():
        assert DESCRIPTION_ALIASES[alias] == vuln_type
        assert _description_vuln_type(f"app.py:3 {alias}") == vuln_type
    for vuln_type, label in NEW_LABELS.items():
        assert finding_labels.VULNERABILITY_NAMES[vuln_type] == label
        assert visual_report.VULNERABILITY_NAMES[vuln_type] == label
        assert finding_labels.finding_information(
            {"finding_id": "F-1", "finding": {"file": "a.py", "line": 1, "vuln_type": vuln_type}})["漏洞类型"] == label
    (tmp_path / "app.py").write_text("a = 1\nb = 2\nc = a + b\n", encoding="utf-8")
    locations = validate_description({"text": "app.py:3 整数溢出"}, tmp_path)
    assert locations == [{"file": "app.py", "line": 3, "end_line": 3, "vuln_type": "integer_overflow"}]
    assert finding_labels.severity_name("MEDIUM") == "中危"


def test_attack_patterns_and_generated_policies_for_new_types():
    for vuln_type in ("integer_overflow", "session_fixation", "sensitive_data_exposure", "insecure_tls", "redos"):
        assert ATTACK_PATTERNS[vuln_type]
    feature_driven = {
        ("integer_overflow", "2147483647"): {"block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
        ("redos", "(a+)+"): {"block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
        ("sensitive_data_exposure", "password=x"): {"block_ip", "block_uri", "rasp_hook", "rate_limit"},
        ("insecure_tls", "verify=false"): {"block_ip", "block_uri", "rasp_hook", "rate_limit"},
        ("session_fixation", "JSESSIONID=abc"): {"block_ip", "block_uri", "rasp_hook", "rate_limit"},
    }
    for (vuln_type, value), expected in feature_driven.items():
        policy = generate_policy(_record(vuln_type, {"q": value}))
        assert {rule.type for rule in policy.rules} == expected
        assert validate_policy(policy).integrity_passed is True
    for vuln_type in NEW_STRATEGIES:
        policy = generate_policy(_record(vuln_type))
        assert len(policy.rules) >= 3, vuln_type
        assert {"block_ip", "block_uri", "rate_limit"} <= {rule.type for rule in policy.rules}
        assert validate_policy(policy).integrity_passed is True
        assert validate_policy(policy).conflict_free is True


def test_redos_attack_pattern_rejects_simple_quantifier():
    assert not any(re.search(pat, "a+1") for pat in ATTACK_PATTERNS["redos"])


PYTHON_NEW = (
    "import os, random\n"
    "def make_reset_token():\n"
    "    return random.randint(100000, 999999)\n"
    "def save_report(path):\n"
    "    if os.path.exists(path):\n"
    '        open(path, "w").close()\n'
    "def safe_token():\n"
    "    return secrets.token_hex(16)\n"
)
JS_NEW = (
    "function showLogin(password) {\n"
    '    console.log("login", password);\n'
    "}\n"
    "function logOk(req) {\n"
    '    console.log("login ok", req.sessionId);\n'
    "}\n"
    'app.get("/search", (req, res) => {\n'
    "    const re = new RegExp(req.query.q);\n"
    '    res.json(re.test("x"));\n'
    "});\n"
    'const fixed = new RegExp("^[a-z]+$");\n'
)
JAVA_NEW = (
    "class AuthController {\n"
    "    public String createToken() {\n"
    "        return String.valueOf(new java.util.Random().nextInt(100000));\n"
    "    }\n"
    "    void handle(HttpServletRequest request) {\n"
    '        log.info("login password=" + password);\n'
    '        String re = request.getParameter("re");\n'
    '        Pattern.compile(request.getParameter("re"));\n'
    '        log.info("login ok");\n'
    "    }\n"
    "}\n"
)
GO_NEW = (
    "package main\n"
    "func login(password string) {\n"
    '    log.Printf("login failed: %s", password)\n'
    '    log.Printf("login ok")\n'
    "}\n"
)
PHP_NEW = (
    "<?php\n"
    "function login($password) {\n"
    '    error_log("login failed for " . $password);\n'
    '    error_log("login ok");\n'
    "}\n"
)


def test_category_semantics_detect_new_types_across_languages():
    sources = {
        "auth.py": PYTHON_NEW,
        "app.js": JS_NEW,
        "AuthController.java": JAVA_NEW,
        "main.go": GO_NEW,
        "auth.php": PHP_NEW,
    }
    found = find_category_findings(sources, time.monotonic() + 5)
    hits = sorted((item["file"], item["line"], item["vuln_type"]) for item in found)
    assert hits == [
        ("AuthController.java", 3, "weak_randomness"),
        ("AuthController.java", 6, "sensitive_data_exposure"),
        ("AuthController.java", 8, "redos"),
        ("app.js", 2, "sensitive_data_exposure"),
        ("app.js", 8, "redos"),
        ("auth.php", 3, "sensitive_data_exposure"),
        ("auth.py", 3, "weak_randomness"),
        ("auth.py", 6, "race_condition"),
        ("main.go", 3, "sensitive_data_exposure"),
    ]
    for item in found:
        assert item["cwe"] == {"weak_randomness": "CWE-338", "sensitive_data_exposure": "CWE-532",
                               "redos": "CWE-1333", "race_condition": "CWE-367"}[item["vuln_type"]]
        assert item["confidence"] == "medium" and item["status"] == "candidate"


def test_category_semantics_ignore_safe_counterparts():
    sources = {
        "safe.py": (
            "import os\n"
            "def make_plain_token():\n"
            "    return secrets.token_hex(16)\n"
            "def read_report(path):\n"
            "    with open(path) as handle:\n"
            "        return handle.read()\n"
        ),
        "safe.js": (
            'console.log("password field validated");\n'
            'const fixed = new RegExp("^[a-z]+$");\n'
        ),
        "SafeController.java": (
            "class SafeController {\n"
            "    public String createToken() {\n"
            "        return String.valueOf(ThreadLocalRandom.current().nextInt());\n"
            "    }\n"
            "    void handle(HttpServletRequest request) {\n"
            '        Pattern.compile("[a-z]+");\n'
            '        log.info("token checked");\n'
            "    }\n"
            "}\n"
        ),
        "safe.go": 'package main\nfunc ok() { log.Printf("token ok") }\n',
        "safe.php": '<?php\nerror_log("token ok");\n',
    }
    found = find_category_findings(sources, time.monotonic() + 5)
    assert found == []


def test_buffer_overflow_description_alias_stays_unmapped(tmp_path):
    assert DESCRIPTION_ALIASES["缓冲区溢出"] == "buffer_overflow"
    assert DESCRIPTION_ALIASES["buffer_overflow"] == "buffer_overflow"
    assert _description_vuln_type("devname.c:2 缓冲区溢出") == "buffer_overflow"
    assert "buffer_overflow" not in VULN_STRATEGY_MAP
    (tmp_path / "devname.c").write_text("char name[32];\nstrcpy(name, input);\n", encoding="utf-8")
    locations = validate_description({"text": "devname.c:2 缓冲区溢出"}, tmp_path)
    assert locations == [{"file": "devname.c", "line": 2, "end_line": 2, "vuln_type": "buffer_overflow"}]


def test_uninitialized_memory_description_alias_stays_unmapped(tmp_path):
    assert DESCRIPTION_ALIASES["未初始化内存"] == "uninitialized_memory"
    assert DESCRIPTION_ALIASES["uninitialized_memory"] == "uninitialized_memory"
    assert _description_vuln_type("pin_check.c:3 未初始化内存") == "uninitialized_memory"
    assert "uninitialized_memory" not in VULN_STRATEGY_MAP
    (tmp_path / "pin_check.c").write_text("int f(void) {\n    int v;\n    return v;\n}\n", encoding="utf-8")
    locations = validate_description({"text": "pin_check.c:3 未初始化内存"}, tmp_path)
    assert locations == [{"file": "pin_check.c", "line": 3, "end_line": 3, "vuln_type": "uninitialized_memory"}]
