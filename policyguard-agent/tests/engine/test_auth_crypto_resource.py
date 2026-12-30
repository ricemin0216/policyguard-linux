"""2026-12-30 expansion: explicit mappings and category semantics for weak auth, weak crypto, resource exhaustion."""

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
from policyguard_engine.scanning.category_analysis import CWES, find_category_findings

SAMPLE = Path(__file__).resolve().parent / "data" / "samples" / "vulns" / "sql_injection_query.json"

NEW_STRATEGIES = {
    "weak_authentication": ["block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"],
    "weak_crypto": ["block_ip", "block_uri", "rasp_hook", "rate_limit"],
    "resource_exhaustion": ["block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"],
}
NEW_HOOKS = {
    "weak_authentication": "weak_authentication",
    "weak_crypto": "weak_crypto",
    "resource_exhaustion": "resource_exhaustion",
}
NEW_CWES = {
    "CWE-287": "weak_authentication", "CWE-306": "weak_authentication", "CWE-307": "weak_authentication",
    "CWE-290": "weak_authentication", "CWE-288": "weak_authentication", "CWE-305": "weak_authentication",
    "CWE-300": "weak_authentication", "CWE-303": "weak_authentication", "CWE-304": "weak_authentication",
    "CWE-620": "weak_authentication", "CWE-640": "weak_authentication", "CWE-521": "weak_authentication",
    "CWE-798": "weak_authentication", "CWE-613": "weak_authentication", "CWE-294": "weak_authentication",
    "CWE-350": "weak_authentication", "CWE-1390": "weak_authentication", "CWE-1391": "weak_authentication",
    "CWE-327": "weak_crypto", "CWE-326": "weak_crypto", "CWE-325": "weak_crypto", "CWE-328": "weak_crypto",
    "CWE-310": "weak_crypto", "CWE-347": "weak_crypto", "CWE-354": "weak_crypto", "CWE-345": "weak_crypto",
    "CWE-916": "weak_crypto", "CWE-759": "weak_crypto", "CWE-322": "weak_crypto", "CWE-320": "weak_crypto",
    "CWE-321": "weak_crypto", "CWE-331": "weak_randomness", "CWE-335": "weak_randomness",
    "CWE-400": "resource_exhaustion", "CWE-770": "resource_exhaustion", "CWE-835": "resource_exhaustion",
    "CWE-834": "resource_exhaustion", "CWE-401": "resource_exhaustion", "CWE-404": "resource_exhaustion",
    "CWE-409": "resource_exhaustion", "CWE-248": "resource_exhaustion", "CWE-252": "resource_exhaustion",
    "CWE-754": "resource_exhaustion", "CWE-755": "resource_exhaustion", "CWE-674": "resource_exhaustion",
    "CWE-703": "resource_exhaustion", "CWE-772": "resource_exhaustion", "CWE-789": "resource_exhaustion",
    "CWE-402": "resource_exhaustion", "CWE-1050": "resource_exhaustion",
    "CWE-200": "sensitive_data_exposure", "CWE-522": "sensitive_data_exposure",
    "CWE-863": "unauthorized_access", "CWE-285": "unauthorized_access",
    "CWE-23": "path_traversal", "CWE-73": "path_traversal",
    "CWE-189": "integer_overflow", "CWE-681": "integer_overflow",
    "CWE-670": "business_logic", "CWE-361": "race_condition",
}
NEW_ALIASES = {
    "弱认证": "weak_authentication", "认证绕过": "weak_authentication", "弱口令": "weak_authentication",
    "硬编码凭据": "weak_authentication", "身份认证缺失": "weak_authentication",
    "弱认证与会话校验": "weak_authentication", "weak_authentication": "weak_authentication",
    "弱加密": "weak_crypto", "弱哈希": "weak_crypto", "弱密码学算法": "weak_crypto",
    "弱加密算法": "weak_crypto", "weak_crypto": "weak_crypto",
    "资源耗尽": "resource_exhaustion", "资源耗尽与异常恢复": "resource_exhaustion",
    "无限循环": "resource_exhaustion", "resource_exhaustion": "resource_exhaustion",
}
NEW_LABELS = {
    "weak_authentication": "弱认证与会话校验", "weak_crypto": "弱密码学算法",
    "resource_exhaustion": "资源耗尽与异常恢复",
}
NEW_CATEGORY_CWES = {
    "weak_authentication": "CWE-287", "weak_crypto": "CWE-327", "resource_exhaustion": "CWE-400",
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


def test_cwe_mapping_reaches_new_types_and_keeps_memory_safety_unmapped():
    for cwe, vuln_type in NEW_CWES.items():
        number = int(cwe.removeprefix("CWE-"))
        assert CWE_TYPES[number] == vuln_type
        assert defect_type({"cweId": cwe}) == vuln_type
    for still_unmapped in ("CWE-125", "CWE-787", "CWE-457", "CWE-119", "CWE-444", "CWE-843"):
        with pytest.raises(TaskFailure) as error:
            defect_type({"cweId": still_unmapped})
        assert "UNSUPPORTED_DEFECT_TYPE" in str(error.value)
    with pytest.raises(TaskFailure) as by_name:
        defect_type({"ruleName": "buffer_overflow"})
    assert "UNSUPPORTED_DEFECT_TYPE" in str(by_name.value)
    assert defect_type({"ruleName": "弱认证与会话校验"}) == "weak_authentication"
    assert defect_type({"ruleName": "弱密码学算法"}) == "weak_crypto"
    assert defect_type({"ruleName": "资源耗尽与异常恢复"}) == "resource_exhaustion"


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
    locations = validate_description({"text": "app.py:2 弱认证\napp.py:3 弱加密\napp.py:1 资源耗尽"}, tmp_path)
    assert locations == [
        {"file": "app.py", "line": 2, "end_line": 2, "vuln_type": "weak_authentication"},
        {"file": "app.py", "line": 3, "end_line": 3, "vuln_type": "weak_crypto"},
        {"file": "app.py", "line": 1, "end_line": 1, "vuln_type": "resource_exhaustion"},
    ]


def test_attack_patterns_match_weak_and_resource_payloads_only():
    hits = {
        "weak_authentication": ["password=admin", "username=admin", "default credentials"],
        "weak_crypto": ["md5(password)", "sha1(data)", "des"],
        "resource_exhaustion": ["sleep(9999)", "while(true)", "zip bomb"],
    }
    misses = {
        "weak_authentication": ["password=Str0ng!Pass", "user=alice"],
        "weak_crypto": ["sha256(password)", "aes256"],
        "resource_exhaustion": ["sleep(10)", "while(false)", "range(10)"],
    }
    for vuln_type, positives in hits.items():
        assert ATTACK_PATTERNS[vuln_type]
        for value in positives:
            assert any(re.search(pat, value) for pat in ATTACK_PATTERNS[vuln_type]), (vuln_type, value)
        for value in misses[vuln_type]:
            assert not any(re.search(pat, value) for pat in ATTACK_PATTERNS[vuln_type]), (vuln_type, value)


def test_generated_policies_for_new_types():
    feature_driven = {
        ("weak_authentication", "password=admin"): {"block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
        ("weak_crypto", "md5(password)"): {"block_ip", "block_uri", "rasp_hook", "rate_limit"},
        ("resource_exhaustion", "sleep(9999)"): {"block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
    }
    for (vuln_type, value), expected in feature_driven.items():
        policy = generate_policy(_record(vuln_type, {"q": value}))
        assert {rule.type for rule in policy.rules} == expected
        hook = next(rule for rule in policy.rules if rule.type == "rasp_hook")
        assert NEW_HOOKS[vuln_type] in hook.note
        if "param_validate" in expected:
            param = next(rule for rule in policy.rules if rule.type == "param_validate")
            assert param.conditions[0].field == "param:q"
        assert validate_policy(policy).integrity_passed is True
        assert validate_policy(policy).conflict_free is True
    for vuln_type in NEW_STRATEGIES:
        policy = generate_policy(_record(vuln_type))
        assert len(policy.rules) >= 3, vuln_type
        assert {"block_ip", "block_uri", "rate_limit"} <= {rule.type for rule in policy.rules}
        assert validate_policy(policy).integrity_passed is True
        assert validate_policy(policy).conflict_free is True


PYTHON_NEW = (
    "import hashlib\n"
    "import hmac\n"
    "def check_login(password):\n"
    '    if password == "admin123":\n'
    "        return True\n"
    "    return False\n"
    "def digest(data):\n"
    "    return hashlib.md5(data).hexdigest()\n"
    "def wait_forever():\n"
    "    while True:\n"
    "        pass\n"
    "def poll(request):\n"
    '    for i in range(int(request.args["n"])):\n'
    "        pass\n"
)
JS_NEW = (
    'const crypto = require("crypto");\n'
    "function check(password) {\n"
    '    return password === "admin123";\n'
    "}\n"
    "function weakHash(data) {\n"
    '    return crypto.createHash("md5").update(data).digest("hex");\n'
    "}\n"
    "function spin() {\n"
    "    while (true) {\n"
    "        work();\n"
    "    }\n"
    "}\n"
    "function drain(req) {\n"
    "    for (let i = 0; i < parseInt(req.query.n); i++) {\n"
    "        work();\n"
    "    }\n"
    "}\n"
)
JAVA_NEW = (
    "import java.security.MessageDigest;\n"
    "class AuthController {\n"
    "    boolean check(String password) {\n"
    '        return password.equals("admin123");\n'
    "    }\n"
    "    byte[] weak() throws Exception {\n"
    '        return MessageDigest.getInstance("MD5").digest(new byte[0]);\n'
    "    }\n"
    "    void spin() {\n"
    "        while (true) {\n"
    "            work();\n"
    "        }\n"
    "    }\n"
    "}\n"
)
GO_NEW = (
    "package main\n"
    'import "crypto/md5"\n'
    "func check(password string) bool {\n"
    '    return password == "admin123"\n'
    "}\n"
    "func weak(data []byte) [16]byte {\n"
    "    return md5.Sum(data)\n"
    "}\n"
    "func spin() {\n"
    "    for {\n"
    "        work()\n"
    "    }\n"
    "}\n"
)
PHP_NEW = (
    "<?php\n"
    "function check($password) {\n"
    '    return $password === "admin123";\n'
    "}\n"
    "function weak($data) {\n"
    "    return md5($data);\n"
    "}\n"
    "function spin() {\n"
    "    while (true) {\n"
    "        work();\n"
    "    }\n"
    "}\n"
)
C_NEW = (
    "#include <string.h>\n"
    "#include <openssl/md5.h>\n"
    "int check(const char *password, const char *stored) {\n"
    '    return strcmp(password, "admin123");\n'
    "}\n"
    "void weak(MD5_CTX *ctx) {\n"
    "    MD5_Init(ctx);\n"
    "}\n"
    "void spin(void) {\n"
    "    while (1) {\n"
    "        work();\n"
    "    }\n"
    "}\n"
)


def test_category_semantics_detect_weak_auth_crypto_and_resource_hogging():
    sources = {
        "auth.py": PYTHON_NEW,
        "app.js": JS_NEW,
        "AuthController.java": JAVA_NEW,
        "main.go": GO_NEW,
        "auth.php": PHP_NEW,
        "auth.c": C_NEW,
    }
    found = find_category_findings(sources, time.monotonic() + 5)
    hits = sorted((item["file"], item["line"], item["vuln_type"]) for item in found)
    assert hits == [
        ("AuthController.java", 4, "weak_authentication"),
        ("AuthController.java", 7, "weak_crypto"),
        ("AuthController.java", 10, "resource_exhaustion"),
        ("app.js", 3, "weak_authentication"),
        ("app.js", 6, "weak_crypto"),
        ("app.js", 9, "resource_exhaustion"),
        ("app.js", 14, "resource_exhaustion"),
        ("auth.c", 4, "weak_authentication"),
        ("auth.c", 7, "weak_crypto"),
        ("auth.c", 10, "resource_exhaustion"),
        ("auth.php", 3, "weak_authentication"),
        ("auth.php", 6, "weak_crypto"),
        ("auth.php", 9, "resource_exhaustion"),
        ("auth.py", 4, "weak_authentication"),
        ("auth.py", 8, "weak_crypto"),
        ("auth.py", 10, "resource_exhaustion"),
        ("auth.py", 13, "resource_exhaustion"),
        ("main.go", 4, "weak_authentication"),
        ("main.go", 7, "weak_crypto"),
        ("main.go", 10, "resource_exhaustion"),
    ]
    for item in found:
        assert item["cwe"] == NEW_CATEGORY_CWES[item["vuln_type"]]
        assert CWES[item["vuln_type"]] == NEW_CATEGORY_CWES[item["vuln_type"]]
        assert item["rule_id"] == f"policy-guard.{item['language']}.category.{item['vuln_type']}"
        assert item["confidence"] == "medium" and item["status"] == "candidate"


def test_category_semantics_ignore_safe_counterparts_for_new_types():
    sources = {
        "safe.py": (
            "import hashlib\n"
            "import hmac\n"
            "def check_login_safe(password, stored):\n"
            "    return hmac.compare_digest(password, stored)\n"
            "def digest_safe(data):\n"
            "    return hashlib.sha256(data).hexdigest()\n"
            "def bounded():\n"
            "    while True:\n"
            "        break\n"
            "def bounded_loop():\n"
            "    for i in range(10):\n"
            "        pass\n"
        ),
        "safe.js": (
            "function checkSafe(password, stored) {\n"
            "    return bcrypt.compareSync(password, stored);\n"
            "}\n"
            "function strongHash(data) {\n"
            '    return crypto.createHash("sha256").update(data).digest("hex");\n'
            "}\n"
            "function stop() {\n"
            "    while (true) {\n"
            "        break;\n"
            "    }\n"
            "}\n"
            "function bounded(req) {\n"
            "    for (let i = 0; i < 10; i++) {\n"
            "        work();\n"
            "    }\n"
            "}\n"
        ),
        "SafeAuth.java": (
            "import java.security.MessageDigest;\n"
            "class SafeAuth {\n"
            "    boolean check(String password, String stored) {\n"
            "        return constantTimeEquals(password, stored);\n"
            "    }\n"
            "    byte[] strong() throws Exception {\n"
            '        return MessageDigest.getInstance("SHA-256").digest(new byte[0]);\n'
            "    }\n"
            "    void stop() {\n"
            "        while (true) {\n"
            "            break;\n"
            "        }\n"
            "    }\n"
            "}\n"
        ),
        "safe.go": (
            "package main\n"
            'import "crypto/sha256"\n'
            "func checkSafe(password string, stored string) bool {\n"
            "    return subtle.ConstantTimeCompare([]byte(password), []byte(stored)) == 1\n"
            "}\n"
            "func strong(data []byte) [32]byte {\n"
            "    return sha256.Sum256(data)\n"
            "}\n"
            "func stop() {\n"
            "    for {\n"
            "        break\n"
            "    }\n"
            "}\n"
        ),
        "safe.php": (
            "<?php\n"
            "function checkSafe($password, $hash) {\n"
            "    return password_verify($password, $hash);\n"
            "}\n"
            "function strong($data) {\n"
            '    return hash("sha256", $data);\n'
            "}\n"
            "function stop() {\n"
            "    while (true) {\n"
            "        break;\n"
            "    }\n"
            "}\n"
        ),
        "safe.c": (
            "#include <string.h>\n"
            "#include <openssl/sha.h>\n"
            "int checkSafe(const char *password, const char *stored) {\n"
            "    return constant_time_compare(password, stored);\n"
            "}\n"
            "void strong(SHA256_CTX *ctx) {\n"
            "    SHA256_Init(ctx);\n"
            "}\n"
            "void stop(void) {\n"
            "    while (1) {\n"
            "        break;\n"
            "    }\n"
            "}\n"
        ),
    }
    found = find_category_findings(sources, time.monotonic() + 5)
    assert found == []
