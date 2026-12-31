"""Independent acceptance regressions for generated protection suggestions."""

import json
import re
from pathlib import Path

from app.core.generator import generate_policy
from app.core.registry import VULN_STRATEGY_MAP
from app.core.validator import validate_policy
from app.models.policy import Condition, Policy, PolicyRule
from app.models.vuln import VulnRecord
from app.renderers.apisix import render as render_apisix
from app.renderers.modsecurity import render as render_modsecurity

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "vulns"
LAB_INPUTS = Path(__file__).resolve().parents[1] / "lab" / "policy-inputs"


def _vuln(name: str) -> VulnRecord:
    return VulnRecord(**json.loads((SAMPLES / name).read_text(encoding="utf-8")))


def _lab_vuln(cve: str) -> VulnRecord:
    return VulnRecord(**json.loads((LAB_INPUTS / f"{cve}.json").read_text(encoding="utf-8")))


def test_json_body_containing_equals_remains_a_body_condition():
    policy = generate_policy(_vuln("acceptance_030_xss_json_event_handler.json"))
    assert {c.field for r in policy.rules if r.type == "param_validate" for c in r.conditions} == {"body"}


def test_xml_declaration_containing_equals_remains_a_body_condition():
    policy = generate_policy(_vuln("acceptance_030_xxe_xml_declaration.json"))
    assert {c.field for r in policy.rules if r.type == "param_validate" for c in r.conditions} == {"body"}


def test_identical_repeated_conditions_are_equivalent():
    condition = Condition(field="uri", op="eq", value="/private")
    first = PolicyRule(rule_id="a", type="block_uri", conditions=[condition, condition])
    second = PolicyRule(rule_id="b", type="block_uri", conditions=[condition])
    report = validate_policy(Policy(policy_id="P", vuln_id="V", vuln_type="test", rules=[first, second]))
    assert [(i.rule_a, i.rule_b, i.code) for i in report.conflict_issues] == [("a", "b", "REDUNDANT")]


def test_invalid_regex_with_vulnerability_returns_report_instead_of_crashing():
    vuln = _vuln("sql_injection_query.json")
    policy = Policy(policy_id="P-invalid", vuln_id=vuln.vuln_id,
                    vuln_type=vuln.vuln_type,
                    rules=[PolicyRule(rule_id="r1", type="block_uri",
                                      conditions=[Condition(field="uri", op="regex", value="(")])])
    report = validate_policy(policy, vuln)
    assert not report.integrity_passed
    assert any(issue.code == "SYNTAX_ERROR" for issue in report.integrity_issues)


def test_unknown_rule_type_is_rejected_by_validator():
    policy = Policy(policy_id="P-type", vuln_id="V", vuln_type="xss", rules=[
        PolicyRule(rule_id="r1", type="xss_param_sanitize",
                   conditions=[Condition(field="uri", op="regex", value="^/api/user$")]),
    ])
    report = validate_policy(policy)
    assert not report.integrity_passed
    assert [(i.rule_id, i.code) for i in report.integrity_issues] == [("r1", "SYNTAX_ERROR")]
    assert "xss_param_sanitize" in report.integrity_issues[0].message


def test_empty_condition_value_does_not_crash_coverage_check():
    vuln = _vuln("sql_injection_query.json")
    policy = Policy(
        policy_id="P-empty-value", vuln_id=vuln.vuln_id, vuln_type=vuln.vuln_type,
        target_path_pattern=r".*",
        rules=[PolicyRule(rule_id="r1", type="block_uri", conditions=[
            Condition(field="uri", op="regex", value=None),
            Condition(field="method", op="eq", value="GET"),
        ])],
    )
    report = validate_policy(policy, vuln)
    assert not report.integrity_passed
    assert any(issue.code == "MISSING_FIELD" for issue in report.integrity_issues)


def test_cidr_condition_with_missing_value_does_not_crash_conflict_check():
    a = PolicyRule(rule_id="a", type="block_ip", action="deny",
                   conditions=[Condition(field="ip", op="cidr", value=None)])
    b = PolicyRule(rule_id="b", type="block_ip", action="allow",
                   conditions=[Condition(field="ip", op="cidr", value="10.0.0.0/8")])
    policy = Policy(policy_id="P-cidr-none", vuln_id="V", vuln_type="x", rules=[a, b])
    report = validate_policy(policy)
    assert not report.integrity_passed
    assert isinstance(report.conflict_issues, list)


def test_waf_ids_do_not_collide_between_two_generated_policies():
    first = render_modsecurity(generate_policy(_vuln("sql_injection_query.json")))
    second = render_modsecurity(generate_policy(_vuln("sql_injection_body.json")))
    first_ids = set(re.findall(r"\bid:(\d+)\b", first))
    second_ids = set(re.findall(r"\bid:(\d+)\b", second))
    assert first_ids and second_ids
    assert first_ids.isdisjoint(second_ids)


def test_clickjacking_response_rule_sets_frame_protection_without_blocking_page():
    policy = generate_policy(_vuln("clickjacking.json"))
    assert "block_uri" not in {rule.type for rule in policy.rules}
    rendered = render_apisix(policy)
    headers = rendered["plugins"]["response-rewrite"]["headers"]["set"]
    assert headers["Content-Security-Policy"] == "frame-ancestors 'none'"
    assert headers["X-Frame-Options"] == "DENY"
    assert rendered["route"]["uri"] == policy.target_path


def test_xss_response_is_replaced_as_plain_text_when_isolated():
    rendered = render_apisix(generate_policy(_vuln("xss_stored.json")))
    rewrite = rendered["plugins"]["response-rewrite"]
    assert rewrite["status_code"] == 503
    assert rewrite["headers"]["set"]["Content-Type"].startswith("text/plain")
    assert "<" not in rewrite["body"]


def test_uri_prefix_does_not_claim_unrelated_sibling_path():
    a = PolicyRule(rule_id="api", type="block_uri", action="deny",
                   conditions=[Condition(field="uri", op="regex", value=r"^/api(/.*)?$")])
    b = PolicyRule(rule_id="api2", type="block_uri", action="allow",
                   conditions=[Condition(field="uri", op="regex", value=r"^/api2$")])
    policy = Policy(policy_id="P-path", vuln_id="V", vuln_type="x", rules=[a, b])
    assert validate_policy(policy).conflict_free


def test_header_field_names_are_compared_case_insensitively_for_conflicts():
    a = PolicyRule(rule_id="deny", type="header_validate", action="deny",
                   conditions=[Condition(field="header:Authorization", op="exists")])
    b = PolicyRule(rule_id="allow", type="header_validate", action="allow",
                   conditions=[Condition(field="header:authorization", op="exists")])
    policy = Policy(policy_id="P-header", vuln_id="V", vuln_type="x", rules=[a, b])
    assert any(issue.code == "CONTRADICT" for issue in validate_policy(policy).conflict_issues)


def test_frozen_vulnerability_types_have_explicit_or_declared_default_mapping():
    sample_types = {_vuln(path.name).vuln_type for path in SAMPLES.glob("*.json")}
    mapped_types = set(VULN_STRATEGY_MAP) - {"default"}
    assert len(sample_types) == 28
    assert sample_types <= mapped_types
    assert "default" in VULN_STRATEGY_MAP


def test_security_category_expansion_has_fifteen_balanced_categories():
    catalog = json.loads((SAMPLES.parent / "security-categories.json").read_text(encoding="utf-8"))
    manifest = json.loads((SAMPLES.parent / "scanning_cases" / "manifest.json").read_text(encoding="utf-8"))
    category_ids = {category["id"] for category in catalog["categories"]}
    expanded = [case for case in manifest["cases"] if case.get("security_category")]
    assert len(category_ids) == 15
    assert len(expanded) == 86
    assert {case["security_category"] for case in expanded} == category_ids
    original_categories = {"injection_dynamic_execution", "filesystem_path_file"}
    for category_id in category_ids:
        cases = [case for case in expanded if case["security_category"] == category_id]
        assert len(cases) == (4 if category_id in original_categories else 6)
        assert {case["expected_positive"] for case in cases} == {False, True}
        assert sum(case["expected_positive"] for case in cases) == len(cases) // 2
        for split in ("security_category_expansion_2026_11_02", "security_category_semantics_validation_2026_11_02"):
            multi = [case for case in cases if case.get("evaluation_split") == split and case["expected_positive"]]
            expected_multi = int(split == "security_category_expansion_2026_11_02" or category_id not in original_categories)
            assert len(multi) == expected_multi
            assert all(len(case["expected_findings"]) > 1 for case in multi)


def test_apache_lab_keeps_exact_traversal_uri_protection():
    vuln = _lab_vuln("CVE-2021-41773")
    policy = generate_policy(vuln)
    uri_rules = [rule for rule in policy.rules if rule.type == "block_uri"]
    assert len(uri_rules) == 1
    assert "policy\\-guard\\-canary\\.txt" in uri_rules[0].conditions[0].value
    assert "REQUEST_URI" in render_modsecurity(policy)
    assert validate_policy(policy, vuln).integrity_passed


def test_joomla_lab_blocks_vulnerable_endpoint_instead_of_missing_referer():
    vuln = _lab_vuln("CVE-2023-23752")
    policy = generate_policy(vuln)
    uri_rules = [rule for rule in policy.rules if rule.type == "block_uri"]
    assert len(uri_rules) == 1
    assert uri_rules[0].conditions[0].value == r"^/api/index\.php/v1/config/application(/.*)?$"
    assert not any(rule.type == "header_validate" for rule in policy.rules)
    rendered = render_modsecurity(policy)
    assert "REQUEST_URI" in rendered
    assert r"(?:\?.*)?$" in rendered
    assert "REQUEST_HEADERS:referer" not in rendered.lower()
    assert validate_policy(policy, vuln).integrity_passed


def test_log4shell_lab_blocks_jndi_parameter_without_root_deny_or_command_hook():
    vuln = _lab_vuln("CVE-2021-44228")
    policy = generate_policy(vuln)
    assert not any(rule.type == "block_uri" for rule in policy.rules)
    assert not any(rule.type == "rasp_hook" for rule in policy.rules)
    parameter_rules = [rule for rule in policy.rules if rule.type == "param_validate"]
    assert len(parameter_rules) == 1
    condition = parameter_rules[0].conditions[0]
    assert condition.field == "param:input"
    assert re.search(condition.value, "${jndi:ldap://log4shell-listener:1389/PolicyGuardProbe}")
    assert not re.search(condition.value, "ordinary input")
    rendered = render_modsecurity(policy)
    assert "SecRule ARGS:input" in rendered
    assert 'REQUEST_URI "@rx ^/(/.*)?$"' not in rendered
    assert validate_policy(policy, vuln).integrity_passed


def test_apisix_uri_blocker_pattern_blocks_query_string_requests():
    policy = Policy(
        policy_id="P-apisix-query", vuln_id="V-apisix-query", vuln_type="rce",
        target_host="demo.internal", target_path="/search", target_method="GET",
        target_path_pattern="^/search$",
        rules=[PolicyRule(
            rule_id="R-apisix-block", type="block_uri", action="deny",
            conditions=[Condition(field="uri", op="regex", value="^/search$")],
            products=["waf", "api_gateway"])])
    rendered = render_apisix(policy)
    block_rules = rendered["plugins"]["uri-blocker"]["block_rules"]
    assert block_rules == [r"^/search(?:\?.*)?$"]
    assert re.search(block_rules[0], "/search?q=%27%20OR%20%271%27%3D%271")
    assert re.search(block_rules[0], "/search")
    assert not re.search(block_rules[0], "/health")


def test_modsecurity_rule_strings_stay_loadable_for_quote_escaping_regexes():
    policy = generate_policy(_vuln("sql_injection_query.json"))
    rendered = render_modsecurity(policy)
    line = next(line for line in rendered.splitlines() if line.startswith("SecRule ARGS:id "))
    assert '\\\\"' not in line
    pattern = re.match(r'^SecRule ARGS:id "@rx (.*)" "t:none"$', line).group(1)
    decoded = pattern.replace('\\"', '"')
    assert re.search(decoded, "1' OR 1=1 --")
    assert not re.search(decoded, "apple")
