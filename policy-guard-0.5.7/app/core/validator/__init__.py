from app.core.validator.conflict import check_conflicts
from app.core.validator.integrity import check_integrity
from app.models.policy import Policy, PolicyRule
from app.models.report import ValidationReport
from app.models.vuln import VulnRecord


def validate_policy(
    policy: Policy,
    vuln: VulnRecord | None = None,
    existing_rules: list[PolicyRule] | None = None,
) -> ValidationReport:
    integrity_issues = check_integrity(policy, vuln)
    conflict_issues = check_conflicts(policy, existing_rules)
    has_errors = any(i.severity == "error" for i in integrity_issues)
    return ValidationReport(
        policy_id=policy.policy_id,
        integrity_passed=not has_errors,
        conflict_free=not conflict_issues,
        integrity_issues=integrity_issues,
        conflict_issues=conflict_issues,
    )
