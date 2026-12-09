from dataclasses import dataclass

from auditor.graph import Collection
from auditor.registry import Domain


@dataclass(frozen=True)
class Control:
    domain: Domain
    field: str
    expected: str | bool
    explanation: str
    remediation: str
    impact: str
    reference: str


CONTROLS = {
    "CA-STATE@1": Control(
        Domain.CONDITIONAL_ACCESS,
        "state",
        "enabled",
        "Checks whether the selected Conditional Access policy is configured as enabled.",
        "Review assignments, exclusions and sign-in results before enabling the policy.",
        "Enabling a policy can block sign-ins, including administrator access.",
        "https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only",
    ),
    "INTUNE-PASSWORD@1": Control(
        Domain.DEVICE_COMPLIANCE,
        "passwordRequired",
        True,
        "Checks whether the selected compliance policy explicitly requires a password.",
        "Review the platform and baseline, then configure password requirements where applicable.",
        "Enforcement can mark devices noncompliant and restrict access.",
        "https://learn.microsoft.com/en-us/intune/intune-service/protect/device-compliance-get-started",
    ),
}


def assess(control_id, evidence: Collection, object_id):
    control = CONTROLS[control_id]
    item = (
        evidence.evidence[0]
        if evidence.status == "complete" and evidence.evidence
        else None
    )
    value = item.configured.get(control.field) if item else None
    status = (
        "not_assessed"
        if value is None
        else ("pass" if value == control.expected else "fail")
    )
    return {
        "control_id": control_id,
        "domain": control.domain,
        "severity": "medium",
        "status": status,
        "confidence": "high" if value is not None else "none",
        "affected_scope": str(object_id),
        "evidence": evidence.model_dump(mode="json"),
        "assessment_scope": "configured_property",
        "business_impact": "A missing configured control can reduce protection for its intended scope.",
        "explanation": control.explanation,
        "remediation": control.remediation,
        "remediation_impact": control.impact,
        "references": [control.reference],
        "benchmark_mappings": [],
        "approved_exception": None,
    }
