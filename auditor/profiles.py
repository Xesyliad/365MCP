"""Versioned, explicitly approved scopes for workload audits."""

from typing import Annotated, Literal

from pydantic import Field

from auditor.registry import Domain

Workload = Literal[
    "entra", "intune", "defender", "secure_score", "sharepoint_onedrive", "licensing"
]
SELECTABLE_WORKLOADS = (
    "entra",
    "intune",
    "defender",
    "secure_score",
    "sharepoint_onedrive",
    "licensing",
)
WorkloadSelection = Annotated[
    list[Workload], Field(min_length=1, max_length=len(SELECTABLE_WORKLOADS))
]
AuditProfile = Literal[
    "entra",
    "intune",
    "defender",
    "secure_score",
    "comprehensive",
    "sharepoint_onedrive",
    "licensing",
]
BASELINE_WORKLOADS = ("entra", "intune", "defender", "secure_score")
WORKLOAD_ENTITLEMENTS = {
    "licensing": "Reads tenant commercial subscriptions and provider-reported service plans. Requires Graph licensing inventory access, independent of individual feature eligibility.",
    "entra": "Entra provisioning and applicable P1/P2 or Governance features for licensed collectors.",
    "intune": "An active Intune tenant and applicable service entitlement.",
    "defender": "Onboarded Defender services and applicable Defender for Endpoint and Vulnerability Management entitlement.",
    "secure_score": "Participating provisioned Microsoft security services.",
    "sharepoint_onedrive": "Provisioned SharePoint Online and applicable SharePoint/OneDrive subscription. Endpoint access does not verify user licensing or effective enforcement.",
}

ROOTS = {
    "licensing": (Domain.SERVICE_ENTITLEMENTS,),
    "sharepoint_onedrive": (Domain.SHAREPOINT_SETTINGS,),
    "entra": (
        Domain.SECURITY_DEFAULTS,
        Domain.CONDITIONAL_ACCESS,
        Domain.AUTH_METHODS,
        Domain.NAMED_LOCATIONS,
        Domain.AUTH_STRENGTHS,
        Domain.AUTH_CONTEXTS,
        Domain.AUTH_CONFIGS,
        Domain.AUTH_REGISTRATION,
        Domain.CROSS_TENANT,
        Domain.CROSS_TENANT_PARTNERS,
        Domain.ADMIN_CONSENT,
        Domain.DELEGATED_GRANTS,
        Domain.CONSENT_POLICIES,
        Domain.ACTIVE_SCHEDULES,
        Domain.ELIGIBLE_SCHEDULES,
        Domain.ROLE_POLICIES,
        Domain.ROLE_POLICY_ASSIGNMENTS,
        Domain.AUTHORIZATION,
        Domain.ROLE_DEFINITIONS,
        Domain.ROLE_ASSIGNMENTS,
        Domain.SERVICE_PRINCIPALS,
        Domain.APPLICATIONS,
        Domain.ENTRA_DEVICES,
    ),
    "intune": (
        Domain.CATALOG_POLICIES,
        Domain.DEVICE_CONFIGURATION,
        Domain.DEVICE_COMPLIANCE,
        Domain.ASSIGNMENT_FILTERS,
        Domain.MANAGED_DEVICES,
    ),
    "defender": (
        Domain.ENDPOINT_MACHINES,
        Domain.ANTIVIRUS_HEALTH,
        Domain.DEVICE_VULNERABILITIES,
        Domain.RECOMMENDATIONS,
        Domain.INCIDENTS,
        Domain.ALERTS,
    ),
    "secure_score": (Domain.SECURE_SCORES, Domain.SECURE_SCORE_PROFILES),
}

# Source property None uses the object's ID; the last field selects the parent ID position.
DEPENDENCIES = {
    Domain.CATALOG_POLICIES: (
        (Domain.CATALOG_SETTINGS, None, True),
        (Domain.CATALOG_ASSIGNMENTS, None, True),
    ),
    Domain.CATALOG_SETTINGS: (
        (Domain.CATALOG_DEFINITION, "settingDefinitionId", False),
    ),
    Domain.DEVICE_CONFIGURATION: (
        (Domain.CONFIG_ASSIGNMENTS, None, True),
        (Domain.CONFIG_SETTING_STATUS, None, True),
    ),
    Domain.DEVICE_COMPLIANCE: (
        (Domain.COMPLIANCE_ASSIGNMENTS, None, True),
        (Domain.COMPLIANCE_SETTING_STATUS, None, True),
    ),
    Domain.DEVICE_VULNERABILITIES: ((Domain.VULNERABILITY_DETAIL, "cveId", False),),
    Domain.CONDITIONAL_ACCESS: (
        (Domain.USERS, None, False),
        (Domain.GROUPS, None, False),
        (Domain.RESOURCE_BY_APP, None, False),
        (Domain.RESOURCE_PRINCIPAL, None, False),
    ),
    Domain.GROUPS: (
        (Domain.GROUP_MEMBERS, None, True),
        (Domain.PRIVILEGED_GROUP_ACTIVE, None, True),
        (Domain.PRIVILEGED_GROUP_ELIGIBLE, None, True),
    ),
    Domain.AUTH_REGISTRATION: ((Domain.LEGACY_MFA, None, False),),
    Domain.APPLICATIONS: (
        (Domain.APPLICATION_OWNERS, None, True),
        (Domain.FEDERATED_CREDENTIALS, None, True),
    ),
    Domain.SERVICE_PRINCIPALS: (
        (Domain.PRINCIPAL_OWNERS, None, True),
        (Domain.APP_ROLE_GRANTS, None, True),
    ),
    Domain.CONSENT_POLICIES: (
        (Domain.CONSENT_INCLUDES, None, True),
        (Domain.CONSENT_EXCLUDES, None, True),
    ),
    Domain.ROLE_POLICIES: ((Domain.ROLE_POLICY_RULES, None, True),),
    Domain.APP_ROLE_GRANTS: ((Domain.RESOURCE_PRINCIPAL, "resourceId", False),),
    Domain.DELEGATED_GRANTS: (
        (Domain.RESOURCE_PRINCIPAL, "resourceId", False),
        (Domain.RESOURCE_PRINCIPAL, "clientId", False),
    ),
}


def selected_workloads(profile=None, workloads=None):
    if (profile is None) == (workloads is None):
        raise ValueError("Provide either an audit profile or selected workloads")
    if workloads is not None:
        if not isinstance(workloads, list) or not 1 <= len(workloads) <= len(ROOTS):
            raise ValueError("Invalid workload selection")
        if any(
            not isinstance(workload, str) or workload not in ROOTS
            for workload in workloads
        ):
            raise ValueError("Unsupported workload")
        return tuple(sorted(set(workloads)))
    if profile == "comprehensive":
        return BASELINE_WORKLOADS
    if not isinstance(profile, str) or profile not in ROOTS:
        raise ValueError("Unsupported audit profile")
    return (profile,)


def roots(profile: AuditProfile | None, workloads=None) -> tuple[Domain, ...]:
    return tuple(
        dict.fromkeys(
            domain
            for workload in selected_workloads(profile, workloads)
            for domain in ROOTS[workload]
        )
    )


def profile_domains(profile: AuditProfile | None, workloads=None) -> list[Domain]:
    domains = list(roots(profile, workloads))
    for domain in domains:
        for dependency, _, _ in DEPENDENCIES.get(domain, ()):
            if dependency not in domains:
                domains.append(dependency)
    return domains


def availability_notes(profile=None, workloads=None):
    return [
        {
            "workload": workload,
            "entitlement": WORKLOAD_ENTITLEMENTS[workload],
            "tenant_license_status": "unverified",
            "service_availability": "validated_by_approved_readiness_probe_where_supported",
        }
        for workload in selected_workloads(profile, workloads)
    ]
