"""Versioned, explicitly approved scopes for workload audits."""

from typing import Literal

from auditor.registry import Domain

AuditProfile = Literal["entra", "intune", "defender", "secure_score", "comprehensive"]

ROOTS = {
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


def roots(profile: AuditProfile) -> tuple[Domain, ...]:
    if profile == "comprehensive":
        return tuple(
            dict.fromkeys(domain for group in ROOTS.values() for domain in group)
        )
    return ROOTS[profile]


def profile_domains(profile: AuditProfile) -> list[Domain]:
    domains = list(roots(profile))
    for domain in domains:
        for dependency, _, _ in DEPENDENCIES.get(domain, ()):
            if dependency not in domains:
                domains.append(dependency)
    return domains
