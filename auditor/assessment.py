from dataclasses import dataclass
from datetime import UTC, datetime

from auditor.graph import Collection
from auditor.references import permission_names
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


# These rules assess observations against a stated expectation on the selected
# configuration object. Tenant-wide coverage requires independent evidence.
@dataclass(frozen=True)
class Observation:
    domain: Domain
    expectation: str
    reference: str


CA_REF = "https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview"
PIM_REF = "https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings"
APP_REF = "https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-application-permissions"
EXTERNAL_REF = "https://learn.microsoft.com/en-us/entra/external-id/external-collaboration-settings-configure"
CONSENT_REF = "https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent"
CREDENTIAL_LIFETIME = {
    "APP-CREDENTIAL-LIFETIME@1": Domain.APPLICATIONS,
    "APP-PRINCIPAL-CREDENTIAL-LIFETIME@1": Domain.SERVICE_PRINCIPALS,
}
INTUNE_CONFIG_CHECKS = {
    "INTUNE-DEFENDER-REALTIME@1": (
        Domain.DEVICE_CONFIGURATION,
        "defenderRequireRealTimeMonitoring",
    ),
    "INTUNE-DEFENDER-BEHAVIOUR@1": (
        Domain.DEVICE_CONFIGURATION,
        "defenderRequireBehaviorMonitoring",
    ),
    "INTUNE-DEFENDER-CLOUD@1": (
        Domain.DEVICE_CONFIGURATION,
        "defenderRequireCloudProtection",
    ),
    "INTUNE-COMPLIANCE-BITLOCKER@1": (Domain.DEVICE_COMPLIANCE, "bitLockerEnabled"),
    "INTUNE-COMPLIANCE-SECURE-BOOT@1": (Domain.DEVICE_COMPLIANCE, "secureBootEnabled"),
    "INTUNE-COMPLIANCE-FIREWALL@1": (
        Domain.DEVICE_COMPLIANCE,
        "activeFirewallRequired",
    ),
}
INTUNE_REF = "https://learn.microsoft.com/en-us/intune/intune-service/protect/device-compliance-get-started"
ENDPOINT_CHECKS = {
    "DEFENDER-SENSOR-HEALTH@1": (
        "healthStatus",
        "The selected device reports an active sensor.",
    ),
    "DEFENDER-ONBOARDING@1": (
        "onboardingStatus",
        "The selected device reports onboarding.",
    ),
    "DEFENDER-MACHINE-RISK@1": (
        "riskScore",
        "The selected device reports risk below high.",
    ),
}
ENDPOINT_REF = "https://learn.microsoft.com/en-us/defender-endpoint/api/machine"
OBSERVATIONS = {
    **{
        name: Observation(Domain.ENDPOINT_MACHINES, expectation, ENDPOINT_REF)
        for name, (_, expectation) in ENDPOINT_CHECKS.items()
    },
    **{
        name: Observation(
            domain,
            "Each credential validity period is within the selected limit.",
            APP_REF,
        )
        for name, domain in CREDENTIAL_LIFETIME.items()
    },
    **{
        name: Observation(
            domain,
            f"The selected profile explicitly configures {field} to true.",
            INTUNE_REF,
        )
        for name, (domain, field) in INTUNE_CONFIG_CHECKS.items()
    },
    "CA-STATE@2": Observation(
        Domain.CONDITIONAL_ACCESS, "The selected policy is enabled.", CA_REF
    ),
    "CA-ADMIN-MFA@1": Observation(
        Domain.CONDITIONAL_ACCESS,
        "The selected policy explicitly targets directory roles and requires an MFA grant.",
        CA_REF,
    ),
    "CA-STRENGTH@1": Observation(
        Domain.CONDITIONAL_ACCESS,
        "The selected enabled policy requires a named authentication strength without a grant-control bypass.",
        CA_REF,
    ),
    "CA-LEGACY-BLOCK@1": Observation(
        Domain.CONDITIONAL_ACCESS,
        "The selected enabled policy explicitly blocks Exchange ActiveSync and other legacy client types.",
        CA_REF,
    ),
    "CA-EXCLUSIONS@1": Observation(
        Domain.CONDITIONAL_ACCESS,
        "The selected policy has no explicit population, application, location, or platform exclusions.",
        CA_REF,
    ),
    "APP-CREDENTIAL-EXPIRY@1": Observation(
        Domain.APPLICATIONS,
        "The selected application has no expired key or password credential metadata.",
        APP_REF,
    ),
    "APP-PRINCIPAL-CREDENTIAL-EXPIRY@1": Observation(
        Domain.SERVICE_PRINCIPALS,
        "The selected service principal has no expired key or password credential metadata.",
        APP_REF,
    ),
    "APP-POWERFUL-GRANT@1": Observation(
        Domain.APP_ROLE_GRANTS,
        "The selected Microsoft Graph application grant is outside this control's explicit high-impact permission list.",
        APP_REF,
    ),
    "APP-PRIVILEGE-COMBINATION@1": Observation(
        Domain.APP_ROLE_GRANTS,
        "The selected service principal has none of the listed Microsoft Graph application grant combinations.",
        APP_REF,
    ),
    "APP-OWNER@1": Observation(
        Domain.APPLICATION_OWNERS,
        "The selected application has at least one recorded owner.",
        APP_REF,
    ),
    "APP-CONSENT-LEGACY@1": Observation(
        Domain.AUTHORIZATION,
        "The default user role lacks the built-in legacy unrestricted user consent policy assignment.",
        CONSENT_REF,
    ),
    "PIM-PERMANENT-ACTIVE@1": Observation(
        Domain.ACTIVE_SCHEDULES,
        "The selected active assignment schedule has an end time.",
        PIM_REF,
    ),
    "PIM-ACTIVATION-MFA@1": Observation(
        Domain.ROLE_POLICY_RULES,
        "The selected end-user activation enablement rule includes MultiFactorAuthentication.",
        PIM_REF,
    ),
    "PIM-ACTIVATION-APPROVAL@1": Observation(
        Domain.ROLE_POLICY_RULES,
        "The selected end-user activation approval rule requires approval.",
        PIM_REF,
    ),
    "EXTERNAL-INVITERS@1": Observation(
        Domain.AUTHORIZATION,
        "The default invitation setting restricts invitations to administrators or guest inviters, or disables invitations.",
        EXTERNAL_REF,
    ),
}

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
HIGH_IMPACT_COMBINATIONS = (
    frozenset({"Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All"}),
    frozenset({"RoleManagement.ReadWrite.Directory", "Directory.ReadWrite.All"}),
    frozenset(
        {"Policy.ReadWrite.ConditionalAccess", "RoleManagement.ReadWrite.Directory"}
    ),
)
HIGH_IMPACT = {
    "AppRoleAssignment.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "Directory.ReadWrite.All",
    "DelegatedPermissionGrant.ReadWrite.All",
    "Policy.ReadWrite.ConditionalAccess",
    "Mail.ReadWrite",
    "Sites.FullControl.All",
}


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        date = datetime.fromisoformat(value)
        return date if date.tzinfo is not None else None
    except ValueError:
        return None


def required_grant(grants):
    controls = grants.get("builtInControls")
    factors = grants.get("customAuthenticationFactors")
    terms = grants.get("termsOfUse")
    if grants.get("operator") == "AND":
        return True
    if grants.get("operator") != "OR" or not all(
        isinstance(values, list) for values in (controls, factors, terms)
    ):
        return None
    alternatives = (
        len(controls)
        + len(factors)
        + len(terms)
        + bool(grants.get("authenticationStrength"))
    )
    return alternatives == 1


def observe(control_id, result: Collection, dependency=None, credential_max_days=730):
    if control_id == "APP-OWNER@1":
        if result.evidence:
            return "pass", "At least one owner reference was observed."
        return "fail", "The complete owner list was empty."
    if control_id == "APP-PRIVILEGE-COMBINATION@1":
        if not result.evidence:
            return (
                "pass",
                "The complete grant inventory for the selected service principal was empty.",
            )
        if (
            dependency is None
            or dependency.status != "complete"
            or not dependency.evidence
        ):
            return (
                "unknown",
                "The Microsoft Graph resource permission dictionary was unavailable.",
            )
        resource = dependency.evidence[0]
        if resource.configured.get("appId") != GRAPH_APP_ID:
            return (
                "unknown",
                "The resource service principal could not be verified as Microsoft Graph.",
            )
        if any(
            not isinstance(row.configured.get("resourceId"), str)
            for row in result.evidence
        ):
            return "unknown", "An application grant did not identify its resource API."
        graph_roles = [
            row.configured.get("appRoleId")
            for row in result.evidence
            if row.configured.get("resourceId") == resource.object_id
        ]
        if any(not isinstance(role, str) for role in graph_roles):
            return (
                "unknown",
                "An application grant did not contain a permission identifier.",
            )
        entries = permission_names(dependency, graph_roles)
        if any(entry["status"] != "resolved" for entry in entries):
            return (
                "unknown",
                "At least one Microsoft Graph application permission name was unresolved.",
            )
        names = {entry["permission"] for entry in entries}
        observed = [
            sorted(combination)
            for combination in HIGH_IMPACT_COMBINATIONS
            if combination <= names
        ]
        if observed:
            return "fail", f"Observed listed permission combinations: {observed}."
        return (
            "pass",
            "None of the versioned combinations occur in the complete selected grant inventory.",
        )
    if not result.evidence:
        return "unknown", "The selected object was unavailable."
    row = result.evidence[0]
    config = row.configured
    conditions = config.get("conditions") or {}
    grants = config.get("grantControls") or {}
    users = conditions.get("users") or {} if isinstance(conditions, dict) else {}
    state = config.get("state")
    if control_id == "CA-STATE@2" and state in (
        "enabled",
        "disabled",
        "enabledForReportingButNotEnforced",
    ):
        return (
            "pass" if state == "enabled" else "fail"
        ), f"Graph returned state {state}."
    if control_id in {"CA-ADMIN-MFA@1", "CA-STRENGTH@1", "CA-LEGACY-BLOCK@1"}:
        if state in ("disabled", "enabledForReportingButNotEnforced"):
            return "fail", "The selected policy does not enforce its configured grants."
        if state != "enabled" or not isinstance(grants, dict):
            return "unknown", "Enabled state or grant controls are unavailable."
        builtins = grants.get("builtInControls")
        if (
            control_id == "CA-ADMIN-MFA@1"
            and isinstance(users, dict)
            and users.get("includeRoles")
            and isinstance(builtins, list)
        ):
            strength = grants.get("authenticationStrength")
            mfa_strength = (
                isinstance(strength, dict)
                and strength.get("requirementsSatisfied") == "mfa"
            )
            required = required_grant(grants)
            if required is None:
                return "unknown", "The grant operator or alternatives were incomplete."
            if ("mfa" in builtins or mfa_strength) and required is True:
                return (
                    "pass",
                    "A role-targeted policy has a required MFA or MFA-satisfying strength grant.",
                )
            if not strength or mfa_strength:
                return (
                    "fail",
                    "A mandatory MFA grant was not established on the selected role-targeted policy.",
                )
        if control_id == "CA-STRENGTH@1" and "authenticationStrength" in grants:
            strength = grants["authenticationStrength"]
            if strength is None:
                return (
                    "fail",
                    "The selected policy explicitly has no authentication strength.",
                )
            if (
                isinstance(strength, dict)
                and strength.get("id")
                and required_grant(grants) is True
            ):
                return (
                    "pass",
                    "The selected policy requires the referenced strength; review the allowed combinations.",
                )
        if control_id == "CA-LEGACY-BLOCK@1" and isinstance(conditions, dict):
            clients = conditions.get("clientAppTypes")
            if isinstance(clients, list) and isinstance(builtins, list):
                if "block" in builtins and (
                    "all" in clients
                    or all(
                        client in clients for client in ("exchangeActiveSync", "other")
                    )
                ):
                    return (
                        "pass",
                        "The selected blocking policy includes both legacy client categories.",
                    )
                return (
                    "fail",
                    "The selected policy does not explicitly block both legacy client categories.",
                )
    if control_id == "CA-EXCLUSIONS@1" and isinstance(conditions, dict):
        checked = {
            "users": {
                "excludeUsers",
                "excludeGroups",
                "excludeRoles",
                "excludeGuestsOrExternalUsers",
            },
            "applications": {"excludeApplications"},
            "clientApplications": {"excludeServicePrincipals"},
            "locations": {"excludeLocations"},
            "platforms": {"excludePlatforms"},
        }
        if any(
            isinstance(conditions.get(section), dict)
            and any(conditions[section].get(field) for field in fields)
            for section, fields in checked.items()
        ):
            return (
                "fail",
                "At least one explicit exclusion was observed; validate its business purpose.",
            )
        return (
            "unknown",
            "Absence of an explicit exclusion in this projection cannot establish complete scope.",
        )
    if control_id in ENDPOINT_CHECKS:
        field, _ = ENDPOINT_CHECKS[control_id]
        value = config.get(field)
        value = value.lower() if isinstance(value, str) else None
        observed_at = timestamp(config.get("lastSeen"))
        if (
            observed_at is None
            or not 0 <= (result.started_at - observed_at).total_seconds() <= 7 * 86400
        ):
            return (
                "unknown",
                "The sensor observation is missing a usable timestamp or is older than seven days.",
            )
        if field == "onboardingStatus" and value in {
            "unsupported",
            "unsupportedplatform",
        }:
            return (
                "not_applicable",
                "Defender reports an unsupported endpoint platform.",
            )
        expected = {
            "healthStatus": (
                {"active"},
                {"inactive", "impairedcommunication", "nosensordata"},
            ),
            "onboardingStatus": ({"onboarded"}, {"canbeonboarded"}),
            "riskScore": ({"none", "low", "medium"}, {"high"}),
        }
        passes, fails = expected[field]
        if value in passes:
            return "pass", f"The recent sensor record reports {field}={value}."
        if value in fails:
            return "fail", f"The recent sensor record reports {field}={value}."
        return "unknown", f"The sensor record does not establish {field}."
    if control_id in INTUNE_CONFIG_CHECKS:
        _, field = INTUNE_CONFIG_CHECKS[control_id]
        value = config.get(field)
        if type(value) is bool:
            return (
                "pass" if value else "fail"
            ), f"The configured value of {field} is {value}."
    if control_id in CREDENTIAL_LIFETIME:
        incomplete = False
        for field in ("keyCredentials", "passwordCredentials"):
            credentials = config.get(field)
            if not isinstance(credentials, list):
                incomplete = True
                continue
            for credential in credentials:
                if not isinstance(credential, dict):
                    incomplete = True
                    continue
                start = timestamp(credential.get("startDateTime"))
                end = timestamp(credential.get("endDateTime"))
                if start is None or end is None or end < start:
                    incomplete = True
                elif (end - start).total_seconds() > credential_max_days * 86400:
                    return (
                        "fail",
                        f"A {field} entry exceeds {credential_max_days} days of validity.",
                    )
        if not incomplete:
            return (
                "pass",
                f"All observed credentials are within {credential_max_days} days of validity.",
            )
    if control_id in {"APP-CREDENTIAL-EXPIRY@1", "APP-PRINCIPAL-CREDENTIAL-EXPIRY@1"}:
        keys, passwords = (
            config.get("keyCredentials"),
            config.get("passwordCredentials"),
        )
        if isinstance(keys, list) and isinstance(passwords, list):
            expiries = [
                timestamp(credential.get("endDateTime"))
                if isinstance(credential, dict)
                else None
                for credential in keys + passwords
            ]
            if any(
                expiry is not None and expiry <= datetime.now(UTC)
                for expiry in expiries
            ):
                return "fail", "At least one credential metadata expiry has elapsed."
            if all(expiry is not None for expiry in expiries):
                return (
                    "pass",
                    "All returned credential expiries are in the future or both lists are empty.",
                )
    if (
        control_id == "APP-POWERFUL-GRANT@1"
        and dependency
        and dependency.status == "complete"
        and dependency.evidence
    ):
        if dependency.evidence[0].configured.get("appId") not in (None, GRAPH_APP_ID):
            return (
                "not_applicable",
                "The permission is issued by a different resource API.",
            )
        role = config.get("appRoleId")
        if (
            isinstance(role, str)
            and dependency.evidence[0].configured.get("appId") == GRAPH_APP_ID
        ):
            permission = permission_names(dependency, [role])[0]["permission"]
            if isinstance(permission, str):
                return (
                    "fail" if permission in HIGH_IMPACT else "pass"
                ), f"Resolved Graph permission {permission} against the versioned list."
    if control_id == "APP-CONSENT-LEGACY@1":
        defaults = config.get("defaultUserRolePermissions")
        assignments = (
            defaults.get("permissionGrantPoliciesAssigned")
            if isinstance(defaults, dict)
            else None
        )
        if isinstance(assignments, list):
            legacy = (
                "managePermissionGrantsForSelf.microsoft-user-default-legacy"
                in assignments
            )
            return (
                ("fail" if legacy else "pass"),
                "Checked the default-user role for the legacy unrestricted policy identifier.",
            )
    if control_id == "PIM-PERMANENT-ACTIVE@1" and "endDateTime" in config:
        if config["endDateTime"] is None:
            return (
                "fail",
                "The active assignment schedule has an explicit null end time.",
            )
        if timestamp(config["endDateTime"]):
            return "pass", "The active assignment schedule has a finite end time."
    if control_id in {"PIM-ACTIVATION-MFA@1", "PIM-ACTIVATION-APPROVAL@1"}:
        expectation = (
            "Enablement_EndUser_Assignment"
            if control_id.endswith("MFA@1")
            else "Approval_EndUser_Assignment"
        )
        if row.object_id != expectation:
            return (
                "not_applicable",
                "The rule ID is for a different policy requirement.",
            )
        if control_id.endswith("MFA@1") and isinstance(
            config.get("enabledRules"), list
        ):
            enabled = "MultiFactorAuthentication" in config["enabledRules"]
            return (
                ("pass" if enabled else "fail"),
                "Checked the activation MFA rule; authentication context may impose additional conditions.",
            )
        setting = config.get("setting")
        if (
            isinstance(setting, dict)
            and type(setting.get("isApprovalRequired")) is bool
        ):
            return (
                "pass" if setting["isApprovalRequired"] else "fail"
            ), "Read the explicit activation approval setting."
    if control_id == "EXTERNAL-INVITERS@1":
        setting = config.get("allowInvitesFrom")
        if setting in (
            "none",
            "adminsAndGuestInviters",
            "adminsGuestInvitersAndAllMembers",
            "everyone",
        ):
            return (
                ("pass" if setting in ("none", "adminsAndGuestInviters") else "fail"),
                "Compared the configured guest invitation population with the restricted baseline.",
            )
    return (
        "unknown",
        "A property required by this control was missing, null, or ambiguous.",
    )


def assess_observation(control_id, evidence, dependency=None, credential_max_days=730):
    control = OBSERVATIONS[control_id]
    status, reason = (
        ("unknown", "The required evidence was incomplete or unavailable.")
        if evidence.status != "complete"
        else observe(control_id, evidence, dependency, credential_max_days)
    )
    sources = [evidence] if dependency is None else [evidence, dependency]
    return {
        "control_id": control_id,
        "control_version": int(control_id.split("@")[1]),
        "domain": control.domain,
        "status": status,
        "reason": reason,
        "expectation": control.expectation,
        "assessment_scope": "selected_object",
        "observation_type": evidence.evidence_category
        if control_id in ENDPOINT_CHECKS
        else "configured_condition",
        "inventory_complete": evidence.inventory_complete,
        "projected_properties_complete": evidence.projected_properties_complete,
        "evidence_freshness": evidence.freshness,
        "actionable_finding": False,
        "confidence": "high_for_observed_property"
        if status in ("pass", "fail")
        else "insufficient_or_outside_scope",
        "assumptions": ["The supplied object is the intended audit target."],
        "limitations": [
            "Applies to the selected configuration evidence. Effective enforcement, business exceptions and tenant-wide coverage require corroboration."
        ],
        "evidence_references": [
            {
                "source": entry.source,
                "object_id": row.object_id,
                "request_id": str(row.request_id) if row.request_id else None,
            }
            for entry in sources
            for row in entry.evidence
        ],
        "evidence": [entry.model_dump(mode="json") for entry in sources],
        "references": [control.reference],
    }
