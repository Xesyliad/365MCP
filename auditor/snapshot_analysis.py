"""Deterministic correlations over retained, projected evidence."""

from collections import defaultdict
from datetime import timedelta
from itertools import combinations
from uuid import UUID

from auditor.assessment import required_grant, timestamp
from auditor.correlation import DEVICE_SOURCES
from auditor.history import audit_artifact
from auditor.references import policy_relationship
from auditor.registry import Domain

MAPPINGS = {
    "CA-MFA-CONFIGURED@1": [
        {
            "framework": "ASD Essential Eight",
            "version": "November 2023",
            "area": "Multi-factor authentication",
            "relationship": "supporting_configuration_only",
            "reference": "https://www.cyber.gov.au/publication/essential-eight-assessment-process-guide",
        },
        {
            "framework": "Microsoft Entra",
            "version": "mapping-1",
            "area": "Conditional Access MFA",
            "relationship": "supporting_configuration_only",
            "reference": "https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength",
        },
    ],
}


def evidence_rows(snapshot):
    for index, page in enumerate(snapshot["pages"]):
        domain = page["collection"]["domain"]
        for row in page["collection"]["evidence"]:
            if audit_artifact(snapshot, domain, row):
                continue
            yield (
                domain,
                page["target_index"],
                row,
                {
                    "page_index": index,
                    "domain": domain,
                    "object_id": row["object_id"],
                    "request_id": row.get("request_id"),
                },
            )


def observation(control, references, *, applicability, confidence, limitation):
    return {
        "control_id": control,
        "confidence": confidence,
        "applicability": applicability,
        "coverage_limitations": [limitation],
        "evidence_references": references,
        "benchmark_mappings": MAPPINGS.get(control, []),
    }


def correlate_snapshot(snapshot):
    policies = []
    devices = defaultdict(dict)
    roles = defaultdict(dict)
    scopes = defaultdict(dict)
    broker_principals = {}
    compliance = {}
    attachments = defaultdict(list)

    for domain, target_index, row, reference in evidence_rows(snapshot):
        values = row["configured"]
        if domain == Domain.CONDITIONAL_ACCESS and not row.get("truncated_fields"):
            if values.get("state") == "enabled" and len(policies) < 100:
                policies.append((values, reference))
            grants = values.get("grantControls")
            if (
                values.get("state") == "enabled"
                and isinstance(grants, dict)
                and required_grant(grants) is True
                and (
                    "mfa" in (grants.get("builtInControls") or [])
                    or (grants.get("authenticationStrength") or {}).get(
                        "requirementsSatisfied"
                    )
                    == "mfa"
                )
            ):
                strength = grants.get("authenticationStrength") or {}
                result = observation(
                    "CA-MFA-CONFIGURED@1",
                    [reference],
                    applicability="selected_enabled_policy",
                    confidence="configured_condition",
                    limitation="Assignments, exclusions, sign-in context and other policies determine effective enforcement.",
                )
                result["phishing_resistant_builtin"] = (
                    strength.get("id") == "00000000-0000-0000-0000-000000000004"
                    and strength.get("policyType") == "builtIn"
                )
                yield result
        elif domain in DEVICE_SOURCES:
            if domain == Domain.ENDPOINT_MACHINES:
                last_seen = timestamp(values.get("lastSeen"))
                collected_at = timestamp(row.get("collected_at"))
                if (
                    last_seen
                    and collected_at
                    and collected_at - last_seen > timedelta(days=30)
                ):
                    yield observation(
                        "ENDPOINT-STALE-TELEMETRY@1",
                        [reference],
                        applicability="reported_defender_device",
                        confidence="observed_timestamps",
                        limitation="Last-seen telemetry was over 30 days old at collection. Device retirement and scope exclusions may explain the observation.",
                    )
            try:
                identifier = UUID(values.get(DEVICE_SOURCES[domain]) or "")
            except (TypeError, ValueError, AttributeError):
                continue
            if identifier.int and len(devices[identifier].get(domain, [])) < 2:
                devices[identifier].setdefault(domain, []).append(reference)
        elif domain in {
            Domain.ACTIVE_SCHEDULES,
            Domain.ELIGIBLE_SCHEDULES,
            Domain.ROLE_ASSIGNMENTS,
        }:
            principal = values.get("principalId")
            role = values.get("roleDefinitionId")
            scope = values.get("directoryScopeId")
            if isinstance(principal, str) and isinstance(role, str) and scope == "/":
                roles[principal].setdefault(role, reference)
        elif domain == Domain.DEVICE_COMPLIANCE:
            compliance[row["object_id"]] = (values, reference)
        elif domain == Domain.COMPLIANCE_ASSIGNMENTS:
            target = values.get("target")
            if not isinstance(target, dict) or row.get("truncated_fields"):
                continue
            if (
                str(target.get("@odata.type")).endswith(".groupAssignmentTarget")
                and isinstance(target.get("groupId"), str)
                and not target.get("deviceAndAppManagementAssignmentFilterId")
            ):
                owner = snapshot["targets"][target_index].get("parent_id")
                attachments[target["groupId"]].append((owner, reference))
        elif domain in {
            Domain.SERVICE_PRINCIPALS,
            Domain.RESOURCE_PRINCIPAL,
            Domain.RESOURCE_BY_APP,
        }:
            broker_id = snapshot.get("broker_application_id")
            if broker_id and values.get("appId") == broker_id:
                broker_principals[row["object_id"]] = reference
        elif (
            domain == Domain.DELEGATED_GRANTS
            and values.get("consentType") == "AllPrincipals"
        ):
            client, scope = values.get("clientId"), values.get("scope")
            if isinstance(client, str) and isinstance(scope, str):
                scopes[client][scope] = reference

    for (first, left), (second, right) in combinations(policies, 2):
        if (
            policy_relationship(first, second)["status"]
            == "block_and_other_grant_on_same_configured_conditions"
        ):
            yield observation(
                "CA-BLOCK-OVERLAP@1",
                [left, right],
                applicability="two_enabled_policies_with_equal_observed_conditions",
                confidence="configured_overlap",
                limitation="This compares retained policy conditions. It does not simulate an actual sign-in.",
            )
    for matches in devices.values():
        if len(matches) > 1:
            ambiguous = any(len(refs) > 1 for refs in matches.values())
            yield observation(
                "DEVICE-IDENTITY-MATCH@1",
                [ref for refs in matches.values() for ref in refs],
                applicability="matched_directory_device_id",
                confidence="ambiguous" if ambiguous else "exact_observed_identifier",
                limitation="Provider timestamps differ, and an unobserved source remains unknown.",
            )
    for matches in roles.values():
        if len(matches) > 1:
            yield observation(
                "ENTRA-ROLE-OVERLAP@1",
                list(matches.values())[:8],
                applicability="principal_with_multiple_observed_directory_wide_roles",
                confidence="observed_assignment_or_eligibility",
                limitation="Assignments and schedules are distinct evidence. Eligibility does not establish simultaneous activation.",
            )
    sensitive_scopes = {
        "Directory.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory",
        "AppRoleAssignment.ReadWrite.All",
    }
    for client, grants in scopes.items():
        for scope, reference in grants.items():
            if sensitive_scopes.intersection(scope.split()):
                broker_reference = broker_principals.get(client)
                finding = observation(
                    "APP-TENANT-WIDE-DELEGATED-ADMIN-GRANT@1",
                    [reference, broker_reference] if broker_reference else [reference],
                    applicability="observed_all_principals_delegated_consent",
                    confidence="observed_grant",
                    limitation="This is evidence of a grant. Actual use and token issuance require separate telemetry.",
                )
                if broker_reference:
                    finding["infrastructure"] = {
                        "identity": "365MCP provisioning broker",
                        "matched_by": "registered_application_id_and_grant_client_object_id",
                        "observed_provisioning_scopes": sorted(
                            set(scope.split())
                            & {
                                "Application.ReadWrite.All",
                                "AppRoleAssignment.ReadWrite.All",
                            }
                        ),
                    }
                yield finding
    for group in attachments.values():
        categories = defaultdict(dict)
        for owner, assignment in group:
            if owner not in compliance:
                continue
            values, reference = compliance[owner]
            platform = values.get("@odata.type")
            requirement = values.get("passwordRequired")
            if isinstance(platform, str) and type(requirement) is bool:
                categories[platform].setdefault(requirement, (reference, assignment))
        for outcomes in categories.values():
            if len(outcomes) == 2:
                yield observation(
                    "INTUNE-SHARED-GROUP-DIVERGENT-PASSWORD@1",
                    [*outcomes[True], *outcomes[False]],
                    applicability="same_explicit_group_and_compliance_policy_type",
                    confidence="observed_configuration_difference",
                    limitation="Exclusions, device applicability and effective Intune conflict resolution require separate evidence.",
                )
