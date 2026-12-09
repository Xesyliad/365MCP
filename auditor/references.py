import asyncio
import re
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from auditor.graph import Graph
from auditor.projection import IDENTIFIER
from auditor.registry import Domain

ObjectID = Annotated[str, Field(pattern=IDENTIFIER)]


class Kind(StrEnum):
    USER = "user"
    GROUP = "group"
    ROLE = "role_template"
    SETTING_DEFINITION = "intune_setting_definition"
    ROLE_DEFINITION = "role_definition"
    APPLICATION = "application_id"
    PRINCIPAL = "service_principal"
    LOCATION = "named_location"
    STRENGTH = "authentication_strength"
    CONTEXT = "authentication_context"


class Reference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    object_id: ObjectID
    delegated_scope_ids: Annotated[
        list[ObjectID], Field(max_length=12, default_factory=list)
    ]
    delegated_scope_names: Annotated[
        list[ObjectID], Field(max_length=12, default_factory=list)
    ]
    choice_value: ObjectID | None = None
    app_role_ids: Annotated[list[ObjectID], Field(max_length=12, default_factory=list)]


TARGETS = {
    Kind.USER: (Domain.USERS, None),
    Kind.GROUP: (Domain.GROUPS, None),
    Kind.ROLE: (Domain.ROLE_DEFINITIONS, "templateId"),
    Kind.APPLICATION: (Domain.RESOURCE_BY_APP, None),
    Kind.SETTING_DEFINITION: (Domain.CATALOG_DEFINITION, None),
    Kind.ROLE_DEFINITION: (Domain.ROLE_DEFINITION, None),
    Kind.PRINCIPAL: (Domain.RESOURCE_PRINCIPAL, None),
    Kind.LOCATION: (Domain.NAMED_LOCATIONS, None),
    Kind.STRENGTH: (Domain.AUTH_STRENGTHS, None),
    Kind.CONTEXT: (Domain.AUTH_CONTEXTS, None),
}

CA_REFERENCES = {
    "users": {
        "includeUsers": Kind.USER,
        "excludeUsers": Kind.USER,
        "includeGroups": Kind.GROUP,
        "excludeGroups": Kind.GROUP,
        "includeRoles": Kind.ROLE,
        "excludeRoles": Kind.ROLE,
    },
    "applications": {
        "includeApplications": Kind.APPLICATION,
        "excludeApplications": Kind.APPLICATION,
        "includeAuthenticationContextClassReferences": Kind.CONTEXT,
    },
    "clientApplications": {
        "includeServicePrincipals": Kind.PRINCIPAL,
        "excludeServicePrincipals": Kind.PRINCIPAL,
    },
    "locations": {"includeLocations": Kind.LOCATION, "excludeLocations": Kind.LOCATION},
}
SENTINELS = {
    "All",
    "None",
    "GuestsOrExternalUsers",
    "Office365",
    "MicrosoftAdminPortals",
    "AllTrusted",
    "AllAgentIdUsers",
}


def static_references(policy):
    conditions = policy.get("conditions") or {}
    if not isinstance(conditions, dict):
        return
    for component, fields in CA_REFERENCES.items():
        properties = conditions.get(component)
        if not isinstance(properties, dict):
            continue
        for field, kind in fields.items():
            values = properties.get(field)
            if not isinstance(values, list):
                continue
            for identifier in values:
                if isinstance(identifier, str) and identifier not in SENTINELS:
                    yield {
                        "kind": kind,
                        "object_id": identifier,
                        "field": field,
                        "status": "unresolved",
                    }
    grants = policy.get("grantControls")
    strength = (
        (grants.get("authenticationStrength") or {}) if isinstance(grants, dict) else {}
    )
    if isinstance(strength, dict) and isinstance(strength.get("id"), str):
        yield {
            "kind": Kind.STRENGTH,
            "object_id": strength["id"],
            "field": "authenticationStrength",
            "status": "unresolved",
        }


def policy_relationship(first: dict, second: dict) -> dict:
    """Describe exact configured predicate equality or explicit matching target hints."""
    a, b = first.get("conditions"), second.get("conditions")
    if not isinstance(a, dict) or not isinstance(b, dict) or not a or not b:
        return {"status": "unknown", "reason": "conditions_missing"}
    ga, gb = first.get("grantControls"), second.get("grantControls")
    if a == b:
        status = "same_configured_conditions"
        if (
            first.get("state") == second.get("state") == "enabled"
            and isinstance(ga, dict)
            and isinstance(gb, dict)
            and isinstance(ga.get("builtInControls"), list)
            and isinstance(gb.get("builtInControls"), list)
            and ("block" in ga["builtInControls"]) != ("block" in gb["builtInControls"])
            and ga["builtInControls"]
            and gb["builtInControls"]
        ):
            status = "block_and_other_grant_on_same_configured_conditions"
        return {"status": status, "reason": "equal_projected_conditions"}
    hints = []
    for section, field in (
        ("users", "includeUsers"),
        ("users", "includeGroups"),
        ("users", "includeRoles"),
        ("applications", "includeApplications"),
    ):
        left, right = a.get(section), b.get(section)
        if not isinstance(left, dict) or not isinstance(right, dict):
            continue
        x, y = left.get(field), right.get(field)
        if isinstance(x, list) and isinstance(y, list):
            xs, ys = (
                {value for value in x if isinstance(value, str)},
                {value for value in y if isinstance(value, str)},
            )
            if xs and ys and (xs & ys or "All" in xs or "All" in ys):
                hints.append(field)
    return {
        "status": "potential_overlap" if hints else "unknown",
        "reason": "inclusion_hints_only"
        if hints
        else "no_common_explicit_inclusion_established",
        "matching_inclusion_fields": hints,
    }


async def resolve(graph: Graph, tenant_id, reference: Reference):
    domain, field = TARGETS[reference.kind]
    try:
        result = await graph.collect(
            tenant_id,
            domain,
            1,
            reference.object_id,
            match_field=field,
            app_role_ids=tuple(reference.app_role_ids),
            delegated_scope_ids=tuple(reference.delegated_scope_ids),
            delegated_scope_names=tuple(reference.delegated_scope_names),
        )
    except ValueError:
        return {
            "reference": reference.model_dump(mode="json"),
            "status": "invalid_reference",
        }
    if result.status != "complete":
        status = result.evidence_state
    else:
        status = "resolved" if result.evidence else "unresolved"
    choice = None
    if reference.kind is Kind.SETTING_DEFINITION and reference.choice_value:
        definition = result.evidence[0].configured if result.evidence else {}
        options = definition.get("options")
        matches = (
            [
                option
                for option in options
                if isinstance(option, dict)
                and option.get("itemId") == reference.choice_value
            ]
            if isinstance(options, list)
            else []
        )
        choice = {
            "raw_value": reference.choice_value,
            "status": "resolved"
            if len(matches) == 1 and result.status == "complete"
            else "unresolved",
            "definition_option": matches[0]
            if len(matches) == 1 and result.status == "complete"
            else None,
            "default_option_id": definition.get("defaultOptionId"),
        }
    return {
        "reference": reference.model_dump(mode="json"),
        "status": status,
        "choice_interpretation": choice,
        "collection": result.model_dump(mode="json"),
        "delegated_permissions": permission_names(
            result, reference.delegated_scope_ids, field="oauth2PermissionScopes"
        )
        + permission_names(
            result,
            reference.delegated_scope_names,
            field="oauth2PermissionScopes",
            match="value",
        )
        if reference.kind in (Kind.PRINCIPAL, Kind.APPLICATION)
        else [],
        "application_permissions": permission_names(result, reference.app_role_ids)
        if reference.kind in (Kind.PRINCIPAL, Kind.APPLICATION)
        else [],
    }


def permission_names(resource, ids, *, field="appRoles", match="id"):
    entries = {}
    state = "definition_unresolved"
    if resource.limitation == "upstream_http_404":
        state = "resource_not_found"
    if resource.evidence:
        evidence = resource.evidence[0]
        definitions = evidence.configured.get(field)
        if isinstance(definitions, list):
            if field not in evidence.truncated_fields:
                state = "definition_unknown"
            for definition in definitions:
                if isinstance(definition, dict) and isinstance(
                    definition.get(match), str
                ):
                    key = definition[match]
                    entries[key.lower() if match == "id" else key] = definition
    results = []
    for identifier in ids:
        definition = entries.get(
            identifier.lower() if match == "id" else identifier, {}
        )
        enabled = definition.get("isEnabled")
        name = definition.get("value")
        results.append(
            {
                (
                    "app_role_id"
                    if field == "appRoles"
                    else f"scope_{'name' if match == 'value' else 'id'}"
                ): identifier,
                "permission": name,
                "enabled": enabled,
                "status": "resolved" if name else "unresolved",
                "definition_state": (
                    "enabled"
                    if enabled is True
                    else "disabled"
                    if enabled is False
                    else "enabled_state_unknown"
                )
                if name
                else state,
            }
        )
    return results


async def inspect_user_targets(graph, tenant_id, policy, user_id):
    """Report population targeting evidence without calculating sign-in applicability."""
    policy_data = policy.model_dump(mode="json")
    output = {
        "tenant_id": str(tenant_id),
        "schema_version": "2.0",
        "user_id": str(user_id),
        "status": "unknown",
        "policy": policy_data,
        "membership_evidence": [],
        "limitations": [
            "Population targeting only. Roles, guest conditions, hidden memberships, dynamic group evaluation, sign-in context, and other policies may require separate evidence."
        ],
    }
    if policy.status != "complete" or not policy.evidence:
        return output
    settings = policy.evidence[0].configured
    conditions = settings.get("conditions")
    users = conditions.get("users") if isinstance(conditions, dict) else None
    if not isinstance(users, dict):
        return output

    def entries(field):
        values = users.get(field)
        return (
            [value for value in values if isinstance(value, str)]
            if isinstance(values, list)
            else []
        )

    subject = str(user_id)
    if subject in entries("excludeUsers"):
        output["status"] = "explicit_user_exclusion_observed"
        return output
    includes = entries("includeGroups")
    excludes = entries("excludeGroups")
    groups = list(dict.fromkeys(excludes + includes))
    if len(groups) > 4:
        output["limitations"].append(
            "Only the first four referenced groups were queried, with exclusions first."
        )
    candidates = [group for group in groups[:4] if re.fullmatch(IDENTIFIER, group)]
    results = await asyncio.gather(
        *(
            graph.collect(tenant_id, Domain.GROUP_MEMBERS, 1, user_id, parent_id=group)
            for group in candidates
        )
    )
    observed = set()
    for group, result in zip(candidates, results, strict=True):
        if result.status == "complete" and result.evidence:
            observed.add(group)
        output["membership_evidence"].append(result.model_dump(mode="json"))
    if observed.intersection(excludes):
        output["status"] = "excluded_group_membership_observed"
    elif (
        observed.intersection(includes)
        or "All" in entries("includeUsers")
        or subject in entries("includeUsers")
    ):
        output["status"] = "configured_user_inclusion_observed"
    return output
