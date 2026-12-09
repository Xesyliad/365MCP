"""Versioned read-only permission planning from registered evidence domains."""

import asyncio
from uuid import UUID

from auditor.graph import Graph, correlation
from auditor.registry import REGISTRY, Domain, Provider

RESOURCE_IDS = {
    Provider.GRAPH: "00000003-0000-0000-c000-000000000000",
    Provider.ENDPOINT: "fc780465-2017-40d4-a0c5-307022471b92",
}


async def permission_manifest(graph: Graph, tenant: UUID, domains: list[Domain]):
    groups = {}
    for domain in domains:
        entry = REGISTRY[domain]
        if not entry.permission.endswith(
            (
                ".Read.All",
                ".ReadBasic.All",
                ".Read.Directory",
                ".Read.PermissionGrant",
                ".Read.AuthenticationMethod",
                ".Read.AzureADGroup",
            )
        ):
            raise ValueError(
                "Collector permission is outside the read-only manifest convention"
            )
        groups.setdefault(entry.provider, {}).setdefault(entry.permission, set()).add(
            domain
        )

    async def definitions(provider, names):
        return await graph.collect(
            tenant,
            Domain.RESOURCE_BY_APP,
            1,
            RESOURCE_IDS[provider],
            app_role_names=tuple(names),
            selected_fields=("appId", "appRoles"),
        )

    results = await asyncio.gather(
        *(definitions(provider, names) for provider, names in groups.items())
    )
    entries = []
    for (provider, names), result in zip(groups.items(), results, strict=True):
        data = (
            result.evidence[0].configured
            if result.status == "complete" and result.evidence
            else {}
        )
        roles = data.get("appRoles") or []
        for name, dependencies in sorted(names.items()):
            matches = [
                role["id"]
                for role in roles
                if isinstance(role, dict)
                and role.get("value") == name
                and role.get("isEnabled") is True
                and "Application" in (role.get("allowedMemberTypes") or [])
                and isinstance(role.get("id"), str)
                and correlation(role["id"]) is not None
            ]
            entries.append(
                {
                    "provider": provider,
                    "resource_application_id": RESOURCE_IDS[provider],
                    "token_audience": provider.audience,
                    "permission": name,
                    "permission_id": matches[0] if len(matches) == 1 else None,
                    "authentication_type": "application",
                    "administrator_consent_required": True,
                    "required": True,
                    "dependent_collectors": sorted(dependencies),
                    "access_notes": sorted(
                        {
                            REGISTRY[domain].limitation
                            for domain in dependencies
                            if REGISTRY[domain].limitation
                        }
                    ),
                }
            )
    return {
        "tenant_id": str(tenant),
        "manifest_version": "1.0",
        "permissions": entries,
        "definition_resolution_complete": all(
            entry["permission_id"] for entry in entries
        ),
        "approval_state": "planning_only",
    }
