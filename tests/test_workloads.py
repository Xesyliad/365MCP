import asyncio
import json
from uuid import UUID

import httpx
import pytest

from auditor.graph import Graph
from auditor.history import History, snapshot_findings
from auditor.orchestration import AuditOrchestrator
from auditor.profiles import availability_notes, profile_domains
from auditor.provisioning import plan
from auditor.registry import Domain

TENANT = UUID(int=1)
SESSION = UUID(int=2)
SETTINGS = Domain.SHAREPOINT_SETTINGS
PERMISSION = "SharePointTenantSettings.Read.All"


def test_workload_plan_is_explicit_and_preserves_accepted_baseline():
    baseline = profile_domains("comprehensive")
    assert len(baseline) == 59
    assert len(plan(baseline)) == 21
    assert SETTINGS not in baseline
    assert [
        item["permission"] for item in plan(profile_domains("sharepoint_onedrive"))
    ] == [PERMISSION]
    domains = profile_domains(
        None, ["sharepoint_onedrive", "intune", "sharepoint_onedrive"]
    )
    assert set(domains) == set(profile_domains("intune")) | {SETTINGS}
    assert sum(item["permission"] == PERMISSION for item in plan(domains)) == 1
    assert (
        availability_notes(None, ["sharepoint_onedrive"])[0]["tenant_license_status"]
        == "unverified"
    )
    for profile, workloads in (
        (None, ["exchange"]),
        ("comprehensive", ["sharepoint_onedrive"]),
        (None, []),
    ):
        with pytest.raises(ValueError):
            profile_domains(profile, workloads)


@pytest.mark.parametrize("wrapped", [False, True])
def test_sharepoint_contract_projects_settings_without_content(wrapped):
    body = {
        "sharingCapability": "externalUserAndGuestSharing",
        "isLegacyAuthProtocolsEnabled": False,
        "idleSessionSignOut": {
            "isEnabled": True,
            "warnAfterInSeconds": 120,
            "other": "private",
        },
        "documents": ["private"],
    }

    def exchange(request):
        assert request.method == "GET"
        assert (
            str(request.url)
            == "https://graph.microsoft.com/v1.0/admin/sharepoint/settings"
        )
        payload = {"value": body} if wrapped else body
        return httpx.Response(
            200, stream=httpx.ByteStream(json.dumps(payload).encode())
        )

    graph = Graph(lambda: "synthetic", httpx.MockTransport(exchange))
    result = asyncio.run(graph.collect(TENANT, SETTINGS, 1, None))
    assert result.status == "complete" and result.evidence_category == "configured"
    assert result.required_permission == PERMISSION
    row = result.evidence[0]
    assert row.object_id == SETTINGS
    assert row.property_states["sharingAllowedDomainList"] == "unknown"
    assert row.configured["isLegacyAuthProtocolsEnabled"] is False
    assert row.configured["idleSessionSignOut"] == {
        "isEnabled": True,
        "warnAfterInSeconds": 120,
    }
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    "status, expected",
    [
        (200, "sharepoint_settings_unavailable"),
        (403, "permission_or_service_access_denied"),
    ],
)
def test_unavailable_settings_are_not_evidence_of_absence(status, expected):
    graph = Graph(
        lambda: "synthetic",
        httpx.MockTransport(
            lambda _: httpx.Response(status, stream=httpx.ByteStream(b'{"value":{}}'))
        ),
    )
    result = asyncio.run(graph.collect(TENANT, SETTINGS, 1, None))
    assert result.status == "unavailable" and result.limitation == expected
    assert not result.inventory_complete and not result.evidence


def test_selected_workload_seals_before_cleanup_and_keeps_exact_lease_scope(tmp_path):
    history = History(tmp_path, b"x" * 32, 30)

    class Lease(Graph):
        tenant, session = TENANT, SESSION
        approved = (Domain.SECURITY_DEFAULTS,)

        async def request(self, method="GET"):
            if method == "DELETE":
                snapshot = history.load(TENANT, SESSION)
                assert snapshot["workloads"] == ["sharepoint_onedrive"]
                finding = next(snapshot_findings(snapshot))
                assert finding["control_id"] == "SPO-ANONYMOUS-SHARING-CONFIGURED@1"
                return {"live_audit_authorized": False, "cleanup": {"state": "cleaned"}}
            return {
                "tenant_id": str(self.tenant),
                "session_id": str(self.session),
                "live_audit_authorized": True,
                "approved_domains": self.approved,
                "expires_in_seconds": 600,
            }

    async def run():
        orchestrator = AuditOrchestrator(history)
        lease = Lease(
            lambda: "synthetic",
            httpx.MockTransport(
                lambda _: httpx.Response(
                    200,
                    stream=httpx.ByteStream(
                        b'{"sharingCapability":"externalUserAndGuestSharing"}'
                    ),
                )
            ),
        )
        with pytest.raises(ValueError, match="exactly match"):
            await orchestrator.start(lease, None, ["sharepoint_onedrive"])
        lease.approved = (SETTINGS,)
        await orchestrator.start(lease, None, ["sharepoint_onedrive"])
        await orchestrator.tasks[SESSION]
        snapshot = history.load(TENANT, SESSION)
        assert (
            history.cleanup_receipt(TENANT, SESSION, snapshot)["snapshot_sha256"]
            == snapshot["sha256"]
        )

    asyncio.run(run())


def test_licensing_plan_combines_exact_scope_without_new_baseline_role():
    billing = Domain.SERVICE_ENTITLEMENTS
    standalone = plan(profile_domains("licensing"))
    assert [entry["permission"] for entry in standalone] == [
        "LicenseAssignment.Read.All"
    ]
    assert billing not in profile_domains("comprehensive")
    combined = plan(
        profile_domains(None, ["licensing", "sharepoint_onedrive", "licensing"])
    )
    assert {entry["permission"] for entry in combined} == {
        "LicenseAssignment.Read.All",
        PERMISSION,
    }
    assert {domain for entry in combined for domain in entry["domains"]} == {
        billing,
        SETTINGS,
    }
    entra = plan(profile_domains(None, ["entra", "licensing"]))
    assert not any(
        entry["permission"] == "LicenseAssignment.Read.All" for entry in entra
    )
    assert billing in next(
        entry["domains"]
        for entry in entra
        if entry["permission"] == "Directory.Read.All"
    )


@pytest.mark.parametrize("allowed", [True, False])
def test_licensing_collects_provider_plan_states_without_claiming_enforcement(allowed):
    from auditor.history import aggregate_snapshot

    body = {
        "value": [
            {
                "id": f"{TENANT}_{SESSION}",
                "skuId": str(SESSION),
                "skuPartNumber": "SYNTHETIC_SKU",
                "capabilityStatus": "Enabled",
                "servicePlans": [
                    {
                        "servicePlanId": str(SESSION),
                        "servicePlanName": "SYNTHETIC_PLAN",
                        "provisioningStatus": "Disabled",
                        "appliesTo": "User",
                        "undocumented": "private-data",
                    }
                ],
                "consumedUnits": 1,
            }
        ]
    }

    def provider(request):
        assert request.method == "GET"
        assert request.url.path == "/v1.0/subscribedSkus"
        assert (
            request.url.params["$select"]
            == "id,skuId,skuPartNumber,capabilityStatus,appliesTo,servicePlans"
        )
        return httpx.Response(
            200 if allowed else 403, stream=httpx.ByteStream(json.dumps(body).encode())
        )

    graph = Graph(lambda: "synthetic", httpx.MockTransport(provider))
    result = asyncio.run(graph.collect(TENANT, Domain.SERVICE_ENTITLEMENTS, 1, None))
    summary = aggregate_snapshot(
        {"pages": [{"collection": result.model_dump(mode="json")}], "failures": []}
    )
    licensing = summary["workload_observations"]["tenant_subscriptions"]
    assert licensing["user_license_assignment"] == "not_assessed"
    assert (
        summary["workload_observations"]["sharepoint_onedrive"]["effective_enforcement"]
        == "not_assessed"
    )
    if allowed:
        assert (
            result.evidence[0].configured["servicePlans"][0]["provisioningStatus"]
            == "Disabled"
        )
        assert result.evidence_category == "subscribed_service_entitlement"
        assert (
            "private-data" not in result.model_dump_json()
            and "consumedUnits" not in result.model_dump_json()
        )
        assert licensing["tenant_service_entitlement"] == "provider_inventory_observed"
        assert licensing["observed_service_plan_count"] == 1
    else:
        assert result.status == "unavailable" and not result.evidence
        assert licensing["api_access"] == "unavailable"
        assert licensing["tenant_service_entitlement"] == "unknown"
        assert licensing["observed_service_plan_count"] is None


def test_sharepoint_findings_keep_absent_invitation_setting_unknown():
    row = {
        "object_id": SETTINGS,
        "configured": {
            "sharingCapability": "externalUserAndGuestSharing",
            "isResharingByExternalUsersEnabled": False,
            "sharingDomainRestrictionMode": "allowList",
            "isLegacyAuthProtocolsEnabled": True,
            "idleSessionSignOut": {"isEnabled": True},
            "isUnmanagedSyncAppForTenantRestricted": True,
        },
        "property_states": {
            "isRequireAcceptingUserToMatchInvitedUserEnabled": "unknown"
        },
    }
    snapshot = {
        "pages": [
            {"collection": {"domain": SETTINGS, "evidence": [row]}},
            {
                "collection": {
                    "domain": Domain.CROSS_TENANT,
                    "evidence": [{"object_id": "synthetic", "configured": {}}],
                }
            },
        ]
    }
    by_field = {
        finding["configured_property"]: finding
        for finding in snapshot_findings(snapshot)
    }
    assert len(by_field) == 7
    assert by_field["isResharingByExternalUsersEnabled"]["configured_value"] is False
    assert by_field["idleSessionSignOut"]["configured_value"] is True
    invitation = by_field["isRequireAcceptingUserToMatchInvitedUserEnabled"]
    assert invitation["status"] == "unknown" and invitation["configured_value"] is None
    assert Domain.CROSS_TENANT in invitation["related_collected_domains"]
    assert all(
        finding["effective_enforcement"] == "unverified"
        for finding in by_field.values()
    )


@pytest.mark.parametrize(
    ("count", "retained", "truncated"), [(150, 150, False), (257, 256, True)]
)
def test_service_plan_projection_has_a_licensing_specific_bound(
    count, retained, truncated
):
    from auditor.history import aggregate_snapshot

    plans = [
        {
            "servicePlanId": str(UUID(int=n + 100)),
            "servicePlanName": f"SYNTHETIC_SERVICE_PLAN_{n}",
            "provisioningStatus": "Success",
            "appliesTo": "User",
        }
        for n in range(count)
    ]
    payload = {
        "value": [
            {"id": "sku-one", "servicePlans": plans},
            {
                "id": "sku-two",
                "servicePlans": [plans[0], {"servicePlanName": "UNKNOWN_ID"}],
            },
        ]
    }
    graph = Graph(
        lambda: "synthetic",
        httpx.MockTransport(
            lambda _: httpx.Response(
                200, stream=httpx.ByteStream(json.dumps(payload).encode())
            )
        ),
    )
    result = asyncio.run(graph.collect(TENANT, Domain.SERVICE_ENTITLEMENTS, 2, None))
    assert len(result.evidence[0].configured["servicePlans"]) == retained
    assert ("servicePlans" in result.evidence[0].truncated_fields) is truncated
    assert (
        result.inventory_complete
        and result.projected_properties_complete is not truncated
    )
    aggregate = aggregate_snapshot(
        {"pages": [{"collection": result.model_dump(mode="json")}], "failures": []}
    )
    licensing = aggregate["workload_observations"]["tenant_subscriptions"]
    assert licensing["retained_service_plan_entries"] == retained + 2
    assert licensing["observed_service_plan_count"] == retained
    assert licensing["repeated_service_plan_id_entries"] == 1
    assert licensing["service_plan_entries_without_valid_id"] == 1
    assert licensing["inventory_coverage"] == ("partial" if truncated else "complete")
