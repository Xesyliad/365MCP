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
