import asyncio
from uuid import UUID

import httpx
import pytest
from test_auditor import OTHER, POLICY, TENANT, page

from auditor.graph import Graph
from auditor.history import History, aggregate_snapshot
from auditor.orchestration import AuditOrchestrator
from auditor.profiles import profile_domains
from auditor.provisioning import plan
from auditor.registry import Domain


def test_comprehensive_manifest_deduplicates_and_excludes_global_vulnerability_dump():
    domains = profile_domains("comprehensive")
    entries = plan(domains)
    assert len({(item["provider"], item["permission"]) for item in entries}) == len(
        entries
    )
    assert {
        Domain.CATALOG_DEFINITION,
        Domain.DEVICE_VULNERABILITIES,
        Domain.VULNERABILITY_DETAIL,
        Domain.SECURE_SCORE_DETAIL,
    } <= set(domains)
    assert Domain.VULNERABILITIES not in domains


def test_orchestration_expands_only_observed_cves_and_seals_before_cleanup(tmp_path):
    history = History(tmp_path, b"x" * 32, 30)
    orchestrator = AuditOrchestrator(history)
    requests = []
    session = UUID(int=550)

    def handler(request):
        path = request.url.path
        requests.append(path)
        if path == "/api/vulnerabilities/machinesVulnerabilities":
            values = [
                {"id": "edge-one", "machineId": "device-one", "cveId": "CVE-2024-4321"},
                {"id": "edge-two", "machineId": "device-two", "cveId": "CVE-2024-4321"},
            ]
            return page(values)
        if path == "/api/vulnerabilities/CVE-2024-4321":
            return httpx.Response(
                200,
                stream=httpx.ByteStream(b'{"id":"CVE-2024-4321","severity":"High"}'),
            )
        return page([])

    class Lease(Graph):
        tenant = TENANT
        session = UUID(int=550)

        async def request(self, method="GET"):
            if method == "DELETE":
                snapshot = history.load(TENANT, self.session)
                assert snapshot["profile"] == "defender"
                assert aggregate_snapshot(snapshot)["observed_distinct_cves"] == 1
                return {"cleanup": {"state": "cleaned"}}
            return {
                "tenant_id": str(TENANT),
                "session_id": str(self.session),
                "live_audit_authorized": True,
                "approved_domains": profile_domains("defender"),
                "expires_in_seconds": 600,
            }

    async def run():
        lease = Lease(
            lambda: "graph",
            httpx.MockTransport(handler),
            endpoint_token=lambda: "endpoint",
        )
        await orchestrator.start(lease, "defender")
        await orchestrator.tasks[session]
        result = await AuditOrchestrator(history).status(lease)
        assert result["state"] == "complete" and result["snapshot_id"] == str(session)
        assert result["cleanup"]["state"] == "cleaned"
        assert requests.count("/api/vulnerabilities/CVE-2024-4321") == 1
        assert "/api/vulnerabilities" not in requests
        assert b"CVE-2024-4321" not in history.path(TENANT, session).read_bytes()
        with pytest.raises(ValueError, match="unavailable"):
            history.load(OTHER, session)

    asyncio.run(run())


def test_audit_resume_restores_scoped_cursor_and_expands_intune_definitions(tmp_path):
    history = History(tmp_path, b"y" * 32, 30)
    requests = []
    collected = asyncio.Event()
    pause = asyncio.Event()
    parent = str(POLICY)
    child_path = f"/beta/deviceManagement/configurationPolicies/{parent}/settings"

    async def handler(request):
        path = request.url.path
        requests.append(path)
        if path == "/beta/deviceManagement/configurationPolicies":
            return page([{"id": parent}])
        if path == child_path:
            if "$skiptoken" in request.url.params:
                requests.append("continued")
                collected.set()
                await pause.wait()
                return page(
                    [
                        {
                            "id": "52",
                            "settingInstance": {
                                "settingDefinitionId": "definition-one"
                            },
                        }
                    ]
                )
            return page(
                [{"id": str(n)} for n in range(51)],
                f"https://graph.microsoft.com{path}?$skiptoken=page2",
            )
        if path.endswith("/configurationSettings/definition-one"):
            return httpx.Response(
                200,
                stream=httpx.ByteStream(
                    b'{"id":"definition-one","displayName":"Synthetic setting"}'
                ),
            )
        return page([])

    class Lease(Graph):
        tenant, session = TENANT, UUID(int=84)

        async def request(self, method="GET"):
            if method == "DELETE":
                return {"cleanup": {"state": "cleaned"}}
            return {
                "tenant_id": str(TENANT),
                "session_id": str(self.session),
                "live_audit_authorized": True,
                "approved_domains": profile_domains("intune"),
                "expires_in_seconds": 600,
            }

    async def run():
        first = AuditOrchestrator(history)
        lease = Lease(lambda: "graph", httpx.MockTransport(handler))
        await first.start(lease, "intune")
        await asyncio.wait_for(collected.wait(), 10)
        task = first.tasks[lease.session]
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        pause.set()
        assert history.load(TENANT, lease.session, checkpoint=True)["cursor"]
        second = AuditOrchestrator(history)
        fresh_lease = Lease(lambda: "graph", httpx.MockTransport(handler))
        await second.status(fresh_lease, resume=True)
        await second.tasks[lease.session]
        result = await second.status(fresh_lease)
        assert result["snapshot_id"] == str(lease.session)
        snapshot = history.load(TENANT, lease.session)
        intune = [
            row["collection"]
            for row in snapshot["pages"]
            if row["collection"]["domain"] == Domain.CATALOG_SETTINGS
        ]
        assert sum(len(item["evidence"]) for item in intune) == 52
        assert requests.count("continued") == 2
        # Distinct referenced settings are only expanded when retained as evidence.
        assert any(path.endswith("/definition-one") for path in requests)

    asyncio.run(run())
