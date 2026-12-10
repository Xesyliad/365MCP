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
        Domain.SECURE_SCORES,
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
        assert any(
            item["cursor"]
            for item in history.load(TENANT, lease.session, checkpoint=True)[
                "work"
            ].values()
        )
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


def test_ranked_exposure_keeps_late_critical_and_known_exploit(monkeypatch):
    from auditor.orchestration import enqueue_cves

    monkeypatch.setattr("auditor.orchestration.MAX_CVE_DETAILS", 2)
    record = {
        "targets": [],
        "coverage": {},
        "limitations": [],
        "active_defender_devices": ["active"],
        "exposure_ranks": {
            "CVE-2024-1000": {"severity": 3, "devices": ["inactive"]},
            "CVE-2024-2000": {"severity": 4, "devices": ["active"]},
            "CVE-2024-3000": {"severity": 1, "devices": ["active"]},
        },
    }
    enqueue_cves(record, {"CVE-2024-3000": 2})
    assert [item["object_id"] for item in record["targets"]] == [
        "CVE-2024-3000",
        "CVE-2024-2000",
    ]
    assert record["coverage"]["skipped_cve_candidates"] == 1


def test_cleanup_receipt_binds_hash_and_preserves_original(tmp_path):
    session = UUID(int=300)
    retained = History(tmp_path, b"x" * 32, 30)
    retained.write(TENANT, session, {"cleanup": {"state": "ready"}})
    original = retained.load(TENANT, session)
    final = {
        "cleanup": {"state": "cleaned", "app_object_id": str(POLICY)},
        "live_audit_authorized": False,
    }
    receipt = retained.cleanup_receipt(TENANT, session, original, final)
    assert receipt["snapshot_sha256"] == original["sha256"]
    assert not receipt["reconciliation_required"]
    assert retained.load(TENANT, session) == original
    with pytest.raises(ValueError, match="integrity"):
        retained.cleanup_receipt(TENANT, session, original | {"sha256": "wrong"})
    path = retained.path(TENANT, session).with_suffix(".receipt")
    path.write_bytes(path.read_bytes()[:-1] + b"!")
    with pytest.raises(ValueError, match="integrity"):
        retained.cleanup_receipt(TENANT, session, original)


def test_snapshot_correlations_preserve_evidence_and_do_not_infer_missing_devices():
    from auditor.snapshot_analysis import correlate_snapshot

    def projected(domain, identifier, values):
        return {
            "target_index": 0,
            "collection": {
                "domain": domain,
                "evidence": [{"object_id": identifier, "configured": values}],
            },
        }

    device = str(POLICY)
    conditions = {"users": {"includeUsers": ["All"]}}
    pages = [
        projected(Domain.ENTRA_DEVICES, "directory", {"deviceId": device}),
        projected(Domain.MANAGED_DEVICES, "managed", {"azureADDeviceId": device}),
        projected(
            Domain.CONDITIONAL_ACCESS,
            "mfa",
            {
                "state": "enabled",
                "conditions": conditions,
                "grantControls": {"operator": "AND", "builtInControls": ["mfa"]},
            },
        ),
        projected(
            Domain.CONDITIONAL_ACCESS,
            "block",
            {
                "state": "enabled",
                "conditions": conditions,
                "grantControls": {"operator": "AND", "builtInControls": ["block"]},
            },
        ),
    ]
    findings = {
        row["control_id"]: row
        for row in correlate_snapshot({"pages": pages, "targets": []})
    }
    assert (
        findings["CA-MFA-CONFIGURED@1"]["benchmark_mappings"][0]["relationship"]
        == "supporting_configuration_only"
    )
    assert len(findings["CA-BLOCK-OVERLAP@1"]["evidence_references"]) == 2
    match = findings["DEVICE-IDENTITY-MATCH@1"]
    assert len(match["evidence_references"]) == 2
    assert match["confidence"] == "exact_observed_identifier"
