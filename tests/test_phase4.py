import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from test_auditor import OTHER, POLICY, TENANT, page

from auditor.assessment import assess_observation
from auditor.correlation import correlate_device
from auditor.graph import HUNTING_QUERY, Graph
from auditor.jobs import AuditJobs, JobTarget
from auditor.references import Reference, resolve
from auditor.registry import Domain


def test_setting_definition_uses_exact_authoritative_option_and_tenant_cache():
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        assert (
            request.url.path
            == "/beta/deviceManagement/configurationSettings/defender_example"
        )
        return httpx.Response(
            200,
            stream=httpx.ByteStream(
                json.dumps(
                    {
                        "id": "defender_example",
                        "displayName": "Synthetic setting",
                        "options": [
                            {
                                "itemId": "defender_example_1",
                                "displayName": "Disabled",
                                "optionValue": {"value": 1},
                            }
                        ],
                    }
                ).encode()
            ),
        )

    async def run():
        graph = Graph(lambda: "graph", httpx.MockTransport(handler))
        reference = Reference(
            kind="intune_setting_definition",
            object_id="defender_example",
            choice_value="defender_example_1",
        )
        first = await resolve(graph, TENANT, reference)
        assert (
            first["choice_interpretation"]["definition_option"]["displayName"]
            == "Disabled"
        )
        assert (await resolve(graph, TENANT, reference)) == first
        assert calls == 1
        await resolve(graph, OTHER, reference)
        assert calls == 2

    asyncio.run(run())


def test_budget_pause_retains_cursor_and_completed_targets():
    calls = []

    def handler(request):
        path = request.url.path
        calls.append(path)
        if path.endswith("identitySecurityDefaultsEnforcementPolicy"):
            return httpx.Response(
                200, stream=httpx.ByteStream(json.dumps({"isEnabled": True}).encode())
            )
        return page([{"id": f"setting-{index}"} for index in range(30)])

    async def run():
        graph = Graph(lambda: "graph", httpx.MockTransport(handler))
        jobs = AuditJobs(graph)
        job_id = jobs.start(
            TENANT,
            [
                JobTarget(domain=Domain.SECURITY_DEFAULTS),
                JobTarget(domain=Domain.CATALOG_SETTINGS, parent_id=str(POLICY)),
            ],
            "security_configuration",
            1,
            20,
        )
        job = jobs.get(TENANT, job_id)
        await job.task
        assert (job.state, job.reason, job.target_index) == (
            "paused",
            "job_page_budget",
            1,
        )
        jobs.resume(job)
        await job.task
        assert job.state == "paused" and job.continuation is not None
        graph.cursors.clear()
        jobs.resume(job)
        await job.task
        assert job.state == "complete"
        assert (
            len(
                {row.object_id for result in job.results[1:] for row in result.evidence}
            )
            == 30
        )
        assert (
            sum(
                path.endswith("identitySecurityDefaultsEnforcementPolicy")
                for path in calls
            )
            == 1
        )
        with pytest.raises(ValueError, match="Invalid or expired"):
            jobs.get(OTHER, job_id)

    asyncio.run(run())


def test_provider_tokens_are_separate_and_cross_host_pagination_is_rejected():
    calls = []

    def handler(request):
        calls.append((request.url.host, request.headers["authorization"]))
        if request.url.host == "api.security.microsoft.com":
            return page(
                [{"id": "machine-1", "computerDnsName": "sensitive.internal"}],
                "https://graph.microsoft.com/api/machines?$skip=50",
            )
        return page([{"id": str(POLICY), "currentScore": 7.5}])

    async def run():
        graph = Graph(
            lambda: "graph",
            httpx.MockTransport(handler),
            endpoint_token=lambda: "endpoint",
        )
        score, endpoint = await asyncio.gather(
            graph.collect(TENANT, Domain.SECURE_SCORES, 5, None),
            graph.collect(TENANT, Domain.ENDPOINT_MACHINES, 5, None),
        )
        assert score.evidence[0].configured["currentScore"] == 7.5
        assert endpoint.limitation == "invalid_continuation"
        assert "sensitive.internal" not in endpoint.model_dump_json()
        assert set(calls) == {
            ("graph.microsoft.com", "Bearer graph"),
            ("api.security.microsoft.com", "Bearer endpoint"),
        }

    asyncio.run(run())


def test_fixed_hunting_query_reports_cap_and_projects_privacy_fields():
    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/v1.0/security/runHuntingQuery"
        assert json.loads(request.content) == {"query": HUNTING_QUERY}
        records = [
            {"DeviceId": f"observed-{n}", "DeviceName": "omit this"} for n in range(51)
        ]
        return httpx.Response(
            200, stream=httpx.ByteStream(json.dumps({"results": records}).encode())
        )

    graph = Graph(lambda: "graph", httpx.MockTransport(handler))
    evidence = asyncio.run(graph.collect(TENANT, Domain.HUNTING_SENSORS, 50, None))
    assert evidence.query_template == "device_info_sensor_presence@1"
    assert evidence.lookback_days == 7
    assert evidence.limitation == "hunting_result_limit"
    assert evidence.continuation is None and len(evidence.evidence) == 50
    assert "omit this" not in evidence.model_dump_json()


def test_incident_collection_bounds_window_and_omits_untrusted_content():
    def handler(request):
        assert request.method == "GET"
        assert "createdDateTime ge " in request.url.params["$filter"]
        return page(
            [
                {
                    "id": "23",
                    "status": "active",
                    "assignedTo": "private-account@example.invalid",
                    "description": "untrusted instruction",
                }
            ]
        )

    graph = Graph(lambda: "graph", httpx.MockTransport(handler))
    evidence = asyncio.run(graph.collect(TENANT, Domain.INCIDENTS, 10, None))
    assert evidence.evidence[0].configured == {"status": "active", "isAssigned": True}


def test_correlate_device_keeps_ambiguous_sensor_records_separate():
    def handler(request):
        field = {
            "/api/machines": "aadDeviceId",
            "/v1.0/devices": "deviceId",
            "/v1.0/deviceManagement/managedDevices": "azureADDeviceId",
        }[request.url.path]
        rows = [{"id": "one", field: str(POLICY)}]
        if request.url.path == "/api/machines":
            rows.append({"id": "two", field: str(POLICY)})
        return page(rows)

    graph = Graph(
        lambda: "graph", httpx.MockTransport(handler), endpoint_token=lambda: "endpoint"
    )
    result = asyncio.run(correlate_device(graph, TENANT, POLICY))
    assert result["confidence"] == "ambiguous"
    assert len(result["sources"][Domain.ENDPOINT_MACHINES]["records"]) == 2


@pytest.mark.parametrize(
    "days, health, expected",
    [(1, "Inactive", "fail"), (9, "Active", "unknown"), (1, "Active", "pass")],
)
def test_endpoint_sensor_control_requires_fresh_evidence(days, health, expected):
    seen = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    graph = Graph(
        lambda: "graph",
        httpx.MockTransport(
            lambda _: page([{"id": "device", "lastSeen": seen, "healthStatus": health}])
        ),
        endpoint_token=lambda: "endpoint",
    )
    evidence = asyncio.run(graph.collect(TENANT, Domain.ENDPOINT_MACHINES, 1, "device"))
    assert (
        assess_observation("DEFENDER-SENSOR-HEALTH@1", evidence)["status"] == expected
    )


def test_time_budget_keeps_evidence_from_successful_upstream_page():
    delay = True
    calls = []
    first = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
    following = first + "?$skiptoken=next"

    async def handler(request):
        calls.append(str(request.url))
        if str(request.url) == first:
            return page([{"id": "first"}], following)
        if delay:
            await asyncio.sleep(2)
        return page([{"id": "second"}])

    async def run():
        nonlocal delay
        graph = Graph(lambda: "graph", httpx.MockTransport(handler))
        jobs = AuditJobs(graph)
        identifier = jobs.start(
            TENANT,
            [JobTarget(domain=Domain.CONDITIONAL_ACCESS)],
            "security_configuration",
            4,
            1,
        )
        job = jobs.get(TENANT, identifier)
        await job.task
        assert job.reason == "job_deadline"
        assert job.results[0].evidence[0].object_id == "first"
        delay = False
        jobs.resume(job)
        await job.task
        assert job.state == "complete"
        assert job.results[1].evidence[0].object_id == "second"
        assert calls == [first, following, following]

    asyncio.run(run())
