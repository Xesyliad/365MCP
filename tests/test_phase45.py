import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from test_auditor import OTHER, POLICY, TENANT, page

from auditor.graph import Graph
from auditor.history import History, compare
from auditor.jobs import JobTarget
from auditor.planning import permission_manifest
from auditor.registry import Domain


def test_defender_opaque_software_identifiers_survive_pagination():
    def handler(request):
        next_link = "https://api.security.microsoft.com/api/Software?$skip=1"
        if "$skip" not in request.url.params:
            return page([{"id": "vendor-_-product name (x64)"}], next_link)
        return page([{"id": "vendor-_-other+product"}])

    graph = Graph(
        lambda: "graph", httpx.MockTransport(handler), endpoint_token=lambda: "endpoint"
    )
    result = asyncio.run(graph.collect(TENANT, Domain.SOFTWARE, 10, None))
    assert result.inventory_complete
    assert [row.object_id for row in result.evidence] == [
        "vendor-_-product name (x64)",
        "vendor-_-other+product",
    ]


def test_secure_score_detail_encodes_provider_id_and_collects_large_nested_scores():
    identifier = f"{TENANT} c_2026-12-08"
    data = {
        "id": identifier,
        "controlScores": [{"controlName": f"test{n}", "score": n} for n in range(160)],
    }

    def handler(request):
        assert request.url.raw_path.endswith(b"%20c_2026-12-08")
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(data).encode()))

    graph = Graph(lambda: "graph", httpx.MockTransport(handler))
    result = asyncio.run(
        graph.collect(TENANT, Domain.SECURE_SCORE_DETAIL, 1, identifier)
    )
    assert result.projected_properties_complete
    assert len(result.evidence[0].configured["controlScores"]) == 160


def test_manifest_deduplicates_catalogue_roles_and_resolves_exact_enabled_app_role():
    def handler(request):
        assert request.method == "GET"
        return httpx.Response(
            200,
            stream=httpx.ByteStream(
                json.dumps(
                    {
                        "id": str(OTHER),
                        "appId": "00000003-0000-0000-c000-000000000000",
                        "appRoles": [
                            {
                                "id": str(POLICY),
                                "value": "Policy.Read.All",
                                "isEnabled": True,
                                "allowedMemberTypes": ["Application"],
                            },
                            {
                                "id": str(OTHER),
                                "value": "Policy.ReadWrite.ConditionalAccess",
                                "isEnabled": True,
                                "allowedMemberTypes": ["Application"],
                            },
                        ],
                    }
                ).encode()
            ),
        )

    graph = Graph(lambda: "graph", httpx.MockTransport(handler))
    manifest = asyncio.run(
        permission_manifest(
            graph, TENANT, [Domain.CONDITIONAL_ACCESS, Domain.NAMED_LOCATIONS]
        )
    )
    assert manifest["definition_resolution_complete"]
    assert len(manifest["permissions"]) == 1
    assert manifest["permissions"][0]["permission_id"] == str(POLICY)
    assert len(manifest["permissions"][0]["dependent_collectors"]) == 2


def test_encrypted_history_reopens_rejects_cross_tenant_and_compares_complete_scopes(
    tmp_path,
):
    domain = Domain.CONDITIONAL_ACCESS
    graph = Graph(
        lambda: "graph",
        httpx.MockTransport(
            lambda _: page(
                [{"id": str(POLICY), "displayName": "Synthetic sensitive name"}]
            )
        ),
    )
    result = asyncio.run(graph.collect(TENANT, domain, 10, None))
    job = SimpleNamespace(
        tenant_id=TENANT,
        state="complete",
        targets=[JobTarget(domain=domain)],
        profile="security_configuration",
        failures=[],
        result_targets=[0],
        results=[result],
    )
    key = b"k" * 32
    History(tmp_path, key, 30).seal(TENANT, POLICY, job)
    history = History(tmp_path, key, 30)
    assert b"Synthetic sensitive name" not in history.path(TENANT, POLICY).read_bytes()
    assert history.list(OTHER) == []
    with pytest.raises(ValueError, match="unavailable"):
        history.load(OTHER, POLICY)
    first = history.load(TENANT, POLICY)
    assert first["pages"][0]["collection"]["freshness"] == "historical"
    result.evidence[0].configured["state"] = "enabled"
    history.seal(TENANT, OTHER, job)
    assert compare(first, history.load(TENANT, OTHER))[0]["counts"]["changed"] == 1
    result.inventory_complete = False
    incomplete = result.model_dump(mode="json")
    second = history.load(TENANT, OTHER)
    second["pages"][0]["collection"] = incomplete
    assert compare(first, second)[0]["status"] == "coverage_not_comparable"
    path = history.path(TENANT, POLICY)
    encrypted = path.read_bytes()
    path.write_bytes(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
    with pytest.raises(ValueError, match="integrity"):
        history.load(TENANT, POLICY)
