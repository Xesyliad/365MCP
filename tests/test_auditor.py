import asyncio
import json
from uuid import UUID

import httpx
import pytest

from auditor.assessment import assess
from auditor.config import Tenant
from auditor.graph import Graph, next_url
from auditor.registry import REGISTRY, Domain
from auditor.server import create_app

TENANT = UUID(int=1)
OTHER = UUID(int=2)
POLICY = UUID(int=3)
DOMAIN = Domain.CONDITIONAL_ACCESS
PATH = REGISTRY[DOMAIN].path
HOST = "https://127.0.0.1:19443"
TOKEN = "a" * 64


def page(value, continuation=None):
    data = {"value": value}
    if continuation is not None:
        data["@odata.nextLink"] = continuation
    return httpx.Response(
        200,
        stream=httpx.ByteStream(json.dumps(data).encode()),
        headers={"request-id": str(UUID(int=4))},
    )


def collect(handler, limit=25, object_id=None):
    graph = Graph(lambda: "synthetic-graph-token", httpx.MockTransport(handler))
    return asyncio.run(graph.collect(TENANT, DOMAIN, limit, object_id))


def test_provenance_and_assessment():
    def handler(request):
        assert request.method == "GET"
        assert str(request.url) == f"https://graph.microsoft.com{PATH}"
        return page(
            [
                {
                    "id": str(POLICY),
                    "state": "enabled",
                    "description": "synthetic injected text",
                }
            ]
        )

    result = collect(handler, object_id=POLICY)
    assert result.status == "complete"
    assert result.evidence[0].request_id == UUID(int=4)
    assert result.evidence[0].configured == {"state": "enabled"}
    assert assess("CA-STATE@1", result, POLICY)["status"] == "pass"


def test_permission_denied():
    result = collect(lambda _: httpx.Response(403, text="private diagnostic"))
    assert result.status == "unavailable"
    assert result.limitation == "permission_or_service_access_denied"
    assert "private diagnostic" not in result.model_dump_json()
    assert assess("CA-STATE@1", result, POLICY)["status"] == "not_assessed"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/v1.0/identity/conditionalAccess/policies",
        f"http://graph.microsoft.com{PATH}",
        f"https://graph.microsoft.com{PATH}?$expand=assignments",
        "https://graph.microsoft.com/v1.0/users",
    ],
)
def test_unsafe_continuation_keeps_evidence(url):
    result = collect(lambda _: page([{"id": str(POLICY)}], url))
    assert result.status == "partial"
    assert result.limitation == "invalid_continuation"
    assert len(result.evidence) == 1


def test_pagination_and_limit():
    def handler(request):
        if "$skiptoken" in request.url.params:
            return page([{"id": str(UUID(int=5))}])
        return page(
            [{"id": str(POLICY)}], f"https://graph.microsoft.com{PATH}?$skiptoken=abc"
        )

    assert collect(handler).status == "complete"
    assert collect(handler, limit=1).limitation == "result_limit"
    assert (
        next_url(f"https://graph.microsoft.com{PATH}?$skiptoken=abc", PATH).host
        == "graph.microsoft.com"
    )


def test_retry_and_response_size():
    requests = 0

    def handler(_):
        nonlocal requests
        requests += 1
        if requests == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, stream=httpx.ByteStream(b"x" * 600_000))

    assert collect(handler).limitation == "page_size_limit"
    assert requests == 2


def test_streamable_http_authorization_and_tool_validation():
    def no_graph(_):
        pytest.fail("Graph must never be called for rejected requests")

    async def run():
        tenant = Tenant(
            tenant_id=TENANT,
            client_id=OTHER,
            host="127.0.0.1",
            port=19443,
            bearer=TOKEN,
        )
        app = create_app(tenant, Graph(lambda: "unused", httpx.MockTransport(no_graph)))
        headers = {
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/json, text/event-stream",
        }

        async with (
            app.app.router.lifespan_context(app.app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url=HOST
            ) as client,
        ):
            assert (await client.post("/mcp")).status_code == 401
            assert (
                await client.post("/mcp", headers=headers | {"Host": "other.invalid"})
            ).status_code == 403
            assert (
                await client.post(
                    "/mcp", headers=headers | {"Origin": "https://other.invalid"}
                )
            ).status_code == 403
            assert (
                await client.post("/mcp", headers=headers, content=b"x" * 33_000)
            ).status_code == 413

            async def rpc(method, params):
                response = await client.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": method,
                        "params": params,
                    },
                )
                assert response.status_code == 200
                return response.json()["result"]

            def tool(name, arguments):
                return rpc("tools/call", {"name": name, "arguments": arguments})

            result = await tool("discover_tenant", {"tenant_id": str(TENANT)})
            assert result["structuredContent"]["tenant_id"] == str(TENANT)
            result = await tool("discover_tenant", {"tenant_id": str(OTHER)})
            assert result["isError"]
            result = await tool(
                "get_configuration",
                {
                    "tenant_id": str(TENANT),
                    "domain": "https://example.invalid",
                },
            )
            assert result["isError"]
            assert len((await rpc("tools/list", {}))["tools"]) == 12

    asyncio.run(run())


def test_certificate_client_credentials(monkeypatch, tmp_path):
    from datetime import UTC, datetime, timedelta

    import jwt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from requests import Response

    from auditor.config import CertificateToken, DirectSession

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "Synthetic audit identity")]
    )
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    key_file = tmp_path / "entra.key"
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_file = tmp_path / "entra.crt"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    tenant = Tenant(
        tenant_id=TENANT, client_id=OTHER, host="127.0.0.1", port=19443, bearer=TOKEN
    )
    authority = f"https://login.microsoftonline.com/{TENANT}"
    token_endpoint = f"{authority}/oauth2/v2.0/token"

    def request(_session, method, url, **kwargs):
        response = Response()
        response.status_code = 200
        if method == "GET":
            assert url == f"{authority}/v2.0/.well-known/openid-configuration"
            data = {
                "authorization_endpoint": f"{authority}/oauth2/v2.0/authorize",
                "token_endpoint": token_endpoint,
                "issuer": f"{authority}/v2.0",
            }
        else:
            assert method == "POST"
            assert url == token_endpoint
            payload = kwargs["data"]
            assert payload["scope"] == "https://graph.microsoft.com/.default"
            assert payload["grant_type"] == "client_credentials"
            assertion = jwt.decode(
                payload["client_assertion"],
                key.public_key(),
                algorithms=["PS256"],
                audience=token_endpoint,
                issuer=str(OTHER),
            )
            assert assertion["sub"] == str(OTHER)
            data = {
                "access_token": "synthetic",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        response._content = json.dumps(data).encode()
        response._content_consumed = True
        return response

    monkeypatch.setattr(DirectSession, "request", request)
    assert CertificateToken(tenant, key_file, cert_file)() == "synthetic"


@pytest.mark.parametrize(
    "domain, expected",
    [
        (Domain.DEVICE_CONFIGURATION, {"displayName": "synthetic"}),
        (
            Domain.DEVICE_COMPLIANCE,
            {"displayName": "synthetic", "passwordRequired": False},
        ),
    ],
)
def test_intune_collectors(domain, expected):
    def handler(request):
        assert request.url.path == REGISTRY[domain].path
        return page(
            [{"id": str(POLICY), "passwordRequired": False, "displayName": "synthetic"}]
        )

    graph = Graph(lambda: "synthetic", httpx.MockTransport(handler))
    result = asyncio.run(graph.collect(TENANT, domain, 1, POLICY))
    assert result.status == "complete"
    assert result.required_permission == "DeviceManagementConfiguration.Read.All"
    assert result.evidence[0].configured == expected
    if domain is Domain.DEVICE_COMPLIANCE:
        assert assess("INTUNE-PASSWORD@1", result, POLICY)["status"] == "fail"


def test_continuation_cycle_is_partial():
    cursor = f"https://graph.microsoft.com{PATH}?$skiptoken=loop"
    result = collect(lambda _: page([], cursor))
    assert result.status == "partial"
    assert result.limitation == "continuation_cycle"
