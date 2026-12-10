import asyncio
import base64
import json
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
import pytest

from auditor.graph import Graph
from auditor.provisioning import plan
from auditor.readiness import ReadinessError, application_token, wait_for_readiness
from auditor.registry import Domain, Provider

TENANT, CLIENT, SP, REQUEST_ID = [UUID(int=n) for n in range(21, 25)]
PERMISSIONS = plan([Domain.SECURITY_DEFAULTS])


def token_fixture(roles, **overrides):
    now = int(time.time())
    data = {
        "tid": str(TENANT),
        "appid": str(CLIENT),
        "oid": str(SP),
        "aud": "https://graph.microsoft.com",
        "iss": f"https://sts.windows.net/{TENANT}/",
        "exp": now + 3600,
        "iat": now,
        "roles": roles,
    } | overrides
    payload = base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    return f"synthetic.{payload}.signature"


def record_fixture():
    return {
        "app_client_id": str(CLIENT),
        "principal_id": str(SP),
        "created_at": (datetime.now(UTC) - timedelta(seconds=30)).isoformat(),
    }


@pytest.mark.parametrize("claim", ["tid", "aud", "appid", "oid"])
def test_token_identity_checks_fail_closed(claim):
    with pytest.raises(ReadinessError, match="identity_or_audience_mismatch"):
        application_token(
            token_fixture(["Policy.Read.All"], **{claim: str(UUID(int=99))}),
            TENANT,
            record_fixture(),
            Provider.GRAPH,
            {"Policy.Read.All"},
        )


@pytest.mark.parametrize(
    ("outcomes", "expected", "attempts"),
    [
        (["stale", "denied", "success"], None, 3),
        (["licence", "success"], "permanent_provider_denial", 1),
        (["denied", "denied", "denied"], "readiness_retry_exhausted", 3),
        (["missing", "success"], None, 2),
    ],
)
def test_readiness_reacquires_with_a_new_cache_and_bounds_denials(
    outcomes, expected, attempts
):
    events = []
    clients = []
    requests = []

    class Identity:
        def __init__(self, outcome):
            self.outcome = outcome

        def acquire_token_for_client(self, scopes):
            assert scopes == ["https://graph.microsoft.com/.default"]
            details = {}
            if self.outcome == "stale":
                details["iat"] = int(time.time()) - 900
            roles = [] if self.outcome == "missing" else ["Policy.Read.All"]
            return {
                "access_token": token_fixture(roles, outcome=self.outcome, **details)
            }

    def create():
        client = Identity(outcomes[len(clients)])
        clients.append(client)
        return client

    async def probe(tenant, domain, token):
        outcome = clients[-1].outcome
        requests.append(outcome)

        def handler(request):
            assert request.method == "GET"
            assert (
                request.url.path
                == "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy"
            )
            if outcome == "success":
                return httpx.Response(
                    200, stream=httpx.ByteStream(b'{"isEnabled":true}')
                )
            code = (
                "LicenseNotFound"
                if outcome == "licence"
                else "Authorization_RequestDenied"
            )
            return httpx.Response(
                403,
                headers={"request-id": str(REQUEST_ID)},
                json={
                    "error": {
                        "code": code,
                        "message": "private diagnostic must not escape",
                    }
                },
            )

        graph = Graph(lambda: token, httpx.MockTransport(handler))
        return await graph.collect(tenant, domain, 1, None)

    async def run():
        operation = wait_for_readiness(
            TENANT,
            record_fixture(),
            PERMISSIONS,
            create,
            lambda: True,
            events.append,
            probe=probe,
            delays=(0, 0),
        )
        if expected:
            with pytest.raises(ReadinessError, match=expected):
                await operation
            assert events[-1]["state"] == "failed"
            assert events[-1]["request_ids"] == [str(REQUEST_ID)]
            assert events[-1]["http_status"] == 403
            assert events[-1]["graph_error_code"] in {
                "LicenseNotFound",
                "Authorization_RequestDenied",
            }
        else:
            assert await operation is clients[-1]
            assert events[-1]["state"] == "ready"
        assert len(clients) == attempts
        assert "stale" not in requests and "missing" not in requests
        assert "private diagnostic" not in str(events)

    asyncio.run(run())


def test_timestamp_diagnostics_survive_retry_and_terminal_exhaustion():
    record = record_fixture()
    created = datetime.fromisoformat(record["created_at"]).timestamp()
    issued = int(created) - 120
    encoded = token_fixture(["Policy.Read.All"], iat=issued, nbf=issued - 5)
    events = []

    class Client:
        token_timing_transport = type(
            "Exchange",
            (),
            {"last_exchange": {"entra_response_date_unix": int(time.time())}},
        )()

        def acquire_token_for_client(self, scopes):
            return {"access_token": encoded, "token_source": "identity_provider"}

    async def run():
        with pytest.raises(ReadinessError, match="readiness_retry_exhausted"):
            await wait_for_readiness(
                TENANT,
                record,
                PERMISSIONS,
                Client,
                lambda: True,
                events.append,
                delays=(0,),
            )
        assert [event["state"] for event in events] == ["retrying", "failed"]
        for event in events:
            timing = event["token_timing"]
            assert timing["token_iat_unix"] == issued
            assert timing["token_nbf_unix"] == issued - 5
            assert timing["application_creation_reference_unix"] == created
            assert timing["iat_minus_application_creation_seconds"] == issued - created
            assert timing["msal_token_source"] == "identity_provider"
            assert timing["entra_response_date_unix"] > created
            assert encoded not in str(event)

    asyncio.run(run())
