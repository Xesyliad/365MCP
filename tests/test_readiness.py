import asyncio
import base64
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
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
        "roles_verified_at_unix": time.time() - 1,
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
        (["cached", "success"], None, 2),
        (["pregrant", "success"], None, 2),
        (["expired", "success"], "token_expired_or_invalid", 1),
        (["replication", "success"], None, 2),
        (["replication", "replication", "replication"], "readiness_retry_exhausted", 3),
        (["unrelated401", "success"], "permanent_provider_denial", 1),
        (["old_principal", "success"], "permanent_provider_denial", 1),
        (["deadline", "success"], "permission_readiness_deadline", 1),
        (["backdated"], None, 1),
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
            self.token_timing_transport = SimpleNamespace(last_exchange=None)

        def acquire_token_for_client(self, scopes):
            assert scopes == ["https://graph.microsoft.com/.default"]
            now = time.time()
            self.token_timing_transport.last_exchange = {
                "broker_request_started_unix": now - 100
                if self.outcome == "pregrant"
                else now,
            }
            details = {}
            if self.outcome in {"stale", "backdated"}:
                details["iat"] = int(now) - (900 if self.outcome == "stale" else 300)
                details["nbf"] = details["iat"]
            if self.outcome == "expired":
                details.update(iat=int(now) - 20, exp=int(now) - 1)
            roles = [] if self.outcome == "missing" else ["Policy.Read.All"]
            return {
                "access_token": token_fixture(roles, outcome=self.outcome, **details),
                "token_source": "cache"
                if self.outcome == "cached"
                else "identity_provider",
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
            if outcome in {"success", "backdated"}:
                return httpx.Response(
                    200, stream=httpx.ByteStream(b'{"isEnabled":true}')
                )
            code = {
                "licence": "LicenseNotFound",
                "replication": "Authorization_IdentityNotFound",
                "old_principal": "Authorization_IdentityNotFound",
                "deadline": "Authorization_IdentityNotFound",
                "unrelated401": "InvalidAuthenticationToken",
            }.get(outcome, "Authorization_RequestDenied")
            return httpx.Response(
                403 if outcome in {"licence", "denied"} else 401,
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
            record_fixture()
            | {
                "state": "checking_permissions",
                "principal_created_at_unix": time.time()
                - (180 if outcomes[0] == "old_principal" else 5),
            },
            PERMISSIONS,
            create,
            lambda: True,
            events.append,
            probe=probe,
            delays=(60, 60) if outcomes[0] == "deadline" else (0, 0),
            deadline=time.monotonic() + 15,
        )
        if expected:
            with pytest.raises(ReadinessError, match=expected):
                await operation
            assert events[-1]["state"] == "failed"
            if outcomes[0] != "expired":
                assert events[-1]["request_ids"] == [str(REQUEST_ID)]
                assert events[-1]["http_status"] == (
                    403 if outcomes[0] in {"licence", "denied"} else 401
                )
        else:
            assert await operation is clients[-1]
            assert events[-1]["state"] == "ready"
        history = events[-1]["attempt_history"]
        assert [row["attempt"] for row in history] == list(range(1, attempts + 1))
        if outcomes[0] in {"replication", "deadline"}:
            assert history[0]["retry_classification"] == "transient"
            assert history[0]["graph_error_code"] == "Authorization_IdentityNotFound"
            assert (
                history[0]["token_timing"]["msal_token_source"] == "identity_provider"
            )
            assert history[0]["elapsed_since_provisioning_seconds"] > 0
        if outcomes[0] in {"unrelated401", "old_principal", "expired"}:
            assert history[0]["retry_classification"] == "terminal"
        assert len(clients) == attempts
        assert set(requests).isdisjoint(
            {"stale", "missing", "cached", "pregrant", "expired"}
        )
        if outcomes == ["backdated"]:
            timing = events[-1]["token_timing_by_provider"][Provider.GRAPH]
            assert timing["timestamp_tolerance_applied"] is True
            assert timing["timestamp_tolerance_seconds"] == 330
            assert timing["msal_token_source"] == "identity_provider"
            assert len(events[-1]["verified_probes"]) == 1
        assert "private diagnostic" not in str(events)

    asyncio.run(run())


def test_timestamp_diagnostics_survive_retry_and_terminal_exhaustion():
    record = record_fixture()
    created = datetime.fromisoformat(record["created_at"]).timestamp()
    issued = int(created) - 400
    encoded = token_fixture(["Policy.Read.All"], iat=issued, nbf=issued - 5)
    events = []

    class Client:
        token_timing_transport = SimpleNamespace(last_exchange=None)

        def acquire_token_for_client(self, scopes):
            self.token_timing_transport.last_exchange = {
                "broker_request_started_unix": time.time(),
                "entra_response_date_unix": int(time.time()),
            }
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
        history = events[-1]["attempt_history"]
        assert [event["state"] for event in history] == ["retrying", "failed"]
        for event in history:
            timing = event["token_timing"]
            assert timing["token_iat_unix"] == issued
            assert timing["token_nbf_unix"] == issued - 5
            assert timing["application_creation_reference_unix"] == created
            assert timing["iat_minus_application_creation_seconds"] == issued - created
            assert timing["msal_token_source"] == "identity_provider"
            assert timing["timestamp_tolerance_applied"] is False
            assert timing["entra_response_date_unix"] > created
            assert encoded not in str(event)

    asyncio.run(run())


def test_unexpected_roles_are_rejected_even_for_a_current_token():
    with pytest.raises(ReadinessError, match="unexpected_token_roles"):
        application_token(
            token_fixture(["Policy.Read.All", "Directory.Read.All"]),
            TENANT,
            record_fixture(),
            Provider.GRAPH,
            {"Policy.Read.All"},
        )


def test_claims_alone_cannot_authorize_a_plan_without_an_approved_probe():
    permissions = plan([Domain.RESOURCE_PRINCIPAL])
    inspected = []

    class Client:
        token_timing_transport = SimpleNamespace(last_exchange=None)

        def acquire_token_for_client(self, scopes):
            self.token_timing_transport.last_exchange = {
                "broker_request_started_unix": time.time()
            }
            return {
                "access_token": token_fixture(["Application.Read.All"]),
                "token_source": "identity_provider",
            }

    async def no_probe(*_):
        pytest.fail("A targeted collector cannot be probed without an approved target")

    async def run():
        with pytest.raises(ReadinessError, match="readiness_probe_unavailable"):
            await wait_for_readiness(
                TENANT,
                record_fixture(),
                permissions,
                Client,
                lambda: True,
                inspected.append,
                probe=no_probe,
            )
        assert inspected[-1]["state"] == "failed"

    asyncio.run(run())
