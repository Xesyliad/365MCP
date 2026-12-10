import asyncio
import base64
import json
import time
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import pytest

from auditor.broker import Registration, create_broker
from auditor.exchange_preflight import SCOPE, TEST_TENANT, verify_delegated_token
from auditor.exchange_worker_http import preflight_payload

APP, OPERATOR = UUID(int=9), UUID(int=10)
HOST = "https://audit.example.invalid"
KEY = "a" * 64


def access_token(**overrides):
    claims = {
        "aud": "https://outlook.office365.com",
        "tid": str(TEST_TENANT),
        "oid": str(OPERATOR),
        "appid": str(APP),
        "iss": f"https://sts.windows.net/{TEST_TENANT}/",
        "exp": int(time.time()) + 600,
        "scp": "Exchange.Manage",
    } | overrides
    return (
        "x."
        + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        + ".x"
    )


@pytest.mark.parametrize(
    "override",
    [
        {"aud": "https://graph.microsoft.com"},
        {"tid": str(UUID(int=1))},
        {"oid": str(UUID(int=2))},
        {"scp": "Exchange.Manage Mail.Read"},
        {"scp": ""},
        {"exp": 1},
        {"appid": str(UUID(int=3))},
        {"nbf": 253402300799},
    ],
)
def test_preflight_rejects_wrong_access_claims(override):
    assert not verify_delegated_token(
        access_token(**override), TEST_TENANT, str(OPERATOR), APP
    )


@pytest.mark.parametrize(
    ("suffix", "expected"),
    [
        ("code=exchange", "exchange_preflight_complete"),
        ("error=consent_required", "consent_required"),
        ("error=interaction_required", "interaction_required"),
        ("code=wrong-operator", "exchange_authorization_failed"),
    ],
)
def test_preflight_two_redirects_without_provisioning(suffix, expected):
    requests = []
    worker_calls = []

    class Identity:
        def initiate_auth_code_flow(self, scopes, **params):
            requests.append((scopes, params["prompt"]))
            number = len(requests)
            return {
                "state": f"state{number}",
                "auth_uri": f"https://login.microsoftonline.com/{TEST_TENANT}/oauth2/v2.0/authorize",
            }

        def acquire_token_by_auth_code_flow(self, flow, query):
            return {
                "id_token_claims": {
                    "aud": str(APP),
                    "tid": str(TEST_TENANT),
                    "iss": f"https://login.microsoftonline.com/{TEST_TENANT}/v2.0",
                    "oid": str(UUID(int=11))
                    if query["code"] == "wrong-operator"
                    else str(OPERATOR),
                    "preferred_username": "synthetic@example.invalid",
                },
                "access_token": access_token(),
            }

    async def worker(*args):
        worker_calls.append(args)
        return {"tenant_id": str(TEST_TENANT), "status": "read_only_discovery_observed"}

    async def run():
        app = create_broker(
            Registration(
                client_id=APP,
                home_tenant_id=TEST_TENANT,
                redirect_uri=HOST + "/oauth/callback",
            ),
            KEY,
            lambda _: Identity(),
            exchange_worker=worker,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=HOST,
            headers={"Authorization": f"Bearer {KEY}"},
        ) as client:
            collection = f"/internal/{TEST_TENANT}/sessions"
            wrong = await client.post(
                f"/internal/{UUID(int=7)}/sessions", json={"exchange_preflight": True}
            )
            assert wrong.status_code == 403
            result = await client.post(collection, json={"exchange_preflight": True})
            assert result.status_code == 201
            row = result.json()
            session = f"{collection}/{row['session_id']}"
            launch = urlsplit(row["authorization_url"]).path
            assert (await client.get(launch)).status_code == 200
            assert (await client.post(launch)).status_code == 303
            silent = await client.get("/oauth/callback?state=state1&code=identity")
            assert silent.status_code == 303
            assert len(silent.headers.get_list("set-cookie")) == 2
            assert (
                await client.get("/oauth/callback?state=state1&code=identity")
            ).status_code == 400
            assert (
                await client.get("/oauth/callback?state=state2&" + suffix)
            ).status_code == 200
            for _ in range(20):
                status = (await client.get(session)).json()
                if status["state"] != "exchange_discovery_running":
                    break
                await asyncio.sleep(0.01)
            assert status["state"] == expected and not status["live_audit_authorized"]
            assert status["cleanup"] is None
            assert "access_token" not in json.dumps(status)
            assert (
                await client.post(
                    session + "/approve", json={"domains": ["entra.security_defaults"]}
                )
            ).status_code == 409
            assert requests == [([], "login"), ([SCOPE], "none")]
            assert len(worker_calls) == (
                1 if expected == "exchange_preflight_complete" else 0
            )

    asyncio.run(run())


def test_worker_payload_only_accepts_exact_scope():
    body = {
        "tenant_id": str(TEST_TENANT),
        "upn": "fixture@example.invalid",
        "access_token": "synthetic",
        "role_group_id": None,
    }
    assert json.loads(preflight_payload(body)) == body
    with pytest.raises(ValueError):
        preflight_payload(body | {"command": "Set-TransportConfig"})
    with pytest.raises(ValueError):
        preflight_payload(body | {"tenant_id": str(UUID(int=1))})
