import asyncio
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from auditor.broker import COOKIE, Registration, create_broker

TENANT = UUID(int=1)
OTHER = UUID(int=2)
REGISTRATION = Registration(
    client_id=UUID(int=3),
    home_tenant_id=TENANT,
    redirect_uri="https://audit.example.invalid/oauth/callback",
)
KEY = "a" * 64


def test_broker_scope_browser_binding_replay_and_tenant_claims():
    issued_tenant = TENANT
    exchanges = []

    class Microsoft:
        def initiate_auth_code_flow(self, scopes, **kwargs):
            assert scopes == []
            assert kwargs["redirect_uri"] == REGISTRATION.redirect_uri
            return {
                "state": "synthetic-state",
                "auth_uri": "https://login.microsoftonline.com/example",
            }

        def acquire_token_by_auth_code_flow(self, flow, response):
            assert flow["state"] == response["state"]
            exchanges.append(response["code"])
            return {
                "id_token_claims": {
                    "tid": str(issued_tenant),
                    "aud": str(REGISTRATION.client_id),
                    "oid": "synthetic-subject",
                    "iss": f"https://login.microsoftonline.com/{issued_tenant}/v2.0",
                },
                "access_token": "must-stay-private",
            }

    async def run():
        nonlocal issued_tenant
        app = create_broker(REGISTRATION, KEY, lambda tenant: Microsoft())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://audit.example.invalid",
            headers={"Authorization": f"Bearer {KEY}"},
        ) as client:
            endpoint = f"/internal/{TENANT}/sessions"
            denied = await client.post(
                endpoint, headers={"Authorization": "Bearer false"}
            )
            assert denied.status_code == 401
            started = (await client.post(endpoint)).json()
            session_id = started["session_id"]
            status = f"{endpoint}/{session_id}"
            assert (
                await client.get(f"/internal/{OTHER}/sessions/{session_id}")
            ).status_code == 404
            launch = urlsplit(started["authorization_url"]).path
            response = await client.get(launch)
            assert response.status_code == 303 and COOKIE in response.cookies
            assert (await client.get(launch)).status_code == 404
            prefix = "/oauth/callback?state=synthetic-state&code="
            assert (
                await client.get(
                    prefix + "forged", headers={"Cookie": f"{COOKIE}=wrong"}
                )
            ).status_code == 400
            assert exchanges == []
            assert (await client.get(prefix + "genuine")).status_code == 200
            assert (await client.get(prefix + "replay")).status_code == 400
            assert exchanges == ["genuine"]
            verified = await client.get(status)
            assert verified.json()["state"] == "identity_verified"
            assert verified.json()["live_audit_authorized"] is False
            assert "must-stay-private" not in verified.text
            second = (await client.post(endpoint)).json()
            await client.get(urlsplit(second["authorization_url"]).path)
            issued_tenant = OTHER
            assert (await client.get(prefix + "wrong-tenant")).status_code == 400
            assert (await client.get(f"{endpoint}/{second['session_id']}")).json()[
                "state"
            ] == "failed"
            assert (await client.delete(status)).json()["state"] == "cancelled"

    asyncio.run(run())
