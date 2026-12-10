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
                "auth_uri": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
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
            assert (await client.head(launch)).status_code == 200
            page = await client.get(launch)
            assert page.status_code == 200
            assert '<form method="post">' in page.text and "<script" not in page.text
            form_action = next(
                directive.strip().split()[1:]
                for directive in page.headers["content-security-policy"].split(";")
                if directive.strip().startswith("form-action ")
            )
            assert form_action == ["'self'", "https://login.microsoftonline.com"]
            assert (await client.get(launch)).status_code == 200
            response = await client.post(launch, follow_redirects=False)
            assert response.headers["location"] == (
                f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize"
            )
            assert response.status_code == 303 and any(
                name.startswith(COOKIE) for name in response.cookies
            )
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
            await client.post(urlsplit(second["authorization_url"]).path)
            issued_tenant = OTHER
            assert (await client.get(prefix + "wrong-tenant")).status_code == 400
            assert (await client.get(f"{endpoint}/{second['session_id']}")).json()[
                "state"
            ] == "failed"
            assert (await client.delete(status)).json()["state"] == "cancelled"

    asyncio.run(run())


def test_concurrent_sessions_have_independent_launches_and_expire(monkeypatch):
    from types import SimpleNamespace

    import auditor.broker as broker_module

    now = [1000]
    monkeypatch.setattr(
        broker_module, "time", SimpleNamespace(monotonic=lambda: now[0])
    )

    class Microsoft:
        def initiate_auth_code_flow(self, *_args, **_kwargs):
            return {
                "state": "synthetic",
                "auth_uri": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
            }

    async def run():
        app = create_broker(REGISTRATION, KEY, lambda tenant: Microsoft())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://audit.example.invalid",
            headers={"Authorization": f"Bearer {KEY}"},
        ) as client:
            endpoint = f"/internal/{TENANT}/sessions"
            first, second = await asyncio.gather(
                client.post(endpoint), client.post(endpoint)
            )
            assert first.json()["session_id"] != second.json()["session_id"]
            first_launch = urlsplit(first.json()["authorization_url"]).path
            second_launch = urlsplit(second.json()["authorization_url"]).path
            assert (await client.post(first_launch)).status_code == 303
            assert (await client.get(second_launch)).status_code == 200
            now[0] += broker_module.TTL + 1
            assert (await client.post(second_launch)).status_code == 404
            assert (
                await client.get(endpoint + "/" + first.json()["session_id"])
            ).status_code == 404

    asyncio.run(run())


def test_persisted_timing_is_exposed_only_within_tenant_scope(tmp_path, monkeypatch):
    from auditor import broker as broker_module
    from auditor.provisioning import Journal

    journal = Journal(tmp_path / "cleanup.sqlite3")
    revision = "a1" * 20
    monkeypatch.setattr(broker_module, "build_revision", lambda: revision)
    record = {
        "state": "cleaned",
        "operator": "synthetic",
        "application_name": "365MCP-Audit-test",
        "permission_readiness": {
            "state": "failed",
            "token_timing": {
                "token_iat_unix": 10,
                "application_creation_reference_unix": 11,
            },
        },
    }
    journal.put(TENANT, OTHER, record)

    async def run():
        broker = create_broker(REGISTRATION, KEY, lambda tenant: None, journal=journal)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=broker),
            base_url="https://audit.example.invalid",
        ) as client:
            headers = {"Authorization": f"Bearer {KEY}"}
            assert (await client.get("/internal/build")).status_code == 401
            assert (await client.get("/internal/build", headers=headers)).json() == {
                "revision": revision
            }
            endpoint = f"/internal/{TENANT}/sessions/{OTHER}"
            state = (await client.get(endpoint, headers=headers)).json()
            assert state["permission_readiness"] == record["permission_readiness"]
            assert state["live_audit_authorized"] is False
            assert (
                await client.get(f"/internal/{OTHER}/sessions/{OTHER}", headers=headers)
            ).status_code == 404

    asyncio.run(run())


def test_profile_has_one_explicit_browser_approval_without_writes(tmp_path):
    from auditor.profiles import profile_domains
    from auditor.provisioning import ELEVATED_SCOPES, Journal, plan

    calls = []

    class Microsoft:
        def initiate_auth_code_flow(self, scopes, **kwargs):
            calls.append(set(scopes))
            return {
                "state": "synthetic-profile-state",
                "auth_uri": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
            }

    async def run():
        journal = Journal(tmp_path / "journal.sqlite")
        app = create_broker(
            REGISTRATION, KEY, lambda tenant: Microsoft(), journal=journal
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://audit.example.invalid",
            headers={"Authorization": f"Bearer {KEY}"},
        ) as client:
            endpoint = f"/internal/{TENANT}/sessions"
            response = await client.post(
                endpoint, json={"audit_profile": "comprehensive"}
            )
            assert response.status_code == 201
            started = response.json()
            assert started["state"] == "awaiting_approval"
            assert not started["live_audit_authorized"]
            assert started["permission_plan"] == plan(profile_domains("comprehensive"))
            launch = started["authorization_url"]
            preview = await client.get(launch)
            assert preview.status_code == 200
            assert all(
                row["permission"] in preview.text for row in started["permission_plan"]
            )
            assert calls == []
            redirect = await client.post(launch)
            assert redirect.status_code == 303
            assert calls == [set(ELEVATED_SCOPES)]
            assert (await client.post(launch)).status_code == 404
            assert not (await client.get(f"{endpoint}/{started['session_id']}")).json()[
                "live_audit_authorized"
            ]
            assert journal.get(TENANT, UUID(started["session_id"])) is None

    asyncio.run(run())
