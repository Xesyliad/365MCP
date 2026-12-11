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
                    "oid": str(TENANT)
                    if response["code"] != "invalid-oid"
                    else "invalid",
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
            assert (
                await client.post(
                    endpoint, json={"oid": str(OTHER), "tid": str(TENANT)}
                )
            ).status_code == 400
            started = (await client.post(endpoint)).json()
            assert "verified_identity" not in started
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
            assert verified.json()["verified_identity"] == {
                "oid": str(TENANT),
                "tid": str(TENANT),
            }
            assert "must-stay-private" not in verified.text
            assert "genuine" not in verified.text
            second = (await client.post(endpoint)).json()
            await client.post(urlsplit(second["authorization_url"]).path)
            issued_tenant = OTHER
            assert (await client.get(prefix + "wrong-tenant")).status_code == 400
            assert (await client.get(f"{endpoint}/{second['session_id']}")).json()[
                "state"
            ] == "failed"
            invalid = (await client.post(endpoint)).json()
            await client.post(urlsplit(invalid["authorization_url"]).path)
            issued_tenant = TENANT
            assert (await client.get(prefix + "invalid-oid")).status_code == 400
            failed = (await client.get(f"{endpoint}/{invalid['session_id']}")).json()
            assert "verified_identity" not in failed
            cancelled = (await client.delete(status)).json()
            assert cancelled["state"] == "cancelled"
            assert "verified_identity" not in cancelled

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


def test_public_approval_tracks_safe_diagnostics_and_canonicalizes_referral(
    tmp_path, monkeypatch, caplog
):
    from types import SimpleNamespace

    from auditor.provisioning import Journal
    from auditor.server import OAuthIngress

    class Identity:
        def initiate_auth_code_flow(self, scopes, **kwargs):
            return {
                "state": "synthetic-oauth-state",
                "auth_uri": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
            }

    broker = create_broker(
        REGISTRATION,
        KEY,
        lambda _: Identity(),
        journal=Journal(tmp_path / "journal.sqlite"),
    )
    browser_front = OAuthIngress(
        None, SimpleNamespace(host="127.0.0.1", port=8443), "audit.example.invalid"
    )
    client_type = httpx.AsyncClient

    async def run():
        async with (
            client_type(
                transport=httpx.ASGITransport(app=broker), base_url="http://broker:8080"
            ) as internal,
            client_type(
                transport=httpx.ASGITransport(app=browser_front),
                base_url="https://audit.example.invalid",
            ) as browser,
        ):
            monkeypatch.setattr(
                "auditor.server.httpx.AsyncClient",
                lambda **options: client_type(
                    transport=httpx.ASGITransport(app=broker), **options
                ),
            )
            started = (
                await internal.post(
                    f"/internal/{TENANT}/sessions",
                    headers={"Authorization": f"Bearer {KEY}"},
                    json={"audit_profile": "comprehensive"},
                )
            ).json()
            launch = urlsplit(started["authorization_url"]).path
            tagged = launch + "?utm_source=chatgpt.com"
            for method in ("GET", "HEAD"):
                clean = await browser.request(method, tagged)
                assert clean.status_code == 303 and clean.headers["location"] == launch
                assert clean.headers["cache-control"] == "no-store"
                assert clean.headers["referrer-policy"] == "no-referrer"
            assert (await browser.post(tagged)).status_code == 400
            assert (
                await browser.get(tagged + "&other=secret-query")
            ).status_code == 400
            rendered = await browser.get(tagged, follow_redirects=True)
            assert rendered.status_code == 200
            assert '<form method="post">' in rendered.text
            assert (await browser.head(launch)).status_code == 200
            redirect = await browser.post(launch)
            assert redirect.status_code == 303
            assert (
                redirect.headers["location"]
                == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize"
            )
            assert (await browser.post(launch)).status_code == 404
            assert redirect.headers["x-365mcp-request-id"] in caplog.text
            callback = await browser.get(
                "/oauth/callback?state=fake-secret-state&code=fake-secret-code"
            )
            assert callback.status_code == 400

            assert (
                "canonical_launch" in caplog.text
                and "microsoft_redirect" in caplog.text
            )
            assert "state_or_browser_binding_invalid" in caplog.text
            assert started["session_id"] in caplog.text
            assert launch.rsplit("/", 1)[-1] not in caplog.text
            assert "secret-query" not in caplog.text
            assert (
                "fake-secret-code" not in caplog.text
                and "fake-secret-state" not in caplog.text
            )

    with caplog.at_level("INFO", logger="uvicorn.error"):
        asyncio.run(run())


def test_broker_starts_one_explicit_workload_approval_without_writes(tmp_path):
    from auditor.provisioning import Journal

    journal = Journal(tmp_path / "journal.sqlite")
    broker = create_broker(REGISTRATION, KEY, lambda _: None, journal=journal)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=broker),
            base_url="https://audit.example.invalid",
            headers={"Authorization": f"Bearer {KEY}"},
        ) as browser:
            root = f"/internal/{TENANT}/sessions"
            assert (
                await browser.post(root, json={"workloads": ["exchange"]})
            ).status_code == 400
            response = await browser.post(
                root,
                json={"workloads": ["sharepoint_onedrive", "licensing", "licensing"]},
            )
            assert response.status_code == 201
            started = response.json()
            assert started["state"] == "awaiting_approval"
            assert started["live_audit_authorized"] is False
            assert started["approved_domains"] == [
                "m365.service_entitlements",
                "sharepoint.tenant_settings",
            ]
            assert [p["permission"] for p in started["permission_plan"]] == [
                "LicenseAssignment.Read.All",
                "SharePointTenantSettings.Read.All",
            ]
            approval = await browser.get(started["authorization_url"])
            assert approval.status_code == 200
            assert "SharePointTenantSettings.Read.All" in approval.text
            assert "LicenseAssignment.Read.All" in approval.text
            assert journal.get(TENANT, UUID(started["session_id"])) is None
            closed = await browser.delete(f"{root}/{started['session_id']}")
            assert closed.json()["state"] == "cancelled"

    asyncio.run(run())


def test_graph_reconcile_rejects_pending_exchange_binding(tmp_path):
    from auditor.provisioning import Journal

    journal = Journal(tmp_path / "journal.sqlite")
    identifier = UUID(int=18)
    journal.put(
        TENANT,
        identifier,
        {
            "state": "cleanup_pending",
            "operator": str(TENANT),
            "exchange": {"state": "reconciliation_required"},
        },
    )
    broker = create_broker(REGISTRATION, KEY, lambda _: None, journal=journal)

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=broker),
            base_url="https://audit.example.invalid",
            headers={"Authorization": f"Bearer {KEY}"},
        ) as client:
            response = await client.post(
                f"/internal/{TENANT}/sessions/{identifier}/reconcile"
            )
            assert response.status_code == 409
            assert response.json() == {
                "error": "exchange_reconciliation_requires_workload_administrator"
            }
            assert journal.get(TENANT, identifier)["state"] == "cleanup_pending"

    asyncio.run(run())
