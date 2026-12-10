import asyncio
from types import SimpleNamespace
from uuid import UUID

import httpx
import pytest

from auditor.lease import AuditLease
from auditor.provisioning import Journal, MicrosoftOperations, plan
from auditor.registry import Domain
from auditor.server import create_app

TENANT, SESSION, ADMIN, APP, CLIENT, SP, RESOURCE, ROLE = [
    UUID(int=n) for n in range(1, 9)
]


def test_catalogue_and_partial_provision_cleanup_survive_restart(tmp_path):
    permissions = plan(
        [Domain.CONDITIONAL_ACCESS, Domain.CONDITIONAL_ACCESS, Domain.NAMED_LOCATIONS]
    )
    assert len(permissions) == 1
    assert set(permissions[0]["domains"]) == {
        Domain.CONDITIONAL_ACCESS,
        Domain.NAMED_LOCATIONS,
    }
    with pytest.raises(ValueError):
        plan(["Application.ReadWrite.All"])

    state = {
        f"applications/{APP}": {"id": str(APP), "appId": str(CLIENT)},
        f"servicePrincipals/{SP}": {"id": str(SP), "appId": str(CLIENT)},
    }
    deleted = []
    expected = permissions[0]["resource_app_id"]

    def handler(request):
        path = request.url.path.removeprefix("/v1.0/")
        if request.method == "POST" and path == "applications":
            return httpx.Response(201, json=state[f"applications/{APP}"])
        if request.method == "POST" and path == "servicePrincipals":
            return httpx.Response(201, json=state[f"servicePrincipals/{SP}"])
        if request.method == "POST":
            return httpx.Response(503)
        if request.method == "DELETE":
            deleted.append(path)
            state.pop(path)
            return httpx.Response(204)
        if path.startswith("servicePrincipals("):
            return httpx.Response(
                200,
                json={
                    "id": str(RESOURCE),
                    "appId": expected,
                    "appRoles": [
                        {
                            "id": str(ROLE),
                            "value": "Policy.Read.All",
                            "isEnabled": True,
                            "allowedMemberTypes": ["Application"],
                        }
                    ],
                },
            )
        return (
            httpx.Response(200, json=state[path])
            if path in state
            else httpx.Response(404)
        )

    journal = Journal(tmp_path / "cleanup.db")
    assert journal.get(TENANT, SESSION) is None
    with MicrosoftOperations("synthetic", httpx.MockTransport(handler)) as graph:
        with pytest.raises(ValueError, match="503"):
            graph.provision(TENANT, SESSION, permissions, journal, str(ADMIN))
        restarted = Journal(journal.path)
        restarted.recover()
        assert restarted.get(TENANT, SESSION)["state"] == "cleanup_pending"
        assert restarted.get(ADMIN, SESSION) is None
        state[f"servicePrincipals/{SP}"]["appId"] = str(ADMIN)
        with pytest.raises(ValueError, match="identity mismatch"):
            graph.cleanup(TENANT, SESSION, restarted)
        assert deleted == []
        state[f"servicePrincipals/{SP}"]["appId"] = str(CLIENT)
        assert graph.cleanup(TENANT, SESSION, restarted)
        assert set(deleted) == {f"applications/{APP}", f"servicePrincipals/{SP}"}
        assert graph.cleanup(TENANT, SESSION, restarted)
        assert "private_key" not in str(restarted.get(TENANT, SESSION))


def test_lease_rejects_identity_only_cross_tenant_and_unapproved_collector(monkeypatch):
    status = {
        "tenant_id": str(TENANT),
        "session_id": str(SESSION),
        "live_audit_authorized": False,
        "approved_domains": [Domain.CONDITIONAL_ACCESS],
    }

    async def response(self, method="GET"):
        return status

    monkeypatch.setattr(AuditLease, "request", response)
    graph = AuditLease(TENANT, SESSION, "x")

    async def check():
        with pytest.raises(ValueError, match="session_no_longer_authorized"):
            await graph.collect(TENANT, Domain.CONDITIONAL_ACCESS, 1, None)
        status["live_audit_authorized"] = True
        with pytest.raises(ValueError, match="collector_outside_approved_scope"):
            await graph.collect(TENANT, Domain.APPLICATIONS, 1, None)
        with pytest.raises(ValueError, match="session_tenant_mismatch"):
            await graph.collect(ADMIN, Domain.CONDITIONAL_ACCESS, 1, None)

    asyncio.run(check())


def test_interactive_server_requires_broker_and_no_legacy_fallback():
    tenant = SimpleNamespace(tenant_id=TENANT, job_retention_seconds=600)
    with pytest.raises(ValueError, match="requires the broker"):
        create_app(tenant, None)


@pytest.mark.parametrize("timeout", [False, True])
def test_browser_approval_provisions_only_after_second_callback_and_cleans(
    tmp_path, timeout
):
    from urllib.parse import urlsplit

    from auditor.broker import Registration, create_broker
    from auditor.provisioning import ELEVATED_SCOPES

    registration = Registration(
        client_id=CLIENT,
        home_tenant_id=TENANT,
        redirect_uri="https://audit.example.invalid/oauth/callback",
    )
    journal = Journal(tmp_path / "lifecycle.db")
    events = []

    class Identity:
        def initiate_auth_code_flow(self, scopes, **_):
            return {
                "state": "approved" if scopes else "identity",
                "auth_uri": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
            }

        def acquire_token_by_auth_code_flow(self, flow, response):
            assert flow["state"] == response["state"]
            return {
                "id_token_claims": {
                    "tid": str(TENANT),
                    "oid": str(ADMIN),
                    "aud": str(CLIENT),
                    "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
                },
                "access_token": "broker-secret",
                "scope": " ".join(ELEVATED_SCOPES),
                "expires_in": 3600,
            }

    import base64
    import json
    import time
    from datetime import UTC, datetime

    issued = int(time.time())
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "iss": f"https://sts.windows.net/{TENANT}/",
                "tid": str(TENANT),
                "aud": "https://graph.microsoft.com",
                "appid": str(CLIENT),
                "roles": ["Policy.Read.All"],
                "iat": issued,
                "exp": issued + 3600,
            }
        ).encode()
    ).decode()
    sample_token = f"synthetic.{payload}.signature"

    async def readiness(_, __, ___, make, active, publish, *, deadline):
        assert active()
        if timeout:
            publish({"state": "checking", "attempt": 1, "attempt_history": []})
            raise TimeoutError
        publish({"state": "ready", "attempt": 1})
        return make()

    class AuditIdentity:
        def acquire_token_for_client(self, scopes):
            assert scopes == ["https://graph.microsoft.com/.default"]
            return {"access_token": sample_token}

    class Microsoft:
        def __init__(self, token):
            assert token == "broker-secret"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def provision(self, tenant, session, permissions, store, operator):
            assert tenant == TENANT and operator == str(ADMIN)
            assert [entry["permission"] for entry in permissions] == ["Policy.Read.All"]
            events.append("provisioned")
            record = {
                "state": "ready",
                "operator": operator,
                "app_client_id": str(CLIENT),
                "application_name": "365MCP-Audit-test",
                "credential_expires_at": "tomorrow",
                "created_at": datetime.fromtimestamp(issued, UTC).isoformat(),
            }
            store.put(tenant, session, record)
            return record, {"private_key": "synthetic"}

        def cleanup(self, tenant, session, store):
            events.append("cleaned")
            record = store.get(tenant, session)
            store.put(tenant, session, record | {"state": "cleaned"})
            return True

    async def run():
        app = create_broker(
            registration,
            "a" * 64,
            lambda _: Identity(),
            journal=journal,
            make_audit_client=lambda *_: AuditIdentity(),
            microsoft=Microsoft,
            readiness_check=readiness,
        )
        headers = {"Authorization": f"Bearer {'a' * 64}"}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="https://audit.example.invalid",
            headers=headers,
        ) as browser:
            root = f"/internal/{TENANT}/sessions"
            identity = (await browser.post(root)).json()
            base = f"{root}/{identity['session_id']}"
            tokens = base + "/tokens/microsoft_graph"
            assert (await browser.post(tokens)).status_code == 403
            await browser.post(urlsplit(identity["authorization_url"]).path)
            assert (
                await browser.get("/oauth/callback?code=identity&state=identity")
            ).status_code == 200
            assert (await browser.post(tokens)).status_code == 403
            approved = (
                await browser.post(
                    base + "/approve", json={"domains": [Domain.CONDITIONAL_ACCESS]}
                )
            ).json()
            approval_page = await browser.get(
                urlsplit(approved["authorization_url"]).path
            )
            assert "Policy.Read.All" in approval_page.text
            assert not events
            await browser.post(urlsplit(approved["authorization_url"]).path)
            assert not events
            assert (
                await browser.get("/oauth/callback?code=approved&state=approved")
            ).status_code == 200
            for _ in range(100):
                state = (await browser.get(base)).json()
                if state["state"] == ("cleaned" if timeout else "ready"):
                    break
                await asyncio.sleep(0.01)
            if timeout:
                assert not state["live_audit_authorized"]
                assert state["state"] == "cleaned"
                assert (
                    state["permission_readiness"]["reason"]
                    == "permission_readiness_deadline"
                )
                assert (
                    state["permission_readiness"]["attempt_history"][-1]["attempt"] == 1
                )
                assert (await browser.post(tokens)).status_code == 403
                assert events == ["provisioned", "cleaned"]
                return
            assert state["live_audit_authorized"]
            assert "broker-secret" not in str(state)
            assert (await browser.post(tokens)).json()["access_token"] == sample_token
            closed = (await browser.delete(base)).json()
            assert (
                closed["state"] == "cleaned" and closed["cleanup"]["state"] == "cleaned"
            )
            assert (await browser.post(tokens)).status_code == 403
            assert events == ["provisioned", "cleaned"]

    asyncio.run(run())


def test_certificate_unique_and_valid_for_exactly_twenty_four_hours():
    import base64
    from datetime import UTC, datetime, timedelta

    from cryptography import x509

    from auditor.provisioning import certificate

    issued = datetime.now(UTC).replace(microsecond=0)
    first, encoded, expiry = certificate("synthetic-audit", issued)
    second, _, _ = certificate("synthetic-audit", issued)
    public = x509.load_der_x509_certificate(base64.b64decode(encoded))
    assert first["thumbprint"] != second["thumbprint"]
    assert public.not_valid_before_utc == issued
    assert public.not_valid_after_utc == expiry == issued + timedelta(hours=24)
