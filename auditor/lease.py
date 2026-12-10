"""Per-session audit clients. No legacy credential is consulted by this boundary."""

from uuid import UUID

import httpx

from auditor.graph import Graph
from auditor.registry import Provider


class SessionError(ValueError):
    def __init__(self, reason, *, retryable=False):
        super().__init__(reason)
        self.retryable = retryable


class TargetScopeError(ValueError):
    pass


class BrokerTokenError(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.broker_token_failure = reason


class AuditLease(Graph):
    def __init__(self, tenant: UUID, session: UUID, broker_key: str):
        self.tenant = tenant
        self.session = session
        self.base = f"http://broker:8080/internal/{tenant}/sessions/{session}"
        self.headers = {"Authorization": f"Bearer {broker_key}"}
        super().__init__(
            lambda: self.acquire(Provider.GRAPH),
            endpoint_token=lambda: self.acquire(Provider.ENDPOINT),
        )

    def acquire(self, provider):
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=8) as client:
            try:
                result = client.post(
                    f"{self.base}/tokens/{provider}", headers=self.headers
                )
                result.raise_for_status()
                return result.json()["access_token"]
            except httpx.HTTPStatusError as error:
                reason = (
                    "broker_token_refresh_unavailable"
                    if error.response.status_code in {429, 500, 502, 503, 504}
                    else "broker_token_access_denied"
                )
                raise BrokerTokenError(reason) from None
            except (httpx.RequestError, ValueError, KeyError):
                raise BrokerTokenError("broker_token_refresh_unavailable") from None

    async def request(self, method="GET"):
        try:
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, timeout=15
            ) as client:
                result = await client.request(method, self.base, headers=self.headers)
                result.raise_for_status()
                return result.json()
        except httpx.HTTPStatusError as error:
            transient = error.response.status_code in {429, 500, 502, 503, 504}
            raise SessionError(
                "broker_session_status_unavailable"
                if transient
                else "broker_session_rejected",
                retryable=transient,
            ) from None
        except (httpx.RequestError, ValueError):
            raise SessionError(
                "broker_session_status_unavailable", retryable=True
            ) from None

    async def check(self, tenant, domains=()):
        if tenant != self.tenant:
            raise SessionError("session_tenant_mismatch")
        status = await self.request()
        if status.get("tenant_id") != str(tenant) or status.get("session_id") != str(
            self.session
        ):
            raise SessionError("session_identity_mismatch")
        if status.get("live_audit_authorized") is not True:
            raise SessionError("session_no_longer_authorized")
        if set(domains) - set(status.get("approved_domains") or []):
            raise TargetScopeError("collector_outside_approved_scope")

    async def collect(self, tenant, domain, *args, **kwargs):
        await self.check(tenant, [domain])
        result = await super().collect(tenant, domain, *args, **kwargs)
        await self.check(tenant, [domain])
        return result
