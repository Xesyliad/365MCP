"""Per-session audit clients. No legacy credential is consulted by this boundary."""

from uuid import UUID

import httpx

from auditor.graph import Graph
from auditor.registry import Provider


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
            result = client.post(f"{self.base}/tokens/{provider}", headers=self.headers)
            result.raise_for_status()
            return result.json()["access_token"]

    async def request(self, method="GET"):
        try:
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, timeout=15
            ) as client:
                result = await client.request(method, self.base, headers=self.headers)
                result.raise_for_status()
                return result.json()
        except (httpx.HTTPError, ValueError):
            raise ValueError("Audit session unavailable") from None

    async def check(self, tenant, domains=()):
        if tenant != self.tenant:
            raise ValueError("Audit session tenant mismatch")
        status = await self.request()
        if (
            status.get("tenant_id") != str(tenant)
            or status.get("session_id") != str(self.session)
            or status.get("live_audit_authorized") is not True
            or set(domains) - set(status.get("approved_domains") or [])
        ):
            raise ValueError(
                "A live authorized session covering the requested collectors is required"
            )

    async def collect(self, tenant, domain, *args, **kwargs):
        await self.check(tenant, [domain])
        result = await super().collect(tenant, domain, *args, **kwargs)
        await self.check(tenant, [domain])
        return result
