import asyncio
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, Field, JsonValue

from auditor.registry import REGISTRY, Domain

GRAPH = "https://graph.microsoft.com"
MAX_PAGE_BYTES = 512 * 1024
MAX_PAGES = 6


class Evidence(BaseModel):
    object_id: UUID
    request_id: UUID | None
    collected_at: datetime
    configured: dict[str, JsonValue]


class Collection(BaseModel):
    tenant_id: UUID
    domain: Domain
    workload: str
    source: str
    api_version: Literal["v1.0"] = "v1.0"
    required_permission: str
    started_at: datetime
    freshness: Literal["live"] = "live"
    status: Literal["complete", "partial", "unavailable"] = "unavailable"
    limitation: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class GraphFailure(Exception):
    pass


def correlation(value: str | None) -> UUID | None:
    try:
        return UUID(value) if value else None
    except ValueError:
        return None


def next_url(value: object, path: str) -> httpx.URL:
    if not isinstance(value, str) or len(value) > 8192:
        raise GraphFailure("invalid_continuation")
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, ValueError):
        raise GraphFailure("invalid_continuation") from None
    if (
        url.scheme,
        url.host,
        url.port,
        url.userinfo,
        url.fragment,
        url.raw_path.split(b"?")[0],
    ) != (
        "https",
        "graph.microsoft.com",
        None,
        b"",
        "",
        path.encode(),
    ):
        raise GraphFailure("invalid_continuation")
    # Cursor query is opaque but must not be able to expand the selected resource.
    keys = list(url.params.multi_items())
    safe = {"$skiptoken", "$skip", "$top"}
    if any(key not in safe for key, _ in keys) or len({key for key, _ in keys}) != len(
        keys
    ):
        raise GraphFailure("invalid_continuation")
    return url


def projection(domain: Domain, item: dict) -> dict:
    settings = {}
    if domain is Domain.CONDITIONAL_ACCESS:
        state = item.get("state")
        if state in ("enabled", "disabled", "enabledForReportingButNotEnforced"):
            settings["state"] = state
        grants = item.get("grantControls")
        if isinstance(grants, dict):
            controls = grants.get("builtInControls")
            if isinstance(controls, list):
                settings["builtInControls"] = [
                    control
                    for control in controls
                    if control
                    in (
                        "block",
                        "mfa",
                        "compliantDevice",
                        "domainJoinedDevice",
                        "approvedApplication",
                        "compliantApplication",
                        "passwordChange",
                    )
                ]
        conditions = item.get("conditions")
        users = conditions.get("users") if isinstance(conditions, dict) else None
        if isinstance(users, dict):
            for field in (
                "includeGroups",
                "excludeGroups",
                "includeRoles",
                "excludeRoles",
            ):
                values = users.get(field)
                if isinstance(values, list):
                    settings[field] = [
                        str(identifier)
                        for value in values[:100]
                        if isinstance(value, str) and (identifier := correlation(value))
                    ]
    elif (
        domain is Domain.DEVICE_COMPLIANCE
        and type(item.get("passwordRequired")) is bool
    ):
        settings["passwordRequired"] = item["passwordRequired"]
    return settings


class Graph:
    def __init__(self, token: Callable[[], str], transport=None):
        self.token = token
        self.transport = transport
        self.token_task: asyncio.Task[str] | None = None

    async def token_for_collection(self) -> str:
        if self.token_task is None or self.token_task.done():
            self.token_task = asyncio.create_task(asyncio.to_thread(self.token))
        return await asyncio.shield(self.token_task)

    async def page(self, client, url):
        for attempt in range(3):
            async with client.stream("GET", url) as response:
                if response.status_code == 200:
                    if (
                        response.headers.get("content-encoding", "identity")
                        != "identity"
                    ):
                        raise GraphFailure("unsupported_response_encoding")
                    body = bytearray()
                    async for chunk in response.aiter_raw(chunk_size=16384):
                        body.extend(chunk)
                        if len(body) > MAX_PAGE_BYTES:
                            raise GraphFailure("page_size_limit")
                    try:
                        return json.loads(body), correlation(
                            response.headers.get("request-id")
                        )
                    except (ValueError, RecursionError):
                        raise GraphFailure("invalid_response") from None
                if response.status_code in (401, 403):
                    raise GraphFailure("permission_or_service_access_denied")
                if response.status_code not in (429, 502, 503, 504) or attempt == 2:
                    raise GraphFailure(f"upstream_http_{response.status_code}")
                retry = response.headers.get("retry-after", str(2**attempt))
                if (
                    not retry.isascii()
                    or not retry.isdecimal()
                    or len(retry) > 2
                    or int(retry) > 5
                ):
                    raise GraphFailure("upstream_retry_deferred")
            await asyncio.sleep(int(retry))

    async def collect(
        self, tenant: UUID, domain: Domain, limit: int, object_id: UUID | None
    ):
        collector = REGISTRY[domain]
        result = Collection(
            tenant_id=tenant,
            domain=domain,
            workload=collector.workload,
            source=f"{GRAPH}{collector.path}",
            required_permission=collector.permission,
            started_at=datetime.now(UTC),
        )
        url = httpx.URL(result.source)
        seen = set()
        pages_read = 0
        try:
            async with asyncio.timeout(30):
                try:
                    token = await self.token_for_collection()
                except Exception:  # noqa: BLE001 - never expose authentication diagnostics
                    raise GraphFailure("token_unavailable") from None
                async with httpx.AsyncClient(
                    transport=self.transport,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=httpx.Timeout(6, connect=3),
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept-Encoding": "identity",
                    },
                ) as client:
                    for _ in range(MAX_PAGES):
                        if url in seen:
                            raise GraphFailure("continuation_cycle")
                        seen.add(url)
                        page, request_id = await self.page(client, url)
                        if not isinstance(page, dict) or not isinstance(
                            page.get("value"), list
                        ):
                            raise GraphFailure("invalid_response")
                        pages_read += 1
                        for item in page["value"]:
                            if not isinstance(item, dict) or not isinstance(
                                item.get("id"), str
                            ):
                                raise GraphFailure("invalid_object_id")
                            identifier = correlation(item["id"])
                            if identifier is None:
                                raise GraphFailure("invalid_object_id")
                            if object_id is not None and identifier != object_id:
                                continue
                            if len(result.evidence) == limit:
                                raise GraphFailure("result_limit")
                            result.evidence.append(
                                Evidence(
                                    object_id=identifier,
                                    request_id=request_id,
                                    collected_at=datetime.now(UTC),
                                    configured=projection(domain, item),
                                )
                            )
                            if object_id is not None:
                                result.status = "complete"
                                return result
                        continuation = page.get("@odata.nextLink")
                        if continuation is None:
                            result.status = "complete"
                            return result
                        url = next_url(continuation, collector.path)
                    raise GraphFailure("page_limit")
        except (TimeoutError, httpx.HTTPError):
            result.limitation = "upstream_transport_failure"
        except GraphFailure as failure:
            result.limitation = str(failure)
        result.status = "partial" if result.evidence or pages_read else "unavailable"
        return result
