import asyncio
import json
import random
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Literal
from urllib.parse import quote
from uuid import UUID

import httpx
from pydantic import BaseModel, Field, JsonValue

from auditor.projection import IDENTIFIER, MAX_FIELDS_BYTES, configured
from auditor.registry import REGISTRY, Domain, Provider

MAX_PAGE_BYTES = 512 * 1024
MAX_PAGES = 6
HUNTING_URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
HUNTING_QUERY = (
    "DeviceInfo | where Timestamp >= ago(7d) "
    "| summarize arg_max(Timestamp, AadDeviceId, OSPlatform, OSBuild, OnboardingStatus, SensorHealthState) by DeviceId "
    "| top 51 by Timestamp desc "
    "| project DeviceId, Timestamp, AadDeviceId, OSPlatform, OSBuild, OnboardingStatus, SensorHealthState"
)


class Evidence(BaseModel):
    object_id: str
    request_id: UUID | None
    collected_at: datetime
    configured: dict[str, JsonValue]
    property_states: dict[str, str] = Field(default_factory=dict)
    redacted_fields: list[str] = Field(default_factory=list)
    truncated_fields: list[str] = Field(default_factory=list)
    untrusted_text: Literal[True] = True


class Collection(BaseModel):
    tenant_id: UUID
    domain: Domain
    workload: str
    source: str
    provider: Provider = Provider.GRAPH
    query_template: str | None = None
    lookback_days: int | None = None
    api_version: Literal["v1.0", "beta", "unversioned"] = "v1.0"
    required_permission: str
    started_at: datetime
    freshness: Literal["live"] = "live"
    status: Literal["complete", "partial", "unavailable"] = "unavailable"
    limitation: str | None = None
    schema_version: Literal["2.0"] = "2.0"
    completed_at: datetime | None = None
    projection: Literal["default", "summary", "selected"] = "default"
    selected_fields: list[str] = Field(default_factory=list)
    required_permissions: list[str] = Field(default_factory=list)
    request_ids: list[UUID] = Field(default_factory=list)
    api_access: Literal["observed", "unavailable", "unknown"] = "unknown"
    upstream_http_status: int | None = None
    upstream_error_code: str | None = None
    pages_read: int = 0
    continuation: str | None = None
    truncated: bool = False
    error: str | None = None
    evidence_category: str = "configured"
    inventory_complete: bool = False
    projected_properties_complete: bool = False
    duplicates_skipped: int = 0
    retryable: bool = False
    retry_after_seconds: float | None = None
    evidence_state: str = "unknown"
    licensing_and_access_notes: list[str] = Field(default_factory=list)
    unresolved_references: list[dict[str, JsonValue]] = Field(default_factory=list)
    metadata_cache_hit: bool = False
    evidence: list[Evidence] = Field(default_factory=list)


@dataclass(frozen=True)
class Cursor:
    scope: tuple
    url: httpx.URL
    offset: int
    expires: float
    ids: frozenset[str]
    visited: frozenset[httpx.URL]
    properties_incomplete: bool


class CollectionInputError(ValueError):
    """A collector target does not satisfy the registered route contract."""


class ContinuationError(ValueError):
    """A continuation is missing, expired, or scoped to a different target."""


class GraphFailure(Exception):
    def __init__(
        self,
        reason: str,
        request_id: UUID | None = None,
        *,
        retryable=False,
        retry_after=None,
        http_status=None,
        error_code=None,
    ):
        super().__init__(reason)
        self.request_id = request_id
        self.retryable = retryable
        self.retry_after = retry_after
        self.http_status = http_status
        self.error_code = error_code


async def graph_error_code(response):
    if response.headers.get("content-encoding", "identity") != "identity":
        return None
    if response.is_stream_consumed:
        body = response.content
        if len(body) > 16_384:
            return None
    else:
        body = bytearray()
        async for chunk in response.aiter_raw(chunk_size=4096):
            body.extend(chunk)
            if len(body) > 16_384:
                return None
    try:
        error = json.loads(body)
        code = error["error"]["code"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", code):
        return code
    return None


def correlation(value: str | None) -> UUID | None:
    try:
        return UUID(value) if value else None
    except ValueError:
        return None


def next_url(
    value: object,
    path: str,
    static_query: dict[str, str] | None = None,
    *,
    provider: Provider = Provider.GRAPH,
) -> httpx.URL:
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
        provider.host,
        None,
        b"",
        "",
        path.encode(),
    ):
        raise GraphFailure("invalid_continuation")
    # Cursor query is opaque but must not be able to expand the selected resource.
    keys = list(url.params.multi_items())
    static_query = static_query or {}
    safe = {"$skiptoken", "$skip", "$top"} | static_query.keys()
    if any(key in static_query and val != static_query[key] for key, val in keys):
        raise GraphFailure("invalid_continuation")
    if any(key not in url.params for key in static_query):
        raise GraphFailure("invalid_continuation")
    if any(key not in safe for key, _ in keys) or len({key for key, _ in keys}) != len(
        keys
    ):
        raise GraphFailure("invalid_continuation")
    if provider is Provider.ENDPOINT:
        skip = url.params.get("$skip")
        if skip is not None and not re.fullmatch(r"[0-9]{1,8}", skip):
            raise GraphFailure("invalid_continuation")
    return url


class Graph:
    def __init__(
        self,
        token: Callable[[], str],
        transport=None,
        *,
        endpoint_token: Callable[[], str] | None = None,
    ):
        self.tokens = {Provider.GRAPH: token}
        if endpoint_token is not None:
            self.tokens[Provider.ENDPOINT] = endpoint_token
        self.transport = transport
        self.cursors: dict[str, Cursor] = {}
        self.catalogues = {}
        self.requests = asyncio.Semaphore(8)
        self.intune_requests = asyncio.Semaphore(4)
        self.token_tasks: dict[Provider, asyncio.Task[str]] = {}
        self.endpoint_requests = asyncio.Semaphore(2)
        self.hunting_requests = asyncio.Semaphore(1)
        self.definitions = {}

    async def token_for_collection(self, provider: Provider = Provider.GRAPH) -> str:
        task = self.token_tasks.get(provider)
        if task is None or task.done():
            task = asyncio.create_task(asyncio.to_thread(self.tokens[provider]))
            self.token_tasks[provider] = task
        return await asyncio.shield(task)

    async def read_page(self, client, url, max_bytes):
        hunting = str(url) == HUNTING_URL
        options = {"json": {"query": HUNTING_QUERY}} if hunting else {}
        async with client.stream(
            "POST" if hunting else "GET", url, **options
        ) as response:
            request_id = correlation(response.headers.get("request-id"))
            status = response.status_code
            if status == 200:
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise GraphFailure("unsupported_response_encoding", request_id)
                body = bytearray()
                async for chunk in response.aiter_raw(chunk_size=16384):
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise GraphFailure("page_size_limit", request_id)
                try:
                    return json.loads(body), request_id
                except (ValueError, RecursionError):
                    raise GraphFailure("invalid_response", request_id) from None
            code = await graph_error_code(response)
            if status in (401, 403):
                raise GraphFailure(
                    "permission_or_service_access_denied",
                    request_id,
                    http_status=status,
                    error_code=code,
                )
            header = response.headers.get("retry-after")
            raise GraphFailure(
                f"upstream_http_{status}",
                request_id,
                retryable=status in (429, 500, 502, 503, 504),
                retry_after=retry_delay(header) if header else None,
                http_status=status,
                error_code=code,
            )

    async def page(self, client, url, max_bytes=MAX_PAGE_BYTES):
        for attempt in range(3):
            try:
                async with self.requests:
                    if str(url) == HUNTING_URL:
                        async with self.hunting_requests:
                            return await self.read_page(client, url, max_bytes)
                    if url.host == Provider.ENDPOINT.host:
                        async with self.endpoint_requests:
                            return await self.read_page(client, url, max_bytes)
                    if "/deviceManagement/" in url.path:
                        async with self.intune_requests:
                            return await self.read_page(client, url, max_bytes)
                    return await self.read_page(client, url, max_bytes)
            except httpx.TransportError:
                failure = GraphFailure("upstream_transport_failure", retryable=True)
            except GraphFailure as error:
                failure = error
            if not failure.retryable or attempt == 2:
                raise failure
            delay = failure.retry_after
            if delay is None:
                delay = random.uniform(0.1, 0.25 * 2**attempt)
            if delay > 5:
                raise GraphFailure(
                    "upstream_retry_deferred",
                    failure.request_id,
                    retryable=True,
                    retry_after=delay,
                    http_status=failure.http_status,
                    error_code=failure.error_code,
                )
            await asyncio.sleep(delay)

    async def permission_catalogue(self, client, tenant, url):
        key = (tenant, url)
        cached = self.catalogues.get(key)
        if cached and cached[0] > time.monotonic():
            return cached[1:]
        self.catalogues.pop(key, None)
        row, request_id = await self.page(client, url, 4 * 1024 * 1024)
        if not isinstance(row, dict):
            raise GraphFailure("invalid_response", request_id)
        collected_at = datetime.now(UTC)
        catalogue = {
            field: row[field]
            for field in ("id", "displayName", "appId", "accountEnabled")
            if field in row
        }
        for field in ("appRoles", "oauth2PermissionScopes"):
            if isinstance(row.get(field), list):
                catalogue[field] = [
                    {
                        name: entry[name]
                        for name in (
                            "id",
                            "value",
                            "isEnabled",
                            "type",
                            "displayName",
                            "allowedMemberTypes",
                        )
                        if name in entry
                    }
                    for entry in row[field]
                    if isinstance(entry, dict)
                ]
        if len(self.catalogues) >= 8:
            self.catalogues.pop(next(iter(self.catalogues)))
        self.catalogues[key] = (
            time.monotonic() + 300,
            catalogue,
            request_id,
            collected_at,
        )
        return catalogue, request_id, collected_at

    def save_cursor(self, scope, url, offset, ids, visited, properties_incomplete):
        while self.cursors and (
            len(self.cursors) >= 128
            or sum(
                len(cursor.ids) + len(cursor.visited)
                for cursor in self.cursors.values()
            )
            + len(ids)
            + len(visited)
            > 40_000
        ):
            del self.cursors[next(iter(self.cursors))]
        value = secrets.token_urlsafe(24)
        self.cursors[value] = Cursor(
            scope,
            url,
            offset,
            time.monotonic() + 300,
            frozenset(ids),
            frozenset(visited),
            properties_incomplete,
        )
        return value

    async def collect(
        self,
        tenant: UUID,
        domain: Domain,
        limit: int,
        object_id: UUID | str | None,
        *,
        parent_id: str | None = None,
        continuation: str | Cursor | None = None,
        match_field: Literal["appId", "templateId"] | None = None,
        app_role_ids: tuple[str, ...] = (),
        app_role_names: tuple[str, ...] = (),
        delegated_scope_ids: tuple[str, ...] = (),
        delegated_scope_names: tuple[str, ...] = (),
        summary: bool = False,
        selected_fields: tuple[str, ...] = (),
        deadline_seconds: float = 30,
    ) -> Collection:
        collector = REGISTRY[domain]
        lookup = str(object_id) if object_id is not None else None
        path = collector.path
        needs_parent = "{parent}" in path or bool(collector.parent_filter)
        if needs_parent != (parent_id is not None):
            raise CollectionInputError(
                "This collector requires a parent ID"
                if needs_parent
                else "This collector takes no parent ID"
            )
        if parent_id is not None:
            if not re.fullmatch(IDENTIFIER, parent_id):
                raise CollectionInputError("Invalid parent ID")
            path = path.replace("{parent}", parent_id)
        if collector.parent_filter and correlation(parent_id) is None:
            raise CollectionInputError("This collector requires a parent UUID")
        if collector.mode == "object":
            if not lookup or not valid_record_id(domain, lookup):
                raise CollectionInputError("This collector requires an object ID")
            if collector.object_requires_uuid and correlation(lookup) is None:
                raise CollectionInputError("This collector requires an object UUID")
            path = path.replace("{object}", quote(lookup, safe=""))
        query = {}
        if collector.top:
            query["$top"] = str(collector.top)
        if collector.recent_days:
            now = datetime.now(UTC).replace(microsecond=0)
            start = now - timedelta(days=collector.recent_days)
            query["$filter"] = (
                f"createdDateTime ge {start.isoformat()} and createdDateTime le {now.isoformat()}"
            )

        if collector.select:
            query["$select"] = "id," + collector.select.replace(" ", ",")
        if collector.parent_filter:
            query["$filter"] = f"{collector.parent_filter} eq '{parent_id}'"
        if collector.query_filter:
            query["$filter"] = collector.query_filter
        if match_field:
            if (
                not lookup
                or correlation(lookup) is None
                or match_field not in collector.fields.split()
            ):
                raise CollectionInputError("Invalid directory reference")
            query["$filter"] = f"{match_field} eq '{lookup}'"
        if selected_fields and (
            summary or set(selected_fields) - set(collector.fields.split())
        ):
            raise CollectionInputError(
                "Selected fields must belong to the collector and use the default projection"
            )
        targeted_permissions = domain in (
            Domain.RESOURCE_PRINCIPAL,
            Domain.RESOURCE_BY_APP,
        ) and bool(
            app_role_ids
            or app_role_names
            or delegated_scope_ids
            or delegated_scope_names
        )
        if domain in (Domain.SERVICE_PRINCIPALS, Domain.APPLICATIONS):
            query["$top"] = "100" if summary else "10"
        result = Collection(
            tenant_id=tenant,
            domain=domain,
            workload=collector.workload,
            evidence_category=collector.evidence_category,
            source=f"https://{collector.provider.host}{path}",
            provider=collector.provider,
            query_template="device_info_sensor_presence@1"
            if domain is Domain.HUNTING_SENSORS
            else None,
            lookback_days=7
            if domain is Domain.HUNTING_SENSORS
            else collector.recent_days,
            api_version=collector.version,
            required_permission=collector.permission,
            projection="selected"
            if selected_fields
            else "summary"
            if summary
            else "default",
            selected_fields=list(selected_fields),
            required_permissions=[collector.permission],
            started_at=datetime.now(UTC),
            licensing_and_access_notes=[collector.limitation]
            if collector.limitation
            else [],
        )
        scope = (
            tenant,
            domain,
            lookup,
            parent_id,
            match_field,
            app_role_ids,
            app_role_names,
            delegated_scope_ids,
            delegated_scope_names,
            summary,
            selected_fields,
        )
        fields = (
            " ".join(
                field
                for field in collector.fields.split()
                if field
                in {
                    "displayName",
                    "state",
                    "appId",
                    "accountEnabled",
                    "@odata.type",
                    "isEnabled",
                    "roleDefinitionId",
                    "principalId",
                    "tenantId",
                    "assignmentType",
                }
            )
            if summary
            else collector.fields
        )
        if selected_fields:
            fields = " ".join(selected_fields)
        cache_definition = domain is Domain.CATALOG_DEFINITION and not continuation
        if cache_definition:
            cached = self.definitions.get(scope)
            if cached and cached[0] > time.monotonic():
                return cached[1].model_copy(deep=True)
            self.definitions.pop(scope, None)
        if collector.select and (summary or selected_fields):
            allowed = [
                field for field in fields.split() if field in collector.select.split()
            ]
            if match_field and match_field not in allowed:
                allowed.append(match_field)
            query["$select"] = ",".join(["id", *allowed])
        url = httpx.URL(result.source, params=query)
        offset = 0
        ids = set()
        seen = set()
        properties_incomplete = False
        if continuation:
            cursor = (
                continuation
                if isinstance(continuation, Cursor)
                else self.cursors.get(continuation)
            )
            if not cursor or cursor.scope != scope or cursor.expires < time.monotonic():
                raise ContinuationError("Invalid or expired continuation")
            url, offset = cursor.url, cursor.offset
            if collector.recent_days and "$filter" in url.params:
                query["$filter"] = url.params["$filter"]
            if collector.recent_days:
                query["$filter"] = url.params["$filter"]
            ids.update(cursor.ids)
            seen.update(cursor.visited)
            properties_incomplete = cursor.properties_incomplete
        byte_budget = 100_000
        visited_before_page = seen.copy()

        def checkpoint(index):
            return self.save_cursor(
                scope, url, index, ids, visited_before_page, properties_incomplete
            )

        try:
            async with asyncio.timeout(min(30, deadline_seconds)):
                try:
                    token = await self.token_for_collection(collector.provider)
                except Exception as error:  # noqa: BLE001 - never expose authentication diagnostics
                    failure = getattr(error, "broker_token_failure", None)
                    raise GraphFailure(
                        failure or "token_unavailable",
                        retryable=failure == "broker_token_refresh_unavailable",
                    ) from None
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
                    for page_number in range(MAX_PAGES):
                        if url in seen:
                            raise GraphFailure("continuation_cycle")
                        visited_before_page = seen.copy()
                        seen.add(url)
                        collected_at = None
                        if targeted_permissions:
                            (
                                page,
                                request_id,
                                collected_at,
                            ) = await self.permission_catalogue(client, tenant, url)
                        else:
                            max_bytes = (
                                4 * 1024 * 1024
                                if domain
                                in (
                                    Domain.SERVICE_PRINCIPALS,
                                    Domain.APPLICATIONS,
                                    Domain.RESOURCE_PRINCIPAL,
                                    Domain.RESOURCE_BY_APP,
                                    Domain.SECURE_SCORES,
                                )
                                else MAX_PAGE_BYTES
                            )
                            page, request_id = await self.page(client, url, max_bytes)
                        result.api_access = "observed"
                        if request_id:
                            result.request_ids.append(request_id)
                        if not isinstance(page, dict):
                            raise GraphFailure("invalid_response")
                        rows = (
                            page.get(collector.collection_property)
                            if collector.mode == "list"
                            else [page]
                        )
                        if domain is Domain.SHAREPOINT_SETTINGS:
                            settings = page.get("value", page)
                            if not isinstance(settings, dict) or not any(
                                settings.get(field) is not None
                                for field in collector.fields.split()
                            ):
                                raise GraphFailure(
                                    "sharepoint_settings_unavailable", request_id
                                )
                            rows = [settings]
                        if domain is Domain.HUNTING_SENSORS:
                            rows = page.get("results")
                            if isinstance(rows, list):
                                rows = [
                                    row | {"id": row.get("DeviceId")}
                                    if isinstance(row, dict)
                                    else row
                                    for row in rows
                                ]
                        if not isinstance(rows, list):
                            raise GraphFailure("invalid_response")
                        result.pages_read += 1
                        for index in range(offset, len(rows)):
                            item = rows[index]
                            if not isinstance(item, dict):
                                raise GraphFailure("invalid_response")
                            identifier = item.get("id", item.get("tenantId"))
                            if not identifier and collector.mode == "object":
                                identifier = lookup
                            if not identifier and collector.mode == "singleton":
                                identifier = domain.value
                            if not valid_record_id(domain, identifier):
                                raise GraphFailure("invalid_object_id")
                            key = item.get(match_field) if match_field else identifier
                            if domain is Domain.RESOURCE_BY_APP:
                                key = item.get("appId")
                            if lookup is not None and not identifiers_match(
                                key, lookup
                            ):
                                continue
                            record_key = (
                                identifier.lower()
                                if correlation(identifier)
                                else identifier
                            )
                            if record_key in ids:
                                result.duplicates_skipped += 1
                                continue
                            if len(ids) >= 10_000:
                                raise GraphFailure("inventory_tracking_limit")
                            if targeted_permissions:
                                item = item.copy()
                                for field, definition_ids, names in (
                                    ("appRoles", app_role_ids, app_role_names),
                                    (
                                        "oauth2PermissionScopes",
                                        delegated_scope_ids,
                                        delegated_scope_names,
                                    ),
                                ):
                                    entries = item.get(field)
                                    if isinstance(entries, list):
                                        item[field] = [
                                            entry
                                            for entry in entries
                                            if isinstance(entry, dict)
                                            and (
                                                any(
                                                    identifiers_match(
                                                        entry.get("id"), target
                                                    )
                                                    for target in definition_ids
                                                )
                                                or entry.get("value") in names
                                            )
                                        ]
                            redacted = set()
                            if domain is Domain.INCIDENTS and "assignedTo" in item:
                                item = item | {"isAssigned": bool(item["assignedTo"])}
                            settings, truncated = configured(
                                domain, item, fields, redacted=redacted
                            )
                            remaining = (
                                48 * 1024
                                if domain is Domain.SERVICE_ENTITLEMENTS
                                else 60_000
                                if domain
                                in (
                                    Domain.CATALOG_SETTING,
                                    Domain.CATALOG_SETTINGS,
                                    Domain.CATALOG_DEFINITION,
                                    Domain.RESOURCE_PRINCIPAL,
                                    Domain.RESOURCE_BY_APP,
                                    Domain.SECURE_SCORE_DETAIL,
                                    Domain.SECURE_SCORES,
                                )
                                else MAX_FIELDS_BYTES
                            )
                            for field in sorted(
                                settings, key=lambda key: len(json.dumps(settings[key]))
                            ):
                                size = len(json.dumps({field: settings[field]})) + 2
                                if size > remaining:
                                    truncated.add(field)
                                    value = settings.pop(field)
                                    if isinstance(value, list):
                                        kept = []
                                        available = (
                                            remaining - len(json.dumps({field: []})) - 2
                                        )
                                        for element in value:
                                            cost = len(json.dumps(element)) + 2
                                            if cost > available:
                                                break
                                            available -= cost
                                            kept.append(element)
                                        if kept:
                                            settings[field] = kept
                                            remaining -= (
                                                len(json.dumps({field: kept})) + 2
                                            )
                                else:
                                    remaining -= size
                            evidence = Evidence(
                                object_id=identifier,
                                request_id=request_id,
                                collected_at=collected_at or datetime.now(UTC),
                                configured=settings,
                                truncated_fields=sorted(truncated),
                                redacted_fields=sorted(redacted),
                                property_states={
                                    field: (
                                        "partially_collected"
                                        if field in truncated
                                        else "redacted"
                                        if field in redacted
                                        else "unknown"
                                        if settings.get(field) is None
                                        else "configured"
                                    )
                                    for field in fields.split()
                                },
                            )
                            size = len(evidence.model_dump_json().encode())
                            if len(result.evidence) == limit or size > byte_budget:
                                if not result.evidence:
                                    raise GraphFailure("object_output_size_limit")
                                if domain is Domain.HUNTING_SENSORS:
                                    raise GraphFailure("hunting_result_limit")
                                result.continuation = checkpoint(index)
                                raise GraphFailure(
                                    "result_limit"
                                    if len(result.evidence) == limit
                                    else "output_size_limit"
                                )
                            ids.add(record_key)
                            result.evidence.append(evidence)
                            byte_budget -= size
                            if truncated:
                                properties_incomplete = True
                                result.truncated = True
                            if lookup is not None:
                                break
                        link_key = (
                            "@odata.nextLink"
                            if collector.collection_property == "value"
                            else f"{collector.collection_property}@odata.nextLink"
                        )
                        following = (
                            page.get(link_key) if collector.mode == "list" else None
                        )
                        if (
                            following is None
                            and collector.provider is Provider.ENDPOINT
                            and collector.top
                            and len(rows) >= collector.top
                        ):
                            following = str(
                                url.copy_merge_params(
                                    {
                                        "$skip": str(
                                            int(url.params.get("$skip", "0"))
                                            + len(rows)
                                        ),
                                        "$top": str(collector.top),
                                    }
                                )
                            )
                        if following is None or (
                            lookup is not None and result.evidence
                        ):
                            result.inventory_complete = True
                            result.projected_properties_complete = (
                                not properties_incomplete
                            )
                            result.truncated = properties_incomplete
                            result.status = (
                                "partial" if properties_incomplete else "complete"
                            )
                            result.limitation = (
                                "projection_truncated" if result.truncated else None
                            )
                            result.evidence_state = (
                                "partially_collected"
                                if result.truncated
                                else "configured"
                                if result.evidence
                                else "unknown"
                            )
                            break
                        offset = 0
                        if collector.collection_property != "value":
                            raise GraphFailure("expanded_collection_incomplete")
                        static_query = {
                            key: value for key, value in query.items() if key != "$top"
                        }
                        url = next_url(
                            following, path, static_query, provider=collector.provider
                        )
                        visited_before_page = seen.copy()
                        if len(seen) >= 1024:
                            raise GraphFailure("inventory_page_tracking_limit")
                        if page_number == MAX_PAGES - 1:
                            if url in seen:
                                raise GraphFailure("continuation_cycle")
                            result.continuation = checkpoint(0)
                            raise GraphFailure("page_limit")
        except TimeoutError:
            result.limitation = "request_deadline"
            result.retryable = True
            if domain is not Domain.HUNTING_SENSORS:
                result.continuation = checkpoint(offset)
        except GraphFailure as failure:
            result.limitation = str(failure)
            result.retryable = failure.retryable
            result.retry_after_seconds = failure.retry_after
            result.upstream_http_status = failure.http_status
            if failure.http_status and result.api_access != "observed":
                result.api_access = "unavailable"
            result.upstream_error_code = failure.error_code
            if failure.retryable and domain is not Domain.HUNTING_SENSORS:
                result.continuation = checkpoint(offset)
            if failure.request_id:
                result.request_ids.append(failure.request_id)
        if result.limitation and result.status != "partial":
            result.status = (
                "partial" if result.evidence or result.pages_read else "unavailable"
            )
            result.error = result.limitation if not result.continuation else None
            result.evidence_state = (
                "permission_denied"
                if result.limitation == "permission_or_service_access_denied"
                else "partially_collected"
                if result.status == "partial"
                else "unknown"
            )
        result.truncated |= result.continuation is not None
        result.completed_at = datetime.now(UTC)
        if cache_definition and result.status == "complete" and result.evidence:
            if len(self.definitions) >= 64:
                self.definitions.pop(next(iter(self.definitions)))
            self.definitions[scope] = (
                time.monotonic() + 300,
                result.model_copy(deep=True),
            )
        return result


def retry_delay(value: str) -> float | None:
    if value.isascii() and value.isdecimal() and len(value) <= 8:
        return int(value)
    try:
        retry_at = parsedate_to_datetime(value)
        return max(0, (retry_at - datetime.now(UTC)).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return None


def valid_record_id(domain: Domain, identifier: object) -> bool:
    if not isinstance(identifier, str):
        return False
    if domain is Domain.CATALOG_DEFINITION:
        return bool(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.=~-]{0,255}", identifier))
    if domain is Domain.VULNERABILITY_DETAIL:
        return bool(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", identifier))
    if domain is Domain.SOFTWARE:
        # Opaque provider ID, used only as evidence and for local equality.
        return 0 < len(identifier) <= 512 and all(
            char.isprintable() for char in identifier
        )
    if domain in (Domain.SECURE_SCORES, Domain.SECURE_SCORE_DETAIL):
        return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_ .-]{0,255}", identifier))
    return bool(re.fullmatch(IDENTIFIER, identifier))


def identifiers_match(key: object, lookup: str) -> bool:
    if key == lookup:
        return True
    return (
        isinstance(key, str)
        and correlation(key) is not None
        and correlation(key) == correlation(lookup)
    )
