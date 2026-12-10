"""Server-owned, encrypted checkpoints and staged collection for approved profiles."""

import asyncio
import json
import logging
import re
import time
from collections import Counter, OrderedDict
from types import SimpleNamespace

import httpx

from auditor.graph import Collection, CollectionInputError, ContinuationError, Cursor
from auditor.lease import SessionError, TargetScopeError
from auditor.profiles import DEPENDENCIES, profile_domains, roots, selected_workloads
from auditor.references import Kind, static_references
from auditor.registry import REGISTRY, Domain, Provider

MAX_TARGETS = 1800
MAX_PAGES = 1800
MAX_PAGES_PER_TARGET = 80
MAX_CVE_DETAILS = 300
MAX_DEFINITIONS = 400
MAX_EXPOSURE_PAGES = 200
EVIDENCE_BYTES = 16 * 1024 * 1024
AUDIT_SECONDS = 1500
LOG = logging.getLogger("uvicorn.error")
TERMINAL = {"complete", "complete_with_limitations"}


PRIMARY_DEPENDENCIES = {
    Domain.CATALOG_SETTINGS,
    Domain.CATALOG_ASSIGNMENTS,
    Domain.CONFIG_ASSIGNMENTS,
    Domain.COMPLIANCE_ASSIGNMENTS,
    Domain.CONFIG_SETTING_STATUS,
    Domain.COMPLIANCE_SETTING_STATUS,
}


def scheduled_target(record, ready_at, now, previous_domain):
    queue, targets = record["queue"], record["targets"]
    root_count = record.get("root_count") or len(roots(record["profile"]))
    core_pending = any(index < root_count for index in queue)

    def priority(index):
        domain = targets[index]["domain"]
        return (
            0 if index < root_count else 1 if domain in PRIMARY_DEPENDENCIES else 2,
            domain == previous_domain,
        )

    return min(
        (
            index
            for index in queue
            if (not core_pending or index < root_count) and ready_at(index) <= now
        ),
        key=priority,
        default=None,
    )


def target(domain, *, object_id=None, parent_id=None):
    return {"domain": domain, "object_id": object_id, "parent_id": parent_id}


def settings_definition_ids(setting):
    """Read definition references only from the projected Settings Catalog tree."""
    if isinstance(setting, dict):
        identifier = setting.get("settingDefinitionId")
        if isinstance(identifier, str):
            yield identifier
        for key in (
            "children",
            "choiceSettingValue",
            "choiceSettingCollectionValue",
            "groupSettingCollectionValue",
            "groupSettingValue",
        ):
            yield from settings_definition_ids(setting.get(key))
    elif isinstance(setting, list):
        for child in setting:
            yield from settings_definition_ids(child)


def rank_exposure(record, result):
    ranks = record.setdefault("exposure_ranks", {})
    priorities = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    for row in result.evidence:
        values = row.configured
        cve, device = values.get("cveId"), values.get("machineId")
        if not isinstance(cve, str) or not re.fullmatch(
            r"CVE-[0-9]{4}-[0-9]{4,19}", cve
        ):
            continue
        rank = ranks.setdefault(cve, {"severity": 0, "devices": []})
        rank["severity"] = max(
            rank["severity"], priorities.get(str(values.get("severity", "")).lower(), 0)
        )
        if isinstance(device, str) and device not in rank["devices"]:
            rank["devices"].append(device)


def enqueue_cves(record, cached_exploitability):
    ranks = record.pop("exposure_ranks", {})
    active_devices = set(record.get("active_defender_devices", []))
    ordered = sorted(
        ranks,
        key=lambda cve: (
            -cached_exploitability.get(cve, 0),
            -ranks[cve]["severity"],
            -sum(device in active_devices for device in ranks[cve]["devices"]),
            -len(ranks[cve]["devices"]),
            cve,
        ),
    )
    count = min(MAX_CVE_DETAILS, MAX_TARGETS - len(record["targets"]))
    record["coverage"]["known_cve_candidates"] = len(ordered)
    record["coverage"]["skipped_cve_candidates"] = max(0, len(ordered) - count)
    if len(ordered) > count:
        record["limitations"].append("discovery_limit:defender.vulnerability_detail")
    record["targets"].extend(
        target(Domain.VULNERABILITY_DETAIL, object_id=cve) for cve in ordered[:count]
    )


def expand(record, result):
    if result.domain is Domain.ENDPOINT_MACHINES:
        record.setdefault("active_defender_devices", []).extend(
            row.object_id
            for row in result.evidence
            if str(row.configured.get("healthStatus")).lower() == "active"
        )
    if result.domain is Domain.DEVICE_VULNERABILITIES:
        rank_exposure(record, result)
        return
    seen = {
        (item["domain"], item["object_id"], item["parent_id"])
        for item in record["targets"]
    }
    reserve = (
        MAX_CVE_DETAILS
        if (
            record.get("profile") in {"comprehensive", "defender"}
            or "defender" in record.get("workloads", [])
        )
        and "known_cve_candidates" not in record.get("coverage", {})
        else 0
    )
    caps = {
        Domain.CATALOG_DEFINITION: MAX_DEFINITIONS,
        Domain.LEGACY_MFA: 200,
        Domain.APP_ROLE_GRANTS: 200,
    }
    counts = {}
    for domain, _, _ in seen:
        counts[domain] = counts.get(domain, 0) + 1
    reference_kinds = {
        Domain.USERS: Kind.USER,
        Domain.GROUPS: Kind.GROUP,
        Domain.RESOURCE_BY_APP: Kind.APPLICATION,
        Domain.RESOURCE_PRINCIPAL: Kind.PRINCIPAL,
    }
    for row in result.evidence:
        for domain, field, parent in DEPENDENCIES.get(result.domain, ()):
            if domain is Domain.CATALOG_DEFINITION:
                identifiers = settings_definition_ids(
                    row.configured.get("settingInstance")
                )
            elif result.domain is Domain.CONDITIONAL_ACCESS:
                identifiers = [
                    reference["object_id"]
                    for reference in static_references(row.configured)
                    if reference["kind"] == reference_kinds[domain]
                ]
            elif (
                result.domain is Domain.GROUPS
                and domain != Domain.GROUP_MEMBERS
                and row.configured.get("isAssignableToRole") is not True
            ):
                continue
            else:
                identifiers = [row.configured.get(field) if field else row.object_id]
            for value in identifiers:
                if not isinstance(value, str) or not value:
                    continue
                if domain == Domain.VULNERABILITY_DETAIL and not re.fullmatch(
                    r"CVE-[0-9]{4}-[0-9]{4,19}", value
                ):
                    continue
                item = (
                    target(domain, parent_id=value)
                    if parent
                    else target(domain, object_id=value)
                )
                key = (domain, item["object_id"], item["parent_id"])
                if key in seen:
                    continue
                if len(record["targets"]) >= MAX_TARGETS - reserve or (
                    counts.get(domain, 0) >= caps.get(domain, 160)
                ):
                    counts_skipped = record.setdefault("coverage", {}).setdefault(
                        "skipped_reference_occurrences", {}
                    )
                    counts_skipped[domain] = counts_skipped.get(domain, 0) + 1
                    marker = f"discovery_limit:{domain}"
                    if marker not in record["limitations"]:
                        record["limitations"].append(marker)
                    continue
                record["targets"].append(item)
                seen.add(key)
                counts[domain] = counts.get(domain, 0) + 1


def dump_cursor(cursor):
    return {
        "url": str(cursor.url),
        "offset": cursor.offset,
        "ids": sorted(cursor.ids),
        "visited": sorted(map(str, cursor.visited)),
        "properties_incomplete": cursor.properties_incomplete,
    }


def projection(domain):
    # Keep long remediation text out of bulk profiles.
    if domain is Domain.SERVICE_PRINCIPALS:
        # Resolve large published permission catalogues on targeted resource requests.
        return tuple(
            field
            for field in REGISTRY[domain].fields.split()
            if field not in {"appRoles", "oauth2PermissionScopes"}
        )
    if domain is Domain.SECURE_SCORE_PROFILES:
        return (
            "title",
            "actionType",
            "controlCategory",
            "service",
            "maxScore",
            "rank",
            "deprecated",
            "lastModifiedDateTime",
        )
    return ()


def load_cursor(tenant, item, data):
    domain = Domain(item["domain"])
    return Cursor(
        (
            tenant,
            domain,
            item["object_id"],
            item["parent_id"],
            None,
            (),
            (),
            (),
            (),
            False,
            projection(domain),
        ),
        httpx.URL(data["url"]),
        data["offset"],
        time.monotonic() + 300,
        frozenset(data["ids"]),
        frozenset(map(httpx.URL, data["visited"])),
        data["properties_incomplete"],
    )


class AuditOrchestrator:
    def __init__(self, history):
        self.history = history
        self.tasks = {}
        self.stop_requested = set()
        self.start_lock = asyncio.Lock()
        self.active = asyncio.Semaphore(1)
        self.metadata_cache = OrderedDict()

    async def collect(self, lease, domain, item, cursor, deadline):
        deadline_at = time.monotonic() + deadline
        ttl = {Domain.CATALOG_DEFINITION: 3600, Domain.VULNERABILITY_DETAIL: 900}.get(
            domain
        )
        key = (lease.tenant, domain, item["object_id"])
        if ttl and cursor is None and key in self.metadata_cache:
            expires, cached = self.metadata_cache[key]
            if expires > time.monotonic() and hasattr(lease, "check"):
                await lease.check(lease.tenant, [domain])
                self.metadata_cache.move_to_end(key)
                return cached.model_copy(update={"metadata_cache_hit": True})
            self.metadata_cache.pop(key)
        result = await lease.collect(
            lease.tenant,
            domain,
            50,
            item["object_id"],
            parent_id=item["parent_id"],
            selected_fields=projection(domain),
            continuation=cursor,
            deadline_seconds=deadline,
        )
        if (
            result.limitation == "page_size_limit"
            and time.monotonic() < deadline_at
            and cursor is None
            and domain in (Domain.RESOURCE_PRINCIPAL, Domain.RESOURCE_BY_APP)
        ):
            original = result
            result = await lease.collect(
                lease.tenant,
                domain,
                1,
                item["object_id"],
                selected_fields=("displayName", "appId", "accountEnabled"),
                deadline_seconds=max(0, deadline_at - time.monotonic()),
            )
            if result.status == "complete":
                result = result.model_copy(
                    update={
                        "status": "partial",
                        "limitation": "resource_catalogue_size_limit",
                        "projected_properties_complete": False,
                        "request_ids": list(
                            dict.fromkeys(original.request_ids + result.request_ids)
                        ),
                    }
                )
        if (
            ttl
            and result.status == "complete"
            and result.evidence
            and not result.continuation
        ):
            self.metadata_cache[key] = (time.monotonic() + ttl, result)
            self.metadata_cache.move_to_end(key)
            if len(self.metadata_cache) > 512:
                self.metadata_cache.popitem(last=False)
        return result

    async def save(self, tenant, session, record):
        await asyncio.to_thread(self.history.save_checkpoint, tenant, session, record)

    async def load(self, tenant, session):
        return await asyncio.to_thread(
            self.history.load, tenant, session, checkpoint=True
        )

    async def start(self, lease, profile, workloads=None):
        async with self.start_lock:
            return await self.start_locked(lease, profile, workloads)

    async def start_locked(self, lease, profile, workloads):
        tenant, session = lease.tenant, lease.session
        status = await lease.request()
        if (
            status.get("tenant_id") != str(tenant)
            or status.get("session_id") != str(session)
            or status.get("live_audit_authorized") is not True
            or set(status.get("approved_domains") or [])
            != set(profile_domains(profile, workloads))
        ):
            raise ValueError("Session approval must exactly match the audit profile")
        existing = await asyncio.to_thread(
            self.history.path(tenant, session, checkpoint=True).exists
        )
        if existing or session in self.tasks:
            raise ValueError("A profile audit already exists for this session")
        if self.active.locked() or self.tasks:
            raise ValueError("A profile audit is already running")
        root_domains = roots(profile, workloads)
        record = {
            "version": 2,
            "root_count": len(root_domains),
            "queue": list(range(len(root_domains))),
            "work": {},
            "coverage": {},
            "outcomes": {},
            "broker_application_id": status.get("broker_application_id"),
            "profile": profile or "selected_workloads",
            "workloads": list(selected_workloads(profile, workloads)),
            "state": "running",
            "targets": [target(d) for d in root_domains],
            "index": 0,
            "target_pages": 0,
            "pages": [],
            "evidence_bytes": 0,
            "cursor": None,
            "retry_count": 0,
            "retry_at": 0,
            "failures": [],
            "limitations": [],
            "deadline": time.time()
            + min(AUDIT_SECONDS, max(0, status.get("expires_in_seconds", 0) - 30)),
            "cleanup": status.get("cleanup"),
            "sealed": False,
        }
        await self.save(tenant, session, record)
        self.tasks[session] = asyncio.create_task(self.run(lease, record))
        return self.progress(session, record)

    async def status(self, lease, *, resume=False, cancel=False):
        task = self.tasks.get(lease.session)
        if resume and task:
            raise ValueError("Audit collection is already running")
        record = await self.load(lease.tenant, lease.session)
        record.pop("sha256", None)
        if cancel and (
            record["state"] not in TERMINAL or not record.get("cleanup_requested")
        ):
            if task:
                self.stop_requested.add(lease.session)
            else:
                if record["state"] not in TERMINAL:
                    record["limitations"].append("audit_cancelled")
                    record["termination"] = {"reason": "audit_cancelled"}
                    record["state"] = "complete_with_limitations"
                await self.save(lease.tenant, lease.session, record)
                self.tasks[lease.session] = asyncio.create_task(self.run(lease, record))
        if resume and (
            record["state"] not in TERMINAL
            or not record["sealed"]
            or not record.get("cleanup_requested")
        ):
            if self.active.locked() or self.tasks:
                raise ValueError("A profile audit is already running")
            self.tasks[lease.session] = asyncio.create_task(self.run(lease, record))
        return self.progress(lease.session, record)

    def progress(self, session, record):
        return {
            "session_id": str(session),
            "profile": record["profile"],
            "workloads": record.get("workloads"),
            "state": record["state"],
            "targets_completed": record["index"],
            "coverage": self.coverage(record),
            "termination": record.get("termination"),
            "targets_discovered": len(record["targets"]),
            "evidence_pages": record.get("sealed_pages", len(record["pages"])),
            "failures_count": len(record["failures"]),
            "limitations": record["limitations"],
            "retry_after_seconds": max(
                0,
                round(
                    min(
                        (item["retry_at"] for item in record.get("work", {}).values()),
                        default=0,
                    )
                    - time.time()
                ),
            ),
            "snapshot_id": str(session) if record["sealed"] else None,
            "cleanup": record["cleanup"],
            "resumable": session not in self.tasks
            and not record.get("cleanup_requested"),
        }

    @staticmethod
    def coverage(record):
        outcomes = Counter(record.get("outcomes", {}).values())
        by_domain = {}
        for index, target_item in enumerate(record["targets"]):
            counts = by_domain.setdefault(target_item["domain"], {})
            outcome = record.get("outcomes", {}).get(str(index), "outstanding")
            counts[outcome] = counts.get(outcome, 0) + 1
        return {
            "targets_by_domain": by_domain,
            **record.get("coverage", {}),
            "successful_targets": outcomes["complete"],
            "truncated_targets": outcomes["truncated"],
            "partial_targets": outcomes["partial"],
            "failed_targets": outcomes["failed"],
            "skipped_targets": outcomes["skipped"],
            "undiscovered_targets": None,
            "undiscovered_reason": "Dependent inventory may be incomplete. Skipped reference counts cover observed references only.",
            "discovered_targets": len(record["targets"]),
            "finished_targets": record["index"],
            "outstanding_targets": len(record["targets"]) - record["index"],
            "limited_targets": len(record["failures"]),
        }

    async def seal(self, lease, record):
        tenant, session = lease.tenant, lease.session
        job = SimpleNamespace(
            tenant_id=tenant,
            state=record["state"],
            access_mode="interactive_session",
            cleanup=record["cleanup"],
            coverage=self.coverage(record),
            profile=record["profile"],
            workloads=record.get("workloads"),
            termination=record.get("termination"),
            broker_application_id=record.get("broker_application_id"),
            targets=record["targets"],
            failures=record["failures"]
            + [{"limitation": failure} for failure in record["limitations"]],
            results=[
                Collection.model_validate(row["collection"]) for row in record["pages"]
            ],
            result_targets=[row["target_index"] for row in record["pages"]],
        )
        await asyncio.to_thread(self.history.seal, tenant, session, job)
        record["sealed"] = True
        record["sealed_pages"] = len(record["pages"])
        record["pages"] = []
        record["cursor"] = None
        await self.save(tenant, session, record)
        await self.cleanup(lease, record)

    async def cleanup(self, lease, record):
        tenant, session = lease.tenant, lease.session
        try:
            try:
                status = await lease.request("DELETE")
            except ValueError:
                status = await lease.request()
                if status.get("live_audit_authorized") is not False or not status.get(
                    "cleanup"
                ):
                    raise ValueError("Cleanup not confirmed") from None
            record["cleanup"] = status.get("cleanup")
            record["cleanup_requested"] = True
            if status.get("live_audit_authorized") is False and record["cleanup"]:
                snapshot = await asyncio.to_thread(self.history.load, tenant, session)
                await asyncio.to_thread(
                    self.history.cleanup_receipt, tenant, session, snapshot, status
                )
        except ValueError:
            record["limitations"].append("cleanup_status_unavailable")
        await self.save(tenant, session, record)

    async def run(self, lease, record):
        tenant, session = lease.tenant, lease.session
        try:
            async with self.active:
                if record["version"] == 1:
                    record.update(
                        version=2,
                        queue=list(range(record["index"], len(record["targets"]))),
                        work={
                            str(record["index"]): {
                                key: record[key]
                                for key in (
                                    "cursor",
                                    "target_pages",
                                    "retry_count",
                                    "retry_at",
                                )
                            }
                        },
                        coverage={},
                    )
                await self.save(tenant, session, record)
                provider_ready = {}
                previous_domain = None
                last_checkpoint = time.monotonic()
                record.setdefault("outcomes", {})
                while record["queue"] and record["state"] not in TERMINAL:
                    if session in self.stop_requested:
                        record["limitations"].append("audit_cancelled")
                        record["termination"] = {"reason": "audit_cancelled"}
                        break
                    if time.time() >= record["deadline"]:
                        record["limitations"].append("audit_time_budget_exhausted")
                        record["termination"] = {
                            "reason": "audit_time_budget_exhausted"
                        }
                        break
                    if (
                        len(record["pages"]) >= MAX_PAGES
                        or record["evidence_bytes"] >= EVIDENCE_BYTES
                    ):
                        reason = (
                            "audit_page_budget_exhausted"
                            if len(record["pages"]) >= MAX_PAGES
                            else "audit_evidence_budget_exhausted"
                        )
                        record["limitations"].append(reason)
                        record["termination"] = {"reason": reason}
                        break

                    def ready_at(target_index):
                        state = record["work"].get(str(target_index), {})
                        provider = REGISTRY[
                            Domain(record["targets"][target_index]["domain"])
                        ].provider
                        return max(
                            state.get("retry_at", 0), provider_ready.get(provider, 0)
                        )

                    now = time.time()
                    target_index = scheduled_target(
                        record, ready_at, now, previous_domain
                    )
                    if target_index is None:
                        await asyncio.sleep(0.25)
                        continue
                    record["queue"].remove(target_index)
                    work_key = str(target_index)
                    work = record["work"].setdefault(
                        work_key,
                        {
                            "cursor": None,
                            "target_pages": 0,
                            "retry_count": 0,
                            "retry_at": 0,
                        },
                    )
                    item = record["targets"][target_index]
                    domain = Domain(item["domain"])
                    provider = REGISTRY[domain].provider
                    previous_domain = domain
                    target_count = len(record["targets"])
                    cursor = (
                        load_cursor(tenant, item, work["cursor"])
                        if work["cursor"]
                        else None
                    )
                    try:
                        result = await self.collect(
                            lease,
                            domain,
                            item,
                            cursor,
                            min(30, max(1, record["deadline"] - time.time())),
                        )
                    except SessionError as error:
                        record["queue"].append(target_index)
                        work["session_retries"] = work.get("session_retries", 0) + 1
                        if error.retryable and work["session_retries"] <= 4:
                            work["retry_at"] = (
                                time.time() + 2 ** work["session_retries"]
                            )
                            provider_ready.update(
                                dict.fromkeys(Provider, work["retry_at"])
                            )
                            await self.save(tenant, session, record)
                            continue
                        record["termination"] = {"reason": str(error), "domain": domain}
                        record["limitations"].append(str(error))
                        LOG.warning(
                            "audit_collection_stopped session=%s domain=%s reason=%s",
                            session,
                            domain,
                            error,
                        )
                        break
                    except (
                        TargetScopeError,
                        CollectionInputError,
                        ContinuationError,
                    ) as error:
                        reason = {
                            TargetScopeError: "collector_outside_approved_scope",
                            CollectionInputError: "invalid_collector_target",
                            ContinuationError: "invalid_or_expired_continuation",
                        }[type(error)]
                        record["failures"].append(
                            item | {"limitation": reason, "request_ids": []}
                        )
                        record["outcomes"][work_key] = (
                            "skipped"
                            if isinstance(error, TargetScopeError)
                            else "failed"
                        )
                        record["work"].pop(work_key)
                        record["index"] += 1
                        await self.save(tenant, session, record)
                        continue
                    except ValueError:
                        record["queue"].insert(0, target_index)
                        record["termination"] = {
                            "reason": "unexpected_collection_error",
                            "domain": domain,
                        }
                        record["limitations"].append("unexpected_collection_error")
                        LOG.warning(
                            "audit_collection_stopped session=%s domain=%s reason=unexpected_collection_error",
                            session,
                            domain,
                        )
                        break
                    record["session_status_retries"] = 0
                    if result.limitation == "broker_token_access_denied":
                        record["queue"].insert(0, target_index)
                        record["termination"] = {
                            "reason": result.limitation,
                            "domain": domain,
                        }
                        record["limitations"].append(result.limitation)
                        break
                    if cursor is not None and result.upstream_http_status in {
                        400,
                        404,
                        410,
                    }:
                        result.limitation = "provider_continuation_rejected"
                    if result.continuation:
                        checkpoint = lease.cursors.get(result.continuation)
                        work["cursor"] = dump_cursor(checkpoint) if checkpoint else None
                    else:
                        work["cursor"] = None
                    if result.evidence or not result.retryable:
                        page = {
                            "target_index": target_index,
                            "collection": result.model_dump(
                                mode="json", exclude={"continuation"}
                            ),
                        }
                        size = len(json.dumps(page, ensure_ascii=True).encode())
                        if record["evidence_bytes"] + size > EVIDENCE_BYTES:
                            record["limitations"].append(
                                "audit_evidence_budget_exhausted"
                            )
                            record["termination"] = {
                                "reason": "audit_evidence_budget_exhausted",
                                "domain": domain,
                            }
                            record["queue"].insert(0, target_index)
                            break
                        record["pages"].append(page)
                        record["evidence_bytes"] += size
                        work["target_pages"] += 1
                        work["records"] = work.get("records", 0) + len(result.evidence)
                        totals = (
                            record["coverage"]
                            .setdefault("records_by_domain", {})
                            .setdefault(
                                domain,
                                {"collected": 0, "truncated": 0, "failed_responses": 0},
                            )
                        )
                        totals["collected"] += len(result.evidence)
                        totals["truncated"] += sum(
                            bool(row.truncated_fields) for row in result.evidence
                        )
                        totals["failed_responses"] += int(
                            result.status == "unavailable"
                        )
                        expand(record, result)
                        record["queue"].extend(
                            range(target_count, len(record["targets"]))
                        )
                    provider_ready[provider] = time.time() + (
                        0.5 if provider is Provider.ENDPOINT else 0.25
                    )
                    page_limit = (
                        MAX_EXPOSURE_PAGES
                        if domain is Domain.DEVICE_VULNERABILITIES
                        else MAX_PAGES_PER_TARGET
                    )
                    if result.retryable:
                        work["retry_count"] += 1
                        if work["retry_count"] <= 4 and work["cursor"]:
                            delay = max(
                                2 ** work["retry_count"],
                                result.retry_after_seconds or 0,
                            )
                            work["retry_at"] = time.time() + delay
                            provider_ready[provider] = work["retry_at"]
                            record["queue"].append(target_index)
                            await self.save(tenant, session, record)
                            continue
                    elif work["cursor"] and work["target_pages"] < page_limit:
                        work["retry_count"] = 0
                        record["queue"].append(target_index)
                        await self.save(tenant, session, record)
                        continue
                    if result.status != "complete" or result.continuation:
                        record["failures"].append(
                            {
                                **item,
                                "limitation": (
                                    "target_page_budget_exhausted"
                                    if work["target_pages"] >= page_limit
                                    else result.limitation
                                ),
                                "request_ids": [
                                    str(value) for value in result.request_ids
                                ],
                            }
                        )
                    if (
                        domain is Domain.DEVICE_VULNERABILITIES
                        and "exposure_ranks" in record
                    ):
                        before = len(record["targets"])
                        cached_exploitability = {}
                        for (cached_tenant, cached_domain, cve), (
                            expires,
                            cached_result,
                        ) in self.metadata_cache.items():
                            if (
                                cached_tenant == tenant
                                and cached_domain is Domain.VULNERABILITY_DETAIL
                                and expires > time.monotonic()
                            ):
                                values = cached_result.evidence[0].configured
                                cached_exploitability[cve] = (
                                    2
                                    if values.get("exploitVerified") is True
                                    else int(values.get("publicExploit") is True)
                                )
                        enqueue_cves(record, cached_exploitability)
                        record["queue"].extend(range(before, len(record["targets"])))
                    record["outcomes"][work_key] = (
                        "complete"
                        if result.status == "complete" and not result.continuation
                        else "truncated"
                        if result.limitation == "projection_truncated"
                        else "partial"
                        if work.get("records") or result.status == "partial"
                        else "failed"
                    )
                    record["work"].pop(work_key)
                    record["index"] += 1
                    if (
                        record["index"] % 4 == 0
                        or time.monotonic() - last_checkpoint >= 4
                    ):
                        await self.save(tenant, session, record)
                        last_checkpoint = time.monotonic()
                if "exposure_ranks" in record:
                    record["coverage"]["known_cve_candidates"] = len(
                        record["exposure_ranks"]
                    )
                    record["coverage"]["outstanding_cve_candidates"] = len(
                        record.pop("exposure_ranks")
                    )
                if record["state"] not in TERMINAL:
                    record["state"] = (
                        "complete_with_limitations"
                        if record["limitations"] or record["failures"]
                        else "complete"
                    )
                await self.save(tenant, session, record)
                if not record["sealed"]:
                    await self.seal(lease, record)
                elif not record.get("cleanup_requested"):
                    await self.cleanup(lease, record)
        except (OSError, ValueError):
            record["state"] = "paused"
            if "checkpoint_or_snapshot_write_failed" not in record["limitations"]:
                record["limitations"].append("checkpoint_or_snapshot_write_failed")
            try:
                await self.save(tenant, session, record)
            except (OSError, ValueError):
                pass  # Existing authenticated checkpoint remains available.
        finally:
            self.tasks.pop(session, None)
            self.stop_requested.discard(session)
