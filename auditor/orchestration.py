"""Server-owned, encrypted checkpoints and staged collection for approved profiles."""

import asyncio
import json
import re
import time
from types import SimpleNamespace

import httpx

from auditor.graph import Collection, Cursor
from auditor.profiles import DEPENDENCIES, profile_domains, roots
from auditor.registry import Domain

MAX_TARGETS = 768
MAX_PAGES = 1024
MAX_PAGES_PER_TARGET = 80
MAX_CVE_DETAILS = 120
MAX_DEFINITIONS = 240
MAX_SCORE_DETAILS = 30
EVIDENCE_BYTES = 16 * 1024 * 1024
AUDIT_SECONDS = 1200
TERMINAL = {"complete", "complete_with_limitations"}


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


def expand(record, result):
    seen = {
        (item["domain"], item["object_id"], item["parent_id"])
        for item in record["targets"]
    }
    counts = {
        name: sum(item["domain"] == name for item in record["targets"])
        for name in (
            Domain.VULNERABILITY_DETAIL,
            Domain.CATALOG_DEFINITION,
            Domain.SECURE_SCORE_DETAIL,
        )
    }
    caps = {
        Domain.VULNERABILITY_DETAIL: MAX_CVE_DETAILS,
        Domain.CATALOG_DEFINITION: MAX_DEFINITIONS,
        Domain.SECURE_SCORE_DETAIL: MAX_SCORE_DETAILS,
    }
    for row in result.evidence:
        for domain, field, parent in DEPENDENCIES.get(result.domain, ()):
            if domain is Domain.CATALOG_DEFINITION:
                identifiers = settings_definition_ids(
                    row.configured.get("settingInstance")
                )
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
                if len(record["targets"]) >= MAX_TARGETS or (
                    domain in caps and counts[domain] >= caps[domain]
                ):
                    marker = f"discovery_limit:{domain}"
                    if marker not in record["limitations"]:
                        record["limitations"].append(marker)
                    continue
                record["targets"].append(item)
                seen.add(key)
                if domain in caps:
                    counts[domain] += 1


def dump_cursor(cursor):
    return {
        "url": str(cursor.url),
        "offset": cursor.offset,
        "ids": sorted(cursor.ids),
        "visited": sorted(map(str, cursor.visited)),
        "properties_incomplete": cursor.properties_incomplete,
    }


def projection(domain):
    # Nested control scores come from targeted detail calls. Keep long remediation text out of bulk profiles.
    if domain is Domain.SECURE_SCORES:
        return ("createdDateTime", "currentScore", "maxScore", "enabledServices")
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

    async def save(self, tenant, session, record):
        await asyncio.to_thread(self.history.save_checkpoint, tenant, session, record)

    async def load(self, tenant, session):
        return await asyncio.to_thread(
            self.history.load, tenant, session, checkpoint=True
        )

    async def start(self, lease, profile):
        async with self.start_lock:
            return await self.start_locked(lease, profile)

    async def start_locked(self, lease, profile):
        tenant, session = lease.tenant, lease.session
        status = await lease.request()
        if (
            status.get("tenant_id") != str(tenant)
            or status.get("session_id") != str(session)
            or status.get("live_audit_authorized") is not True
            or set(status.get("approved_domains") or [])
            != set(profile_domains(profile))
        ):
            raise ValueError("Session approval must exactly match the audit profile")
        existing = await asyncio.to_thread(
            self.history.path(tenant, session, checkpoint=True).exists
        )
        if existing or session in self.tasks:
            raise ValueError("A profile audit already exists for this session")
        if self.active.locked() or self.tasks:
            raise ValueError("A profile audit is already running")
        record = {
            "version": 1,
            "profile": profile,
            "state": "running",
            "targets": [target(d) for d in roots(profile)],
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
            "state": record["state"],
            "targets_completed": record["index"],
            "targets_discovered": len(record["targets"]),
            "evidence_pages": record.get("sealed_pages", len(record["pages"])),
            "failures_count": len(record["failures"]),
            "limitations": record["limitations"],
            "retry_after_seconds": max(0, round(record["retry_at"] - time.time())),
            "snapshot_id": str(session) if record["sealed"] else None,
            "cleanup": record["cleanup"],
            "resumable": session not in self.tasks
            and not record.get("cleanup_requested"),
        }

    async def seal(self, lease, record):
        tenant, session = lease.tenant, lease.session
        job = SimpleNamespace(
            tenant_id=tenant,
            state=record["state"],
            access_mode="interactive_session",
            cleanup=record["cleanup"],
            profile=record["profile"],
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
            status = await lease.request("DELETE")
            record["cleanup"] = status.get("cleanup")
            record["cleanup_requested"] = True
        except ValueError:
            record["limitations"].append("cleanup_status_unavailable")
        await self.save(tenant, session, record)

    async def run(self, lease, record):
        tenant, session = lease.tenant, lease.session
        try:
            async with self.active:
                await self.save(tenant, session, record)
                while (
                    record["index"] < len(record["targets"])
                    and record["state"] not in TERMINAL
                ):
                    if session in self.stop_requested:
                        record["limitations"].append("audit_cancelled")
                        break
                    if time.time() >= record["deadline"]:
                        record["limitations"].append("audit_time_budget_exhausted")
                        break
                    if (
                        len(record["pages"]) >= MAX_PAGES
                        or record["evidence_bytes"] >= EVIDENCE_BYTES
                    ):
                        record["limitations"].append("audit_evidence_budget_exhausted")
                        break
                    if record["retry_at"] > time.time():
                        await asyncio.sleep(
                            min(
                                1,
                                min(record["retry_at"], record["deadline"])
                                - time.time(),
                            )
                        )
                        continue
                    item = record["targets"][record["index"]]
                    domain = Domain(item["domain"])
                    cursor = (
                        load_cursor(tenant, item, record["cursor"])
                        if record["cursor"]
                        else None
                    )
                    try:
                        result = await lease.collect(
                            tenant,
                            domain,
                            50,
                            item["object_id"],
                            parent_id=item["parent_id"],
                            selected_fields=projection(domain),
                            continuation=cursor,
                            deadline_seconds=min(
                                30, max(1, record["deadline"] - time.time())
                            ),
                        )
                    except ValueError:
                        record["limitations"].append(
                            "live_session_or_collection_scope_unavailable"
                        )
                        break
                    if result.continuation:
                        checkpoint = lease.cursors.get(result.continuation)
                        record["cursor"] = (
                            dump_cursor(checkpoint) if checkpoint else None
                        )
                    else:
                        record["cursor"] = None
                    if result.evidence or not result.retryable:
                        page = {
                            "target_index": record["index"],
                            "collection": result.model_dump(
                                mode="json", exclude={"continuation"}
                            ),
                        }
                        size = len(json.dumps(page, ensure_ascii=True).encode())
                        if record["evidence_bytes"] + size > EVIDENCE_BYTES:
                            record["limitations"].append(
                                "audit_evidence_budget_exhausted"
                            )
                            break
                        record["pages"].append(page)
                        record["evidence_bytes"] += size
                        record["target_pages"] += 1
                        expand(record, result)
                    if result.retryable:
                        record["retry_count"] += 1
                        if record["retry_count"] <= 4 and record["cursor"]:
                            delay = max(
                                2 ** record["retry_count"],
                                result.retry_after_seconds or 0,
                            )
                            record["retry_at"] = time.time() + delay
                            await self.save(tenant, session, record)
                            continue
                    elif (
                        record["cursor"]
                        and record["target_pages"] < MAX_PAGES_PER_TARGET
                    ):
                        record["retry_count"] = 0
                        await self.save(tenant, session, record)
                        await asyncio.sleep(0.25)
                        continue
                    if result.status != "complete" or result.continuation:
                        record["failures"].append(
                            {
                                **item,
                                "limitation": (
                                    "target_page_budget_exhausted"
                                    if record["target_pages"] >= MAX_PAGES_PER_TARGET
                                    else result.limitation
                                ),
                                "request_ids": [
                                    str(value) for value in result.request_ids
                                ],
                            }
                        )
                    record.update(
                        index=record["index"] + 1,
                        cursor=None,
                        target_pages=0,
                        retry_count=0,
                        retry_at=0,
                    )
                    await self.save(tenant, session, record)
                    await asyncio.sleep(0.25)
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
