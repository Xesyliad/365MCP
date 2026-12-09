"""Bounded, in-memory collection jobs for a single MCP deployment."""

import asyncio
import time
from dataclasses import dataclass, field, replace
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from auditor.graph import Collection, Cursor, Graph
from auditor.references import ObjectID
from auditor.registry import REGISTRY, Domain


class JobTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: Domain
    object_id: ObjectID | None = None
    parent_id: ObjectID | None = None


MAX_JOB_PAGES = 128
MAX_SLICE_PAGES = 24
MAX_TARGETS = 32

JobProfile = Literal["inventory", "security_configuration", "targeted_investigation"]


@dataclass
class AuditJob:
    tenant_id: UUID
    targets: tuple[JobTarget, ...]
    profile: JobProfile
    page_budget: int
    active_seconds: int
    expires: float
    results: list[Collection] = field(default_factory=list)
    result_targets: list[int] = field(default_factory=list)
    target_index: int = 0
    continuation: Cursor | None = None
    failures: list[dict] = field(default_factory=list)
    state: str = "queued"
    reason: str | None = None
    resume_after: float = 0
    task: asyncio.Task | None = None
    access_mode: str = "legacy_tenant"
    cleanup: dict | None = None


class AuditJobs:
    def __init__(self, graph: Graph, retention_seconds: int = 600, on_finish=None):
        self.graph = graph
        self.on_finish = on_finish
        self.retention_seconds = retention_seconds
        self.jobs: dict[UUID, AuditJob] = {}
        self.active = asyncio.Semaphore(1)

    def start(
        self,
        tenant_id: UUID,
        targets: Annotated[
            list[JobTarget], Field(min_length=1, max_length=MAX_TARGETS)
        ],
        profile: JobProfile,
        page_budget: int,
        active_seconds: int,
    ) -> UUID:
        if self.on_finish and self.jobs:
            raise ValueError("Interactive sessions allow one audit job")
        for target in targets:
            collector = REGISTRY[target.domain]
            needs_parent = "{parent}" in collector.path or bool(collector.parent_filter)
            if needs_parent != (target.parent_id is not None):
                raise ValueError("Collector parent ID requirement was not met")
            if collector.mode == "object" and target.object_id is None:
                raise ValueError("Object collectors require an object ID")
        for job_id, job in list(self.jobs.items()):
            if job.expires <= time.monotonic() and (
                job.task is None or job.task.done()
            ):
                del self.jobs[job_id]
        if len(self.jobs) >= 4:
            raise ValueError("Audit job capacity reached")
        job_id = uuid4()
        job = AuditJob(
            tenant_id,
            tuple(targets),
            profile,
            page_budget,
            active_seconds,
            time.monotonic() + self.retention_seconds,
        )
        if self.on_finish:
            job.access_mode = "interactive_session"
        self.jobs[job_id] = job
        job.task = asyncio.create_task(self.run(job))
        return job_id

    def get(self, tenant_id: UUID, job_id: UUID) -> AuditJob:
        job = self.jobs.get(job_id)
        if job is None or job.tenant_id != tenant_id or job.expires <= time.monotonic():
            raise ValueError("Invalid or expired audit job")
        return job

    async def run(self, job: AuditJob):
        try:
            async with self.active:
                deadline = min(time.monotonic() + job.active_seconds, job.expires)
                job.state = "running"
                job.reason = None
                slice_pages = 0
                while job.target_index < len(job.targets):
                    if time.monotonic() >= job.expires:
                        job.state, job.reason = "expired", "job_retention_expired"
                        return
                    if len(job.results) >= MAX_JOB_PAGES:
                        job.state, job.reason = "incomplete", "job_storage_limit"
                        return
                    if slice_pages >= job.page_budget:
                        job.state, job.reason = "paused", "job_page_budget"
                        return
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        job.state, job.reason = "paused", "job_deadline"
                        return
                    target = job.targets[job.target_index]
                    result = await self.graph.collect(
                        job.tenant_id,
                        target.domain,
                        20,
                        target.object_id,
                        parent_id=target.parent_id,
                        continuation=job.continuation,
                        summary=job.profile == "inventory",
                        deadline_seconds=remaining,
                    )
                    slice_pages += 1
                    if result.continuation:
                        cursor = self.graph.cursors.get(result.continuation)
                        if cursor is None:
                            job.state, job.reason = (
                                "incomplete",
                                "checkpoint_unavailable",
                            )
                            return
                        job.continuation = replace(cursor, expires=job.expires)
                    else:
                        job.continuation = None
                    if result.evidence or not result.retryable:
                        job.results.append(result)
                        job.result_targets.append(job.target_index)
                    if result.retryable:
                        if result.limitation == "request_deadline" and remaining <= 30:
                            job.state, job.reason = "paused", "job_deadline"
                            return
                        job.resume_after = time.monotonic() + (
                            result.retry_after_seconds or 2
                        )
                        job.state, job.reason = "paused", result.limitation
                        return
                    if result.continuation is None:
                        if result.status != "complete":
                            job.failures.append(
                                {
                                    "target_index": job.target_index,
                                    "domain": target.domain,
                                    "limitation": result.limitation,
                                    "upstream_error_code": result.upstream_error_code,
                                    "upstream_http_status": result.upstream_http_status,
                                    "request_ids": [
                                        str(value) for value in result.request_ids
                                    ],
                                }
                            )
                        job.target_index += 1
                job.state = "complete_with_limitations" if job.failures else "complete"
        except asyncio.CancelledError:
            job.state, job.reason = "cancelled", "client_cancelled"
            raise
        except ValueError:
            job.state, job.reason = "incomplete", "invalid_or_expired_collection_scope"
        finally:
            if self.on_finish and job.state in {
                "complete",
                "complete_with_limitations",
                "incomplete",
                "cancelled",
                "expired",
            }:
                try:
                    status = await self.on_finish()
                    job.cleanup = status.get("cleanup")
                except ValueError:
                    pass  # The broker also closes the lease when its independent deadline expires.

    def cancel(self, job: AuditJob):
        if job.task and not job.task.done():
            job.task.cancel()
        if job.state in {"queued", "running", "paused"}:
            job.state, job.reason = "cancelled", "client_cancelled"

    def resume(self, job: AuditJob):
        if job.state not in {"paused", "cancelled"} or (
            job.task and not job.task.done()
        ):
            raise ValueError("Audit job cannot be resumed in its current state")
        if time.monotonic() < job.resume_after:
            raise ValueError("Audit job is waiting for its retry interval")
        job.state = "queued"
        job.task = asyncio.create_task(self.run(job))
