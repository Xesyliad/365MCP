"""Authenticated encryption and conservative comparison for completed audit jobs."""

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_BYTES = 20 * 1024 * 1024
QUOTA = 64 * 1024 * 1024
MAX_SNAPSHOTS = 16


class History:
    def __init__(self, root: Path, key: bytes, retention_days: int):
        self.root = root
        self.cipher = AESGCM(key)
        self.retention_days = retention_days
        self.lock = Lock()

    def path(self, tenant: UUID, snapshot: UUID) -> Path:
        return self.root / str(tenant) / f"{snapshot}.snapshot"

    def records(self, tenant: UUID):
        directory = self.root / str(tenant)
        cutoff = datetime.now(UTC) - timedelta(days=self.retention_days)
        paths = []
        for path in directory.glob("*.snapshot"):
            if datetime.fromtimestamp(path.stat().st_mtime, UTC) < cutoff:
                path.unlink()
            else:
                paths.append(path)
        return paths

    def seal(self, tenant: UUID, identifier: UUID, job):
        if job.tenant_id != tenant or job.state not in {
            "complete",
            "complete_with_limitations",
        }:
            raise ValueError("Only finished tenant jobs can be sealed")
        record = {
            "schema_version": "1.0",
            "tenant_id": str(tenant),
            "snapshot_id": str(identifier),
            "captured_at": datetime.now(UTC).isoformat(),
            "freshness": "historical",
            "access_mode": getattr(job, "access_mode", "legacy_tenant"),
            "cleanup": getattr(job, "cleanup", None),
            "targets": [target.model_dump(mode="json") for target in job.targets],
            "profile": job.profile,
            "failures": job.failures,
            "pages": [
                {
                    "target_index": index,
                    "collection": result.model_dump(
                        mode="json", exclude={"continuation"}
                    )
                    | {"freshness": "historical"},
                }
                for index, result in zip(job.result_targets, job.results, strict=True)
            ],
        }
        payload = json.dumps(
            record, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        if len(payload) > MAX_BYTES:
            raise ValueError("Snapshot size limit reached")
        nonce = os.urandom(12)
        encrypted = nonce + self.cipher.encrypt(
            nonce, payload, tenant.bytes + identifier.bytes
        )
        with self.lock:
            path = self.path(tenant, identifier)
            if path.exists():
                return
            paths = self.records(tenant)
            if (
                len(paths) >= MAX_SNAPSHOTS
                or sum(item.stat().st_size for item in paths) + len(encrypted) > QUOTA
            ):
                raise ValueError("Tenant snapshot quota reached")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            temporary = path.parent / f".{uuid4()}.tmp"
            try:
                descriptor = os.open(
                    temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
                )
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(encrypted)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
                descriptor = os.open(path.parent, os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            finally:
                temporary.unlink(missing_ok=True)

    def list(self, tenant: UUID):
        with self.lock:
            return sorted(path.stem for path in self.records(tenant))

    def load(self, tenant: UUID, identifier: UUID):
        with self.lock:
            path = self.path(tenant, identifier)
            if path not in self.records(tenant):
                raise ValueError("Snapshot unavailable or expired")
            try:
                with path.open("rb") as stream:
                    encrypted = stream.read(MAX_BYTES + 29)
                if len(encrypted) > MAX_BYTES + 28:
                    raise ValueError("Snapshot integrity verification failed")
                payload = self.cipher.decrypt(
                    encrypted[:12], encrypted[12:], tenant.bytes + identifier.bytes
                )
                return json.loads(payload) | {
                    "sha256": hashlib.sha256(payload).hexdigest()
                }
            except (InvalidTag, OSError, ValueError):
                raise ValueError("Snapshot integrity verification failed") from None

    def delete(self, tenant: UUID, identifier: UUID):
        with self.lock:
            self.path(tenant, identifier).unlink(missing_ok=True)


def comparable_targets(snapshot):
    targets = {}
    for index, target in enumerate(snapshot["targets"]):
        key = json.dumps(target, sort_keys=True)
        # Repeated scopes do not establish an unambiguous comparison.
        if key in targets:
            targets[key] = None
            continue
        pages = [
            page["collection"]
            for page in snapshot["pages"]
            if page["target_index"] == index
        ]
        if (
            not pages
            or not pages[-1]["inventory_complete"]
            or not pages[-1]["projected_properties_complete"]
        ):
            targets[key] = None
            continue
        rows = [row for page in pages for row in page["evidence"]]
        if any(
            row.get("redacted_fields") or row.get("truncated_fields") for row in rows
        ):
            targets[key] = None
            continue
        signature = [
            pages[-1].get(field)
            for field in (
                "schema_version",
                "source",
                "api_version",
                "projection",
                "query_template",
                "lookback_days",
            )
        ]
        targets[key] = signature, {row["object_id"]: row["configured"] for row in rows}
    return targets


def compare(first, second):
    if first["tenant_id"] != second["tenant_id"]:
        raise ValueError("Tenant scope denied")
    before = comparable_targets(first)
    after = comparable_targets(second)
    targets = []
    for key in sorted(before.keys() | after.keys()):
        left, right = before.get(key), after.get(key)
        target = json.loads(key)
        if left is None or right is None or left[0] != right[0]:
            targets.append({"target": target, "status": "coverage_not_comparable"})
            continue
        a, b = left[1], right[1]
        changes = {
            "added": sorted(b.keys() - a.keys()),
            "removed": sorted(a.keys() - b.keys()),
            "changed": sorted(
                identifier
                for identifier in a.keys() & b.keys()
                if a[identifier] != b[identifier]
            ),
        }
        targets.append(
            {
                "target": target,
                "status": "observed_evidence_comparison",
                "counts": {kind: len(ids) for kind, ids in changes.items()},
                "sample_ids": {kind: ids[:5] for kind, ids in changes.items()},
            }
        )
    return targets
