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

    def path(self, tenant: UUID, snapshot: UUID, *, checkpoint=False) -> Path:
        return (
            self.root
            / str(tenant)
            / f"{snapshot}.{'checkpoint' if checkpoint else 'snapshot'}"
        )

    def records(self, tenant: UUID, *, checkpoint=False):
        directory = self.root / str(tenant)
        cutoff = datetime.now(UTC) - timedelta(days=self.retention_days)
        paths = []
        for path in directory.glob("*.checkpoint" if checkpoint else "*.snapshot"):
            if datetime.fromtimestamp(path.stat().st_mtime, UTC) < cutoff:
                path.unlink()
                if not checkpoint:
                    path.with_suffix(".receipt").unlink(missing_ok=True)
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
            "targets": [
                target if isinstance(target, dict) else target.model_dump(mode="json")
                for target in job.targets
            ],
            "profile": job.profile,
            "workloads": getattr(job, "workloads", None),
            "coverage": getattr(job, "coverage", None),
            "termination": getattr(job, "termination", None),
            "broker_application_id": getattr(job, "broker_application_id", None),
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
        self.write(tenant, identifier, record)

    def cleanup_receipt(self, tenant, identifier, snapshot, state=None):
        """Authenticate a separate receipt linked to the immutable evidence hash."""
        path = self.path(tenant, identifier).with_suffix(".receipt")
        aad = tenant.bytes + identifier.bytes + b"cleanup-receipt"
        with self.lock:
            receipt = None
            if path.exists():
                try:
                    with path.open("rb") as stream:
                        data = stream.read(65_537)
                    if len(data) > 65_536:
                        raise ValueError
                    receipt = json.loads(self.cipher.decrypt(data[:12], data[12:], aad))
                    if receipt["snapshot_sha256"] != snapshot["sha256"]:
                        raise ValueError
                except (InvalidTag, OSError, ValueError, KeyError):
                    raise ValueError(
                        "Cleanup receipt integrity verification failed"
                    ) from None
            cleanup = state.get("cleanup") if state else None
            if (receipt and receipt["cleanup"]["state"] == "cleaned") or not cleanup:
                return receipt
            if state.get("live_audit_authorized") is not False or cleanup[
                "state"
            ] not in {"cleaned", "cleanup_pending"}:
                return receipt
            if not self.path(tenant, identifier).exists():
                raise ValueError("Snapshot unavailable or expired")
            receipt = {
                "schema_version": "1.0",
                "snapshot_sha256": snapshot["sha256"],
                "recorded_at": datetime.now(UTC).isoformat(),
                "live_audit_authorized": False,
                "reconciliation_required": cleanup["state"] != "cleaned",
                "cleanup": cleanup,
            }
            nonce = os.urandom(12)
            data = nonce + self.cipher.encrypt(nonce, json.dumps(receipt).encode(), aad)
            if len(data) > 65_536:
                raise ValueError("Cleanup receipt size limit reached")
            self.atomic_write(path, data)
            return receipt

    def save_checkpoint(self, tenant, identifier, record):
        self.write(tenant, identifier, record, checkpoint=True)

    def write(self, tenant, identifier, record, *, checkpoint=False):
        payload = json.dumps(
            record, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
        if len(payload) > MAX_BYTES:
            raise ValueError("Snapshot size limit reached")
        nonce = os.urandom(12)
        encrypted = nonce + self.cipher.encrypt(
            nonce,
            payload,
            tenant.bytes + identifier.bytes + (b"checkpoint" if checkpoint else b""),
        )
        with self.lock:
            path = self.path(tenant, identifier, checkpoint=checkpoint)
            if path.exists() and not checkpoint:
                return
            paths = [
                item
                for item in self.records(tenant, checkpoint=checkpoint)
                if item != path
            ]
            if (
                len(paths) >= (MAX_SNAPSHOTS + 4 if checkpoint else MAX_SNAPSHOTS)
                or sum(item.stat().st_size for item in paths) + len(encrypted) > QUOTA
            ):
                raise ValueError("Tenant snapshot quota reached")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.atomic_write(path, encrypted)

    @staticmethod
    def atomic_write(path, encrypted):
        temporary = path.parent / f".{uuid4()}.tmp"
        try:
            descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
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

    def checkpoints(self, tenant: UUID):
        with self.lock:
            return sorted(path.stem for path in self.records(tenant, checkpoint=True))

    def list(self, tenant: UUID):
        with self.lock:
            return sorted(path.stem for path in self.records(tenant))

    def load(self, tenant: UUID, identifier: UUID, *, checkpoint=False):
        with self.lock:
            path = self.path(tenant, identifier, checkpoint=checkpoint)
            if path not in self.records(tenant, checkpoint=checkpoint):
                raise ValueError("Snapshot unavailable or expired")
            try:
                with path.open("rb") as stream:
                    encrypted = stream.read(MAX_BYTES + 29)
                if len(encrypted) > MAX_BYTES + 28:
                    raise ValueError("Snapshot integrity verification failed")
                payload = self.cipher.decrypt(
                    encrypted[:12],
                    encrypted[12:],
                    tenant.bytes
                    + identifier.bytes
                    + (b"checkpoint" if checkpoint else b""),
                )
                return json.loads(payload) | {
                    "sha256": hashlib.sha256(payload).hexdigest()
                }
            except (InvalidTag, OSError, ValueError):
                raise ValueError("Snapshot integrity verification failed") from None

    def delete(self, tenant: UUID, identifier: UUID, *, checkpoint=False):
        with self.lock:
            path = self.path(tenant, identifier, checkpoint=checkpoint)
            path.unlink(missing_ok=True)
            if not checkpoint:
                path.with_suffix(".receipt").unlink(missing_ok=True)


def audit_artifact(snapshot, domain, row):
    cleanup = snapshot.get("cleanup") or {}
    values = row["configured"]
    identifiers = {
        "entra.applications": cleanup.get("app_object_id"),
        "entra.service_principals": cleanup.get("principal_id"),
    }
    if identifiers.get(domain) == row["object_id"]:
        return True
    app_id = cleanup.get("app_client_id")
    return bool(app_id and domain in identifiers and values.get("appId") == app_id)


VOLATILE_DOMAINS = {
    "defender.endpoint_machines",
    "defender.antivirus_health",
    "defender.device_vulnerabilities",
    "defender.vulnerability_detail",
    "defender.incidents",
    "defender.alerts",
    "defender.recommendations",
    "secure_score.history",
    "secure_score.detail",
    "entra.authentication_registration",
}


def filtered_pages(pages, domain=None, search=None):
    needle = search.casefold() if search else None
    for index, page in enumerate(pages):
        collection = page["collection"]
        if domain and collection["domain"] != domain:
            continue
        if needle is None:
            yield index, page
            continue
        matches = [
            row
            for row in collection["evidence"]
            if needle
            in json.dumps(
                [row["object_id"], row["configured"]], ensure_ascii=False
            ).casefold()
        ]
        if matches:
            yield (
                index,
                page
                | {
                    "collection": collection
                    | {
                        "evidence": matches,
                        "inventory_complete": False,
                        "limitation": "retained_evidence_search_filter",
                    }
                },
            )


SHARING_CAPABILITIES = {
    "disabled",
    "externalUserSharingOnly",
    "externalUserAndGuestSharing",
    "existingExternalUserSharingOnly",
}


def sharepoint_findings(row, index, domain, related_domains):
    values = row["configured"]
    truncated = set(row.get("truncated_fields", []))
    property_states = row.get("property_states", {})
    checks = (
        (
            "SPO-ANONYMOUS-SHARING-CONFIGURED@1",
            "sharingCapability",
            SHARING_CAPABILITIES,
        ),
        ("SPO-GUEST-RESHARING-CONFIGURED@1", "isResharingByExternalUsersEnabled", None),
        (
            "SPO-DOMAIN-RESTRICTIONS-CONFIGURED@1",
            "sharingDomainRestrictionMode",
            {"none", "allowList", "blockList"},
        ),
        ("SPO-LEGACY-AUTH-CONFIGURED@1", "isLegacyAuthProtocolsEnabled", None),
        ("SPO-IDLE-SIGNOUT-CONFIGURED@1", "idleSessionSignOut", None),
        (
            "OD-SYNC-RESTRICTIONS-CONFIGURED@1",
            "isUnmanagedSyncAppForTenantRestricted",
            None,
        ),
        (
            "SPO-INVITED-IDENTITY-MATCH-CONFIGURED@1",
            "isRequireAcceptingUserToMatchInvitedUserEnabled",
            None,
        ),
    )
    for rule, field, choices in checks:
        value = values.get(field)
        if field == "idleSessionSignOut":
            value = (
                value.get("isEnabled")
                if isinstance(value, dict) and "isEnabled" not in truncated
                else None
            )
        known = (
            field not in truncated
            and property_states.get(field, "configured") == "configured"
            and (
                isinstance(value, str) and value in choices
                if choices
                else type(value) is bool
            )
        )
        yield {
            "control_id": rule,
            "confidence": "observed_property" if known else "unknown",
            "applicability": "tenant_configured_policy",
            "configured_property": field,
            "configured_value": value if known else None,
            "status": "observed" if known else "unknown",
            "effective_enforcement": "unverified",
            "related_collected_domains": related_domains,
            "coverage_limitations": [
                "Tenant configuration only. Site and OneDrive overrides, Entra guest controls and Teams-connected sites can affect sharing. No runtime enforcement or actual exposure was assessed."
            ],
            "evidence_reference": {
                "page_index": index,
                "domain": domain,
                "object_id": row["object_id"],
                "request_id": row.get("request_id"),
            },
        }


def snapshot_findings(snapshot):
    """Report observed conditions with stable references and explicit scope."""
    rules = {
        "entra.conditional_access": (
            "CA-REPORT-ONLY@1",
            "state",
            "enabledForReportingButNotEnforced",
        ),
        "intune.device_compliance": ("INTUNE-PASSWORD@1", "passwordRequired", False),
        "defender.endpoint_machines": (
            "ENDPOINT-INACTIVE@1",
            "healthStatus",
            "Inactive",
        ),
        "defender.vulnerability_detail": (
            "CVE-VERIFIED-EXPLOIT@1",
            "exploitVerified",
            True,
        ),
    }
    related_domains = sorted(
        {
            page["collection"]["domain"]
            for page in snapshot["pages"]
            if page["collection"]["evidence"]
            and page["collection"]["domain"]
            in {
                "entra.conditional_access",
                "entra.cross_tenant_default",
                "entra.cross_tenant_partners",
                "m365.service_entitlements",
            }
        }
    )
    for index, page in enumerate(snapshot["pages"]):
        collection = page["collection"]
        domain = collection["domain"]
        for row in collection["evidence"]:
            if audit_artifact(snapshot, domain, row):
                continue
            if domain == "sharepoint.tenant_settings":
                yield from sharepoint_findings(row, index, domain, related_domains)
                continue
            values = row["configured"]
            checks = []
            if domain in rules:
                rule, field, expected = rules[domain]
                if (
                    field not in row.get("truncated_fields", [])
                    and values.get(field) == expected
                ):
                    checks.append(rule)
            if domain in {"entra.applications", "entra.service_principals"}:
                for field in ("passwordCredentials", "keyCredentials"):
                    for credential in values.get(field) or []:
                        try:
                            start = datetime.fromisoformat(
                                credential.get("startDateTime") or ""
                            )
                            end = datetime.fromisoformat(
                                credential.get("endDateTime") or ""
                            )
                            if start.tzinfo and end.tzinfo and (end - start).days > 730:
                                checks.append("APP-CREDENTIAL-LIFETIME@1")
                                break
                        except (TypeError, ValueError):
                            continue
            for control in dict.fromkeys(checks):
                yield {
                    "control_id": control,
                    "confidence": "observed_property",
                    "applicability": "observed_object_only",
                    "coverage_limitations": [
                        "Retained evidence only. Effective enforcement and tenant-wide coverage require corroboration."
                    ],
                    "evidence_reference": {
                        "page_index": index,
                        "domain": domain,
                        "object_id": row["object_id"],
                        "request_id": row.get("request_id"),
                    },
                }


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
        rows = [
            row
            for page in pages
            for row in page["evidence"]
            if not audit_artifact(snapshot, target["domain"], row)
        ]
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
        if target["domain"] in VOLATILE_DOMAINS:
            targets.append({"target": target, "status": "volatile_telemetry"})
            continue
        if target["domain"] in (
            "entra.application_owners",
            "entra.service_principal_owners",
            "entra.application_role_grants",
            "entra.federated_credentials",
        ) and any(
            target.get("parent_id")
            and target["parent_id"]
            in {
                (snapshot.get("cleanup") or {}).get("app_object_id"),
                (snapshot.get("cleanup") or {}).get("principal_id"),
            }
            for snapshot in (first, second)
        ):
            targets.append({"target": target, "status": "temporary_audit_artifact"})
            continue
        if left is not None and right is not None and left[0] != right[0]:
            targets.append(
                {"target": target, "status": "collector_or_projection_changed"}
            )
            continue
        if left is None or right is None:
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


def aggregate_snapshot(snapshot):
    """Summarize retained evidence without treating incomplete inventory as absence."""
    counts = {}
    cves = set()
    devices = set()
    entitlement_plans = set()
    entitlement_plan_entries = 0
    entitlement_plan_identified_entries = 0
    entitlement_pages = []
    sharepoint_pages = []
    for page in snapshot["pages"]:
        collection = page["collection"]
        domain = collection["domain"]
        summary = counts.setdefault(domain, {"pages": 0, "observed_records": 0})
        summary["pages"] += 1
        summary["observed_records"] += len(collection["evidence"])
        if domain == "m365.service_entitlements":
            entitlement_pages.append(collection)
            for row in collection["evidence"]:
                for plan in row["configured"].get("servicePlans") or []:
                    if isinstance(plan, dict):
                        entitlement_plan_entries += 1
                        try:
                            identifier = UUID(plan.get("servicePlanId") or "")
                        except (AttributeError, TypeError, ValueError):
                            continue
                        entitlement_plan_identified_entries += 1
                        entitlement_plans.add(identifier)
        if domain == "sharepoint.tenant_settings":
            sharepoint_pages.append(collection)
        if domain == "defender.device_vulnerabilities":
            for row in collection["evidence"]:
                values = row["configured"]
                if isinstance(values.get("cveId"), str):
                    cves.add(values["cveId"])
                if isinstance(values.get("machineId"), str):
                    devices.add(values["machineId"])
    result = {
        "freshness": "historical",
        "domains": counts,
        "observed_distinct_cves": len(cves),
        "observed_devices_with_exposures": len(devices),
        "limitations": snapshot["failures"][:20],
        "limitation_count": len(snapshot["failures"]),
    }
    if entitlement_pages or sharepoint_pages:

        def api_access(pages):
            if any(
                page.get("api_access") == "observed" or page.get("pages_read", 0) > 0
                for page in pages
            ):
                return "observed"
            if any(page.get("api_access") == "unavailable" for page in pages):
                return "unavailable"
            return "unknown" if pages else "not_observed"

        licensing_reads = any(
            page.get("pages_read", 0) > 0 for page in entitlement_pages
        )
        licensing_access = api_access(entitlement_pages)
        result["workload_observations"] = {
            "tenant_subscriptions": {
                "api_access": licensing_access,
                "observed_service_plan_count": len(entitlement_plans)
                if licensing_reads
                else None,
                "retained_service_plan_entries": entitlement_plan_entries
                if licensing_reads
                else None,
                "repeated_service_plan_id_entries": entitlement_plan_identified_entries
                - len(entitlement_plans)
                if licensing_reads
                else None,
                "service_plan_entries_without_valid_id": entitlement_plan_entries
                - entitlement_plan_identified_entries
                if licensing_reads
                else None,
                "inventory_coverage": (
                    "complete"
                    if entitlement_pages
                    and entitlement_pages[-1].get("inventory_complete")
                    and entitlement_pages[-1].get("projected_properties_complete")
                    else "partial"
                    if licensing_reads
                    else "unknown"
                ),
                "tenant_service_entitlement": "provider_inventory_observed"
                if licensing_reads
                else "unknown",
                "user_license_assignment": "not_assessed",
            },
            "sharepoint_onedrive": {
                "api_access": api_access(sharepoint_pages),
                "effective_enforcement": "not_assessed",
            },
        }
    return result
