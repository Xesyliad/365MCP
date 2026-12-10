"""Fixed Microsoft Graph provisioning workflow and crash-safe cleanup journal."""

import base64
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from auditor.exchange_pilot import verified_cleanup
from auditor.planning import RESOURCE_IDS
from auditor.registry import REGISTRY, Domain

ELEVATED_SCOPES = ["Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All"]


def plan(domains):
    rows = {}
    selected = set(domains)
    permissions = {REGISTRY[Domain(domain)].permission for domain in selected}
    alternatives = {
        "RoleAssignmentSchedule.Read.Directory": "RoleManagement.Read.Directory",
        "RoleEligibilitySchedule.Read.Directory": "RoleManagement.Read.Directory",
        "RoleManagementPolicy.Read.Directory": "RoleManagement.Read.Directory",
        "GroupMember.ReadBasic.All": "Group.Read.All",
        "LicenseAssignment.Read.All": "Directory.Read.All",
    }
    for domain in sorted(selected):
        entry = REGISTRY[Domain(domain)]
        if "Write" in entry.permission or ".Read" not in entry.permission:
            raise ValueError("Permission is outside the read-only catalogue")
        alternative = alternatives.get(entry.permission)
        permission = alternative if alternative in permissions else entry.permission
        key = (entry.provider, permission)
        rows.setdefault(key, []).append(domain)
    return [
        {
            "provider": provider,
            "permission": permission,
            "resource_app_id": RESOURCE_IDS[provider],
            "audience": provider.audience,
            "domains": dependencies,
        }
        for (provider, permission), dependencies in sorted(rows.items())
    ]


class Journal:
    def __init__(self, path: Path):
        self.path = path
        with self.connect() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS lifecycle (tenant TEXT, session TEXT, record TEXT, PRIMARY KEY(tenant,session))"
            )

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def put(self, tenant, session, record):
        with self.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO lifecycle VALUES (?, ?, ?)",
                (str(tenant), str(session), json.dumps(record)),
            )

    def get(self, tenant, session):
        with self.connect() as db:
            row = db.execute(
                "SELECT record FROM lifecycle WHERE tenant=? AND session=?",
                (str(tenant), str(session)),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def recover(self):
        with self.connect() as db:
            for tenant, session, raw in db.execute(
                "SELECT tenant,session,record FROM lifecycle"
            ).fetchall():
                record = json.loads(raw)
                exchange = record.get("exchange")
                pending_exchange = exchange is not None and not verified_cleanup(
                    exchange
                )
                if pending_exchange:
                    exchange["state"] = "reconciliation_required"
                    if not exchange.get("reconciliation_reason"):
                        exchange["reconciliation_reason"] = (
                            "exchange_cleanup_after_restart"
                        )
                if pending_exchange or record["state"] not in {
                    "cleaned",
                    "cleanup_pending",
                }:
                    record["state"] = "cleanup_pending"
                    db.execute(
                        "UPDATE lifecycle SET record=? WHERE tenant=? AND session=?",
                        (json.dumps(record), tenant, session),
                    )


def certificate(name, now):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    expiry = now + timedelta(hours=24)
    public = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(expiry)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private, hashes.SHA256())
    )
    credential = {
        "private_key": private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        "thumbprint": public.fingerprint(hashes.SHA1()).hex(),
    }
    return (
        credential,
        base64.b64encode(public.public_bytes(serialization.Encoding.DER)).decode(),
        expiry,
    )


class MicrosoftOperations:
    def __init__(self, access_token, transport=None):
        self.client = httpx.Client(
            base_url="https://graph.microsoft.com/v1.0/",
            trust_env=False,
            follow_redirects=False,
            timeout=8,
            transport=transport,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept-Encoding": "identity",
            },
        )

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.client.close()

    def read(self, path, params=None, absent=False):
        return self.request("GET", path, params=params, absent=absent)

    def request(self, method, path, *, params=None, body=None, absent=False):
        with self.client.stream(method, path, params=params, json=body) as response:
            if absent and response.status_code == 404:
                return None
            if not response.is_success:
                raise ValueError(
                    f"Microsoft lifecycle request rejected ({response.status_code})"
                )
            if response.status_code == 204:
                return None
            raw = bytearray()
            for chunk in response.iter_bytes():
                raw.extend(chunk)
                if len(raw) > 4_000_000:
                    raise ValueError("Microsoft lifecycle response too large")
            return json.loads(raw)

    def resolve(self, permissions):
        resolved = []
        resources = {}
        for entry in permissions:
            app_id = UUID(entry["resource_app_id"])
            if app_id not in resources:
                resources[app_id] = self.read(
                    f"servicePrincipals(appId='{app_id}')",
                    {"$select": "id,appId,appRoles"},
                )
            resource = resources[app_id]
            if resource["appId"] != str(app_id):
                raise ValueError("Microsoft resource identity mismatch")
            matches = [
                UUID(role["id"])
                for role in resource["appRoles"]
                if role.get("value") == entry["permission"]
                and role.get("isEnabled") is True
                and "Application" in role.get("allowedMemberTypes", [])
            ]
            if len(matches) != 1:
                raise ValueError("Exact enabled application role unavailable")
            resolved.append((str(UUID(resource["id"])), str(matches[0])))
        return resolved

    def provision(self, tenant, session, permissions, journal, operator):
        now = datetime.now(UTC).replace(microsecond=0)
        name = f"365MCP-Audit-{now:%Y%m%d-%H%M%S}-{session.hex}"
        keys, public, expiry = certificate(name, now)
        grants = self.resolve(permissions)
        requested_access = {}
        for entry, (_, role) in zip(permissions, grants, strict=True):
            requested_access.setdefault(entry["resource_app_id"], []).append(
                {"id": role, "type": "Role"}
            )
        record = {
            "state": "provisioning",
            "operator": operator,
            "application_name": name,
            "created_at": now.isoformat(),
            "credential_expires_at": expiry.isoformat(),
            "app_object_id": None,
            "app_client_id": None,
            "principal_id": None,
            "grants": [],
            "uncertain_write": True,
        }
        journal.put(tenant, session, record)
        app = self.request(
            "POST",
            "applications",
            body={
                "displayName": name,
                "signInAudience": "AzureADMyOrg",
                "requiredResourceAccess": [
                    {"resourceAppId": resource, "resourceAccess": roles}
                    for resource, roles in requested_access.items()
                ],
                "keyCredentials": [
                    {
                        "type": "AsymmetricX509Cert",
                        "usage": "Verify",
                        "key": public,
                        "startDateTime": now.isoformat(),
                        "endDateTime": expiry.isoformat(),
                    }
                ],
            },
        )
        record.update(
            app_object_id=str(UUID(app["id"])), app_client_id=str(UUID(app["appId"]))
        )
        journal.put(tenant, session, record)
        principal = self.request(
            "POST", "servicePrincipals", body={"appId": record["app_client_id"]}
        )
        if principal.get("appId") != record["app_client_id"]:
            raise ValueError("Provisioned principal identity mismatch")
        principal_id = record["principal_id"] = str(UUID(principal["id"]))
        record["principal_created_at_unix"] = datetime.now(UTC).timestamp()
        record["uncertain_write"] = False
        journal.put(tenant, session, record)
        for resource, role in grants:
            assignment = self.request(
                "POST",
                f"servicePrincipals/{resource}/appRoleAssignedTo",
                body={
                    "principalId": principal_id,
                    "resourceId": resource,
                    "appRoleId": role,
                },
            )
            if (
                assignment["principalId"],
                assignment["resourceId"],
                assignment["appRoleId"],
            ) != (principal_id, resource, role):
                raise ValueError("Microsoft grant identity mismatch")
            record["grants"].append({"resource_id": resource, "role_id": role})
            journal.put(tenant, session, record)
        actual = self.read(f"servicePrincipals/{principal_id}/appRoleAssignments")
        observed = {
            (row["resourceId"], row["appRoleId"])
            for row in actual["value"]
            if row["principalId"] == principal_id
        }
        if (
            "@odata.nextLink" in actual
            or observed != set(grants)
            or len(actual["value"]) != len(grants)
        ):
            raise ValueError("Temporary identity permissions could not be verified")
        record["roles_verified_at_unix"] = datetime.now(UTC).timestamp()
        record["state"] = "checking_permissions"
        journal.put(tenant, session, record)
        return record, keys

    def cleanup(self, tenant, session, journal):
        record = journal.get(tenant, session)
        if not record:
            return True
        exchange = record.get("exchange")
        if exchange is not None and not verified_cleanup(exchange):
            record["state"] = "cleanup_pending"
            record.setdefault("cleanup_started_at", datetime.now(UTC).isoformat())
            journal.put(tenant, session, record)
            return False
        if record["state"] == "cleaned":
            return True
        record["state"] = "cleanup_pending"
        record.setdefault("cleanup_started_at", datetime.now(UTC).isoformat())
        journal.put(tenant, session, record)
        app_id = record["app_client_id"]
        if not app_id:
            return False
        objects = [
            ("servicePrincipals", record["principal_id"]),
            ("applications", record["app_object_id"]),
        ]
        for collection, identifier in objects:
            if not identifier:
                continue
            path = f"{collection}/{UUID(identifier)}"
            row = self.read(path, {"$select": "id,appId"}, absent=True)
            if row is not None:
                if (row.get("id"), row.get("appId")) != (identifier, app_id):
                    raise ValueError("Cleanup object identity mismatch")
                self.request("DELETE", path, absent=True)
        if record["uncertain_write"]:
            # Never guess the identity of an object from a write with no verified response.
            return False
        if any(
            self.read(f"{collection}/{UUID(identifier)}", absent=True) is not None
            for collection, identifier in objects
            if identifier
        ):
            return False
        record["cleanup_verification"] = {
            "application_absent": True if record["app_object_id"] else None,
            "service_principal_absent": True if record["principal_id"] else None,
            "grant_verification": (
                "granting_service_principal_absent"
                if record["principal_id"]
                else "no_verified_service_principal"
            ),
        }
        record["cleanup_completed_at"] = datetime.now(UTC).isoformat()
        record["state"] = "cleaned"
        journal.put(tenant, session, record)
        return True
