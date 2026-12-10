"""Exchange pilot contracts for a separately authenticated, tenant-bound adapter.

Production does not register these commands until a workload administrator
transport and the tenant's constrained role group have been validated.
"""

from collections.abc import Callable, Mapping
from typing import Protocol
from uuid import UUID

EXCHANGE_AUDIENCE = "https://outlook.office365.com"
EXCHANGE_RESOURCE = UUID("00000002-0000-0ff1-ce00-000000000000")
EXCHANGE_APP_ROLE = UUID("dc50a0fb-09a3-484d-be87-e023b12c6440")
EXCHANGE_PERMISSION = "Exchange.ManageAsApp"
READ_COMMANDS = {
    "Get-OrganizationConfig": ("AuditDisabled", "OAuth2ClientProfileEnabled"),
    "Get-TransportConfig": ("SmtpClientAuthenticationDisabled",),
}


def review_manifest() -> dict:
    return {
        "state": "disabled_pending_exchange_authorization",
        "audience": EXCHANGE_AUDIENCE,
        "resource_application_id": str(EXCHANGE_RESOURCE),
        "application_role_id": str(EXCHANGE_APP_ROLE),
        "application_permission": EXCHANGE_PERMISSION,
        "collector_rbac_entries": list(READ_COMMANDS),
        "lifecycle_rbac_entries": [
            "Get-ServicePrincipal",
            "New-ServicePrincipal",
            "Remove-ServicePrincipal",
            "Get-RoleGroupMember",
            "Add-RoleGroupMember",
            "Remove-RoleGroupMember",
        ],
    }


def collect_configuration(
    tenant: UUID,
    authorized_tenant: UUID,
    read: Callable[[str, tuple[str, ...]], Mapping],
) -> list[dict]:
    """Project two singleton reads without exporting objects or accepting commands."""
    if tenant != authorized_tenant:
        raise ValueError("Exchange collector tenant mismatch")
    results = []
    for command, fields in READ_COMMANDS.items():
        try:
            response = read(command, fields)
        except (OSError, ValueError):
            response = {}
        if not isinstance(response, Mapping):
            response = {}
        values = {
            field: response.get(field) if type(response.get(field)) is bool else None
            for field in fields
        }
        results.append(
            {
                "source": command,
                "evidence_category": "configured",
                "status": "complete"
                if all(value is not None for value in values.values())
                else "partial"
                if any(value is not None for value in values.values())
                else "unavailable",
                "configured": values,
                "effective_enforcement": "unverified",
            }
        )
    return results


class ExchangeAdmin(Protocol):
    """Transport contract. Absence must be verified by Exchange, never inferred from denial."""

    tenant: UUID

    def lookup_for_principal(self, principal: UUID) -> UUID | None: ...
    def reference_owner(self, reference: UUID) -> tuple[UUID, UUID] | None: ...
    def create_reference(self, application: UUID, principal: UUID) -> UUID: ...
    def membership_exists(self, group: UUID, reference: UUID) -> bool: ...
    def add_membership(self, group: UUID, reference: UUID) -> None: ...
    def remove_membership(self, group: UUID, reference: UUID) -> None: ...
    def remove_reference(self, reference: UUID) -> None: ...


def provision_binding(
    admin: ExchangeAdmin, tenant: UUID, record: dict, group: UUID, save: Callable
) -> None:
    """Journal identity and write intent before each mutation of the approved scope."""
    if admin.tenant != tenant or "exchange" in record:
        raise ValueError("Exchange binding scope mismatch")
    application, principal = UUID(record["app_client_id"]), UUID(record["principal_id"])
    if admin.lookup_for_principal(principal) is not None:
        raise ValueError("Exchange reference already exists")
    exchange = record["exchange"] = {
        "tenant_id": str(tenant),
        "group_id": str(group),
        "state": "reconciliation_required",
        "reference_id": None,
        "membership_write_started": False,
    }
    save(record)
    reference = admin.create_reference(application, principal)
    if admin.reference_owner(reference) != (application, principal):
        raise ValueError("Exchange reference identity mismatch")
    exchange["reference_id"] = str(reference)
    save(record)
    if admin.membership_exists(group, reference):
        raise ValueError("Exchange membership already exists")
    exchange["membership_write_started"] = True
    save(record)
    admin.add_membership(group, reference)
    if not admin.membership_exists(group, reference):
        raise ValueError("Exchange membership verification failed")
    exchange["state"] = "verified"
    save(record)


def cleanup_binding(
    admin: ExchangeAdmin, tenant: UUID, record: dict, group: UUID, save: Callable
) -> bool:
    exchange = record["exchange"]
    if (
        admin.tenant != tenant
        or exchange["tenant_id"] != str(tenant)
        or exchange["group_id"] != str(group)
    ):
        raise ValueError("Exchange cleanup scope mismatch")
    if exchange["state"] == "cleaned":
        return True
    exchange["state"] = "reconciliation_required"
    save(record)
    if not exchange["reference_id"]:
        return False
    reference = UUID(exchange["reference_id"])
    owned = UUID(record["app_client_id"]), UUID(record["principal_id"])
    current = admin.reference_owner(reference)
    if current is not None and current != owned:
        raise ValueError("Exchange reference ownership mismatch")
    if admin.membership_exists(group, reference):
        if current is None or not exchange["membership_write_started"]:
            return False
        admin.remove_membership(group, reference)
    if admin.membership_exists(group, reference):
        return False
    if current is not None:
        admin.remove_reference(reference)
    if admin.reference_owner(reference) is not None or admin.membership_exists(
        group, reference
    ):
        return False
    exchange.update(state="cleaned", membership_absent=True, reference_absent=True)
    save(record)
    return True
