"""Exchange pilot contracts for a separately authenticated, tenant-bound adapter.

Production does not register these commands until a workload administrator
transport and the tenant's constrained role group have been validated.
"""

from collections.abc import Callable, Collection, Mapping
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

EXCHANGE_AUDIENCE = "https://outlook.office365.com"
EXCHANGE_RESOURCE = UUID("00000002-0000-0ff1-ce00-000000000000")
EXCHANGE_APP_ROLE = UUID("dc50a0fb-09a3-484d-be87-e023b12c6440")
EXCHANGE_PERMISSION = "Exchange.ManageAsApp"
POWERSHELL_VERSION = "7.6.11"
EXCHANGE_MODULE_VERSION = "3.11.1"
NEGATIVE_COMMANDS = frozenset(
    {
        "Set-OrganizationConfig",
        "Set-TransportConfig",
        "New-ServicePrincipal",
        "Remove-ServicePrincipal",
        "Add-RoleGroupMember",
        "Remove-RoleGroupMember",
    }
)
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
        "runtime_review": {
            "powershell": POWERSHELL_VERSION,
            "exchange_online_management": EXCHANGE_MODULE_VERSION,
        },
        "administrator_authorization": "separate_exchange_audience_required",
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

    def role_group_entries(self, group: UUID) -> Mapping[str, Collection[str]]: ...
    def effective_entries(self, reference: UUID) -> Mapping[str, Collection[str]]: ...
    def lookup_for_principal(self, principal: UUID) -> UUID | None: ...
    def reference_owner(self, reference: UUID) -> tuple[UUID, UUID] | None: ...
    def create_reference(self, application: UUID, principal: UUID) -> UUID: ...
    def membership_exists(self, group: UUID, reference: UUID) -> bool: ...
    def add_membership(self, group: UUID, reference: UUID) -> None: ...
    def remove_membership(self, group: UUID, reference: UUID) -> None: ...
    def remove_reference(self, reference: UUID) -> None: ...


def verify_read_rbac(entries: Mapping[str, Collection[str]]) -> None:
    """Require the exact two reads with no cmdlet-specific parameters."""
    if set(entries) != READ_COMMANDS.keys() or any(entries.values()):
        raise ValueError(
            "Exchange collector RBAC differs from the approved read-only scope"
        )


def verified_cleanup(exchange: Mapping) -> bool:
    return (
        exchange.get("state") == "cleaned"
        and exchange.get("membership_absent") is True
        and exchange.get("reference_absent") is True
    )


def checked_membership(admin: ExchangeAdmin, group: UUID, reference: UUID) -> bool:
    present = admin.membership_exists(group, reference)
    if type(present) is not bool:
        raise ValueError("Exchange membership could not be verified")
    return present


def provision_binding(
    admin: ExchangeAdmin, tenant: UUID, record: dict, group: UUID, save: Callable
) -> None:
    """Journal identity and write intent before each mutation of the approved scope."""
    if admin.tenant != tenant or "exchange" in record:
        raise ValueError("Exchange binding scope mismatch")
    application, principal = UUID(record["app_client_id"]), UUID(record["principal_id"])
    verify_read_rbac(admin.role_group_entries(group))
    if admin.lookup_for_principal(principal) is not None:
        raise ValueError("Exchange reference already exists")
    exchange = record["exchange"] = {
        "tenant_id": str(tenant),
        "group_id": str(group),
        "state": "reconciliation_required",
        "reference_id": None,
        "membership_write_started": False,
        "app_client_id": str(application),
        "entra_principal_id": str(principal),
        "reconciliation_reason": "exchange_reference_write_unverified",
    }
    save(record)
    reference = admin.create_reference(application, principal)
    if admin.reference_owner(reference) != (application, principal):
        raise ValueError("Exchange reference identity mismatch")
    exchange["reference_id"] = str(reference)
    save(record)
    exchange["reconciliation_reason"] = "exchange_membership_not_verified"
    if checked_membership(admin, group, reference):
        raise ValueError("Exchange membership already exists")
    exchange["membership_write_started"] = True
    save(record)
    admin.add_membership(group, reference)
    if not checked_membership(admin, group, reference):
        raise ValueError("Exchange membership verification failed")
    verify_read_rbac(admin.effective_entries(reference))
    exchange.update(state="verified", reconciliation_reason=None)
    save(record)


def reconcile_reference(
    admin: ExchangeAdmin,
    tenant: UUID,
    record: dict,
    group: UUID,
    reference: UUID,
    save: Callable,
) -> None:
    """Accept an operator-supplied immutable reference only after matching both IDs."""
    exchange = record["exchange"]
    owned = exchange_scope(admin, tenant, record, group)
    if (
        exchange["state"] != "reconciliation_required"
        or exchange["reference_id"] is not None
        or exchange["membership_write_started"]
        or admin.lookup_for_principal(owned[1]) != reference
        or admin.reference_owner(reference) != owned
        or checked_membership(admin, group, reference)
    ):
        raise ValueError("Exchange reference reconciliation could not be verified")
    exchange.update(
        reference_id=str(reference), reconciliation_reason="exchange_cleanup_required"
    )
    save(record)


def exchange_scope(admin: ExchangeAdmin, tenant: UUID, record: dict, group: UUID):
    exchange = record["exchange"]
    if (
        admin.tenant != tenant
        or exchange["tenant_id"] != str(tenant)
        or exchange["group_id"] != str(group)
        or exchange.get("app_client_id") != record["app_client_id"]
        or exchange.get("entra_principal_id") != record["principal_id"]
    ):
        raise ValueError("Exchange cleanup scope mismatch")
    return UUID(record["app_client_id"]), UUID(record["principal_id"])


def cleanup_binding(
    admin: ExchangeAdmin, tenant: UUID, record: dict, group: UUID, save: Callable
) -> bool:
    exchange = record["exchange"]
    owned = exchange_scope(admin, tenant, record, group)
    if verified_cleanup(exchange):
        return True
    exchange.update(
        state="reconciliation_required",
        reconciliation_reason="exchange_reference_write_unverified"
        if not exchange["reference_id"]
        else "exchange_membership_absence_unverified",
    )
    save(record)
    if not exchange["reference_id"]:
        return False
    reference = UUID(exchange["reference_id"])
    current = admin.reference_owner(reference)
    if current is not None and current != owned:
        raise ValueError("Exchange reference ownership mismatch")
    if checked_membership(admin, group, reference):
        if current is None or not exchange["membership_write_started"]:
            return False
        admin.remove_membership(group, reference)
    if checked_membership(admin, group, reference):
        return False
    exchange.update(
        membership_absent=True,
        membership_verified_at=datetime.now(UTC).isoformat(),
        reconciliation_reason="exchange_reference_absence_unverified",
    )
    save(record)
    if current is not None:
        admin.remove_reference(reference)
    if admin.reference_owner(reference) is not None or checked_membership(
        admin, group, reference
    ):
        return False
    exchange.update(
        state="cleaned",
        reference_absent=True,
        reference_verified_at=datetime.now(UTC).isoformat(),
        reconciliation_reason=None,
    )
    save(record)
    return True


class BindingJournal(Protocol):
    def get(self, tenant: UUID, session: UUID) -> dict | None: ...
    def put(self, tenant: UUID, session: UUID, record: dict) -> None: ...


def run_isolated_binding_test(
    admin: ExchangeAdmin,
    journal: BindingJournal,
    tenant: UUID,
    session: UUID,
    group: UUID,
    verify_collector: Callable[[UUID, UUID], Mapping],
) -> dict:
    """Run an already authorized fixture app through binding and verified teardown."""
    record = journal.get(tenant, session)
    if not record or record.get("state") != "isolated_exchange_test_app_verified":
        raise ValueError("The isolated Entra fixture is not verified")

    def save(value):
        journal.put(tenant, session, value)

    result = {"read_only_validation": "failed", "exchange_cleanup": "not_required"}
    try:
        provision_binding(admin, tenant, record, group, save)
        app_id = UUID(record["app_client_id"])
        proof = verify_collector(tenant, app_id)
        reads = proof.get("reads")
        denied = proof.get("unavailable_write_commands")
        if (
            proof.get("tenant_id") != str(tenant)
            or proof.get("app_id") != str(app_id)
            or type(proof.get("write_commands_invoked")) is not int
            or proof["write_commands_invoked"] != 0
            or not isinstance(denied, list)
            or not all(isinstance(name, str) for name in denied)
            or set(denied) != NEGATIVE_COMMANDS
            or not isinstance(reads, Mapping)
            or set(reads)
            != {field for fields in READ_COMMANDS.values() for field in fields}
            or not all(type(value) is bool for value in reads.values())
        ):
            raise ValueError("Invalid independent Exchange collector proof")
        result["read_only_validation"] = "verified"
        result["configured"] = dict(reads)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    finally:
        if "exchange" in record:
            result["exchange_cleanup"] = "reconciliation_required"
            try:
                if cleanup_binding(admin, tenant, record, group, save):
                    result["exchange_cleanup"] = "verified"
            except (OSError, ValueError, KeyError, TypeError):
                pass
        record["state"] = "cleanup_pending"
        record["isolated_exchange_validation"] = result
        save(record)
    return result
