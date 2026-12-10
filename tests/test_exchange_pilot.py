from uuid import UUID

import pytest

from auditor.exchange_pilot import (
    READ_COMMANDS,
    cleanup_binding,
    collect_configuration,
    provision_binding,
    reconcile_reference,
)
from auditor.provisioning import Journal, MicrosoftOperations

TENANT, SESSION, APP, PRINCIPAL, GROUP, REF = (UUID(int=n) for n in range(1, 7))


class Admin:
    tenant = TENANT

    def __init__(self):
        self.owner = None
        self.member = False
        self.refuse_removal = False
        self.group_entries = dict.fromkeys(READ_COMMANDS, ())
        self.principal_entries = self.group_entries.copy()

    def role_group_entries(self, group):
        assert group == GROUP
        return self.group_entries

    def effective_entries(self, reference):
        assert reference == REF
        return self.principal_entries

    def lookup_for_principal(self, principal):
        return REF if self.owner else None

    def reference_owner(self, reference):
        assert reference == REF
        return self.owner

    def create_reference(self, application, principal):
        self.owner = (application, principal)
        return REF

    def membership_exists(self, group, reference):
        assert (group, reference) == (GROUP, REF)
        return self.member

    def add_membership(self, group, reference):
        self.member = True

    def remove_membership(self, group, reference):
        if not self.refuse_removal:
            self.member = False

    def remove_reference(self, reference):
        self.owner = None


def test_exchange_worker_only_projects_allowlisted_configuration():
    calls = []

    def read(command, fields):
        calls.append(command)
        return {
            "AuditDisabled": False,
            "OAuth2ClientProfileEnabled": "yes",
            "MailboxBody": "private",
        }

    findings = collect_configuration(TENANT, TENANT, read)
    assert calls == ["Get-OrganizationConfig", "Get-TransportConfig"]
    assert findings[0]["configured"] == {
        "AuditDisabled": False,
        "OAuth2ClientProfileEnabled": None,
    }
    assert findings[1]["status"] == "unavailable"
    assert "private" not in str(findings)
    with pytest.raises(ValueError, match="tenant mismatch"):
        collect_configuration(TENANT, SESSION, read)


def test_exchange_cleanup_holds_entra_cleanup_until_verified(tmp_path):
    admin = Admin()
    journal = Journal(tmp_path / "journal.sqlite")
    record = {
        "state": "ready",
        "app_client_id": str(APP),
        "principal_id": str(PRINCIPAL),
    }

    def save(value):
        journal.put(TENANT, SESSION, value)

    provision_binding(admin, TENANT, record, GROUP, save)
    admin.refuse_removal = True
    assert not cleanup_binding(admin, TENANT, record, GROUP, save)
    assert (
        journal.get(TENANT, SESSION)["exchange"]["state"] == "reconciliation_required"
    )
    with MicrosoftOperations("synthetic") as lifecycle:
        assert not lifecycle.cleanup(TENANT, SESSION, journal)
    assert journal.get(TENANT, SESSION)["state"] == "cleanup_pending"
    admin.refuse_removal = False
    resumed = journal.get(TENANT, SESSION)
    assert cleanup_binding(admin, TENANT, resumed, GROUP, save)
    assert (
        resumed["exchange"]["reference_absent"]
        and resumed["exchange"]["membership_absent"]
    )
    assert cleanup_binding(admin, TENANT, resumed, GROUP, save)


def test_uncertain_exchange_reference_cannot_be_guessed():
    admin = Admin()
    record = {"app_client_id": str(APP), "principal_id": str(PRINCIPAL)}

    def uncertain_write(application, principal):
        admin.owner = (application, principal)
        raise OSError

    admin.create_reference = uncertain_write
    with pytest.raises(OSError):
        provision_binding(admin, TENANT, record, GROUP, lambda _: None)
    assert not cleanup_binding(admin, TENANT, record, GROUP, lambda _: None)
    assert admin.owner == (APP, PRINCIPAL)
    with pytest.raises(ValueError, match="reconciliation"):
        reconcile_reference(admin, TENANT, record, GROUP, APP, lambda _: None)
    reconcile_reference(admin, TENANT, record, GROUP, REF, lambda _: None)
    assert cleanup_binding(admin, TENANT, record, GROUP, lambda _: None)


@pytest.mark.parametrize("scope", ["preflight", "effective"])
def test_exchange_rejects_unapproved_rbac_commands(scope):
    admin = Admin()
    entries = admin.group_entries if scope == "preflight" else admin.principal_entries
    entries["Set-TransportConfig"] = ("SmtpClientAuthenticationDisabled",)
    record = {"app_client_id": str(APP), "principal_id": str(PRINCIPAL)}
    with pytest.raises(ValueError, match="approved read-only scope"):
        provision_binding(admin, TENANT, record, GROUP, lambda _: None)
    if scope == "preflight":
        assert "exchange" not in record and admin.owner is None
    else:
        assert record["exchange"]["state"] == "reconciliation_required"
        assert cleanup_binding(admin, TENANT, record, GROUP, lambda _: None)


def test_exchange_cleanup_requires_definite_membership_absence():
    admin = Admin()
    record = {"app_client_id": str(APP), "principal_id": str(PRINCIPAL)}
    provision_binding(admin, TENANT, record, GROUP, lambda _: None)
    admin.membership_exists = lambda *_: None
    with pytest.raises(ValueError, match="could not be verified"):
        cleanup_binding(admin, TENANT, record, GROUP, lambda _: None)
    assert record["exchange"]["state"] == "reconciliation_required"
    assert admin.owner == (APP, PRINCIPAL)


def test_restart_exposes_exchange_reconciliation_without_changing_graph_records(
    tmp_path,
):
    journal = Journal(tmp_path / "journal.sqlite")
    record = {
        "state": "ready",
        "app_client_id": str(APP),
        "principal_id": str(PRINCIPAL),
    }
    provision_binding(
        Admin(), TENANT, record, GROUP, lambda row: journal.put(TENANT, SESSION, row)
    )
    journal.put(TENANT, PRINCIPAL, {"state": "cleaned", "graph_only": True})
    Journal(journal.path).recover()
    exchange = journal.get(TENANT, SESSION)
    assert exchange["state"] == "cleanup_pending"
    assert exchange["exchange"]["state"] == "reconciliation_required"
    assert (
        exchange["exchange"]["reconciliation_reason"]
        == "exchange_cleanup_after_restart"
    )
    assert journal.get(TENANT, PRINCIPAL) == {"state": "cleaned", "graph_only": True}


@pytest.mark.parametrize("negative_proof", [False, True])
def test_isolated_exchange_validation_always_verifies_teardown(
    tmp_path, negative_proof
):
    from auditor.exchange_pilot import NEGATIVE_COMMANDS, run_isolated_binding_test

    admin = Admin()
    journal = Journal(tmp_path / "isolated.sqlite")
    journal.put(
        TENANT,
        SESSION,
        {
            "state": "isolated_exchange_test_app_verified",
            "app_client_id": str(APP),
            "principal_id": str(PRINCIPAL),
        },
    )

    def verify(tenant, app):
        assert (tenant, app) == (TENANT, APP)
        record = journal.get(tenant, SESSION)["exchange"]
        assert record["reference_id"] == str(REF)
        assert record["membership_write_started"] and record["state"] == "verified"
        assert admin.member
        return {
            "tenant_id": str(tenant),
            "app_id": str(app),
            "reads": {
                field: True for fields in READ_COMMANDS.values() for field in fields
            },
            "unavailable_write_commands": []
            if negative_proof
            else list(NEGATIVE_COMMANDS),
            "write_commands_invoked": 0,
        }

    result = run_isolated_binding_test(admin, journal, TENANT, SESSION, GROUP, verify)
    assert result["read_only_validation"] == (
        "failed" if negative_proof else "verified"
    )
    assert result["exchange_cleanup"] == "verified"
    completed = journal.get(TENANT, SESSION)
    assert completed["state"] == "cleanup_pending"
    assert (
        completed["exchange"]["membership_absent"]
        and completed["exchange"]["reference_absent"]
    )
    assert admin.owner is None and not admin.member
