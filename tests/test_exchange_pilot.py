from uuid import UUID

import pytest

from auditor.exchange_pilot import (
    cleanup_binding,
    collect_configuration,
    provision_binding,
)
from auditor.provisioning import Journal, MicrosoftOperations

TENANT, SESSION, APP, PRINCIPAL, GROUP, REF = (UUID(int=n) for n in range(1, 7))


class Admin:
    tenant = TENANT

    def __init__(self):
        self.owner = None
        self.member = False
        self.refuse_removal = False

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
