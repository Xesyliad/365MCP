# Exchange Online pilot scope for review

The Exchange pilot is staged for synthetic validation. The production MCP
broker does not advertise or provision it. The current broker obtains a Graph
delegated token. It has no verified Exchange administrator session or tenant
read-only Exchange role group, and the deployed Python image has no pinned
PowerShell runtime. Enabling the pilot requires a validated administrator
authorization and cleanup path first.

## Exact candidate manifest

| Identity | Proposed permission or RBAC scope |
| --- | --- |
| Temporary audit application | Office 365 Exchange Online `Exchange.ManageAsApp` only for the Exchange collector. Resource application ID `00000002-0000-0ff1-ce00-000000000000`. Application role ID `dc50a0fb-09a3-484d-be87-e023b12c6440`. The target is Exchange Online PowerShell on `https://outlook.office365.com`. Use a short-lived certificate-backed app-only session. [Microsoft app-only authentication](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2?view=exchange-ps) |
| Exchange collector RBAC | One tenant-approved custom role group, identified by immutable ID, with read entries for `Get-OrganizationConfig` and `Get-TransportConfig` and no identity parameters or write commands required by the collector. Confirm which management roles contain these exact entries in the target environment with `Get-ManagementRole -Cmdlet` before assigning the group. The worker retains only `AuditDisabled`, `OAuth2ClientProfileEnabled`, and `SmtpClientAuthenticationDisabled`. [Exchange cmdlet permissions](https://learn.microsoft.com/powershell/exchange/find-exchange-cmdlet-permissions?view=exchange-ps) · [SMTP AUTH](https://learn.microsoft.com/en-us/Exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission) |
| Entra lifecycle administrator | Existing delegated Graph `Application.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All` with authority to create the temporary app and assign the Exchange application role. This token authorizes Graph only. |
| Exchange lifecycle administrator | Separately scoped Exchange Online PowerShell authorization and Exchange RBAC allowing `Get-ServicePrincipal`, `New-ServicePrincipal`, `Remove-ServicePrincipal`, `Get-RoleGroupMember`, `Add-RoleGroupMember`, and `Remove-RoleGroupMember` for the temporary principal and approved role group. Confirm the tenant's effective roles and membership restrictions. These capabilities are excluded from the audit application's role group. [Exchange service principal references](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-serviceprincipal?view=exchange-ps) |

The candidate collector needs no Graph application role for its own reads. The
Microsoft Exchange Online Admin API is a separate surface with different
permission names and a limited command set. Its endpoints do not supply the
role-group lifecycle above. [Admin API endpoints](https://learn.microsoft.com/en-us/exchange/reference/admin-api-endpoints-reference)

## Before live acceptance

1. Validate the pinned PowerShell module and certificate or certificate-backed
   access-token connection on an isolated worker. Verify the tenant returned by
   `Get-ConnectionInformation` before executing either read. Confirm the
   published certificate compatibility requirements for the selected connection
   path.
2. Validate that the interactive flow can obtain Exchange administrator
   authorization bound to the same user and tenant for the required lifecycle
   operations. A single temporary app is the design. A single browser approval
   remains unverified for the Exchange lifecycle. Keep Exchange disabled if an
   additional approval, broader permanent grant, or insecure credential
   handoff would be required.
3. Verify the preconfigured read-only role group and wire the Exchange
   administrator transport to the journaled binding operations. Verify that a
   mismatch, an uncertain write, or a failed absence check leaves
   reconciliation required. The global cleanup guard holds the record open
   until both Exchange artefacts have been verified absent.
4. During explicitly authorized live acceptance, compare the three settings
   with Exchange administration, seal the evidence, verify Exchange membership
   and reference absence followed by Entra object absence, and confirm
   post-cleanup access denial. These settings describe organization
   configuration, with mailbox overrides and real protocol use outside scope.

The application role permits app-only connection. The separate Exchange RBAC
role group is what confines available administrative commands. No mailbox
message, attachment, recipient list, or audit log content is collected.
