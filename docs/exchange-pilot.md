# Exchange Online pilot scope for review

The Exchange pilot remains disabled for live provisioning. The runtime pin and
worker can be verified in an isolated Ubuntu container. The production Python
images do not run PowerShell. A verified Exchange administrator transport and
a tenant-specific constrained role group remain prerequisites.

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

## Runtime and RBAC validation

The validation target is Ubuntu 24.04, PowerShell 7.6.11 LTS on linux-x64,
and ExchangeOnlineManagement 3.11.1. Run `bash tests/validate_exchange_runtime.sh`
from the repository. The script checks the PowerShell and module archive SHA-256
pins and uses a digest-pinned Microsoft Ubuntu runtime image. Module import,
cmdlet and parameter discovery and worker execution run without network access.
Real-module import verifies compatibility and the connection command contract.
Worker behavior uses synthetic Exchange commands. Microsoft-side role
enforcement and certificate-token sign-in require a separate test tenant.
[Microsoft Exchange Online PowerShell module support](https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell-v2)

For the collector, require both reviewed reads and reject any additional
effective cmdlet or cmdlet-specific parameter. Check the proposed group before
creating the Exchange reference and check the principal's effective role
entries after adding the temporary membership. Include direct and inherited
roles during the latter check. Do not pass Exchange common parameters off as
role-specific scope. The worker fixes its command list and projects three
configuration properties.

For the lifecycle operator, membership changes need the applicable Exchange
cmdlet entries and authority over the group. Prefer delegating the exact
group through its ManagedBy configuration. Bypassing the owner check requires
Organization Management or Role Management and is outside this pilot's
proposed operational scope. Resolve New/Get/Remove-ServicePrincipal and the
membership command entries with Get-ManagementRoleEntry in an isolated tenant.
The exact minimal custom lifecycle role depends on the available parent roles
and scope. Global Administrator is not a required assumption.
[Exchange role group membership checks](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/add-rolegroupmember)
· [Exchange cmdlet permissions](https://learn.microsoft.com/powershell/exchange/find-exchange-cmdlet-permissions)

## Approval and audience boundary

Microsoft's authorization code exchange yields an access token for one
resource. A Graph token cannot administer Exchange. The current broker
excludes offline access on purpose and redeems the code once. Evaluate a
second audience-specific authorization request with prompt=none and existing
Exchange consent in an isolated tenant. Require the same verified tenant and
operator, state and PKCE, an Exchange audience and the designated role.
This can avoid a second visible prompt when consent, session and Conditional
Access all permit it. If Microsoft requires interaction, allow only the
Exchange-specific continuation of the same audit plan and perform it before
provisioning. Request no permanent privileged token or refresh-token storage.
The documented Admin API permissions are for a different command surface and
do not establish a delegated PowerShell lifecycle flow. A supported
Exchange PowerShell administrator token acquisition path remains to be
validated before activation.
[Microsoft identity authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
· [Exchange PowerShell connection parameters](https://learn.microsoft.com/powershell/module/exchangepowershell/connect-exchangeonline)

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

## Reconciliation

Each audit journal separates the Exchange group ID, verified reference ID and
owning Entra IDs from the Entra deletion records. It saves the membership
write intent and independent membership and reference absence timestamps.
If the create response was lost, an Exchange operator can supply the exact
reference through the isolated reconciliation contract only after the
adapter matches both recorded Entra identifiers and verifies the absence of
membership before adoption. No lookup by display name authorizes deletion.
A denial or indeterminate query leaves reconciliation pending.

Until an Exchange admin transport is enabled, MCP refuses the Graph-only
reconcile action for a pending Exchange binding and reports
`exchange_reconciliation_requires_workload_administrator`. Verified
Exchange removal gates Entra cleanup and receipt completion. No new live
workload approval is exposed by this change.

See the [isolated authorization test procedure](exchange-isolated-test.md)
for the exact role bootstrap template, read-only preflight and execution gates.
