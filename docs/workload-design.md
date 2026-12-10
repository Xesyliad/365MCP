# Phase 3 Microsoft 365 workload matrix

The initial deployment targets Microsoft's commercial cloud. Names in the
permission column identify candidate permission sets and their role boundaries.
A permission is requested only when an approved collector needs it. A successful
readiness probe establishes API access for that route and token. It does not
establish tenant licensing, coverage or effective enforcement.

| Workload | Configuration interface and evidence | Authentication, permissions and roles | Entitlement and gaps |
| --- | --- | --- | --- |
| SharePoint Online | Graph v1.0 `GET /admin/sharepoint/settings`. Collect tenant external sharing mode, allowed and blocked domains, invitation restrictions, idle sign-out, legacy authentication, site creation and sync restrictions. | Graph audience. Application or work/school delegated `SharePointTenantSettings.Read.All`. For delegated reads Microsoft lists Global Reader or SharePoint Administrator. Use the temporary application for the implemented collector. [Get SharePoint settings](https://learn.microsoft.com/en-us/graph/api/sharepointsettings-get?view=graph-rest-1.0) | Requires a provisioned SharePoint Online service. The tenant resource cannot inventory site-specific sharing overrides or prove use. Future site-scoped metadata may use `Sites.Selected` with verified per-site grants and cleanup. [Selected permissions](https://learn.microsoft.com/en-us/graph/permissions-selected-overview) |
| OneDrive | Same Graph tenant endpoint and collector. Capture tenant sync restrictions and deleted personal site retention configuration. | Same audience and permission. Selecting the shared workload requests the role once. | Check SharePoint/OneDrive service plans. Tenant settings do not describe each user's provisioned drive, sharing links, or personal site policy overrides. Drive enumeration requires separate review. [SharePoint settings resource](https://learn.microsoft.com/en-us/graph/api/resources/sharepointsettings?view=graph-rest-1.0) |
| Teams | Start with bounded Graph `GET /teams` and `GET /teams/{id}` for team visibility and available guest/member settings. Assess Teams admin PowerShell separately for effective user and tenant policies such as meetings, federation and messaging. | Graph app-only or work/school delegated `Team.ReadBasic.All` for list. Validate `TeamSettings.Read.All` for the planned detail projection and reuse it if the tested contract covers list, as documented. Per-team `TeamSettings.Read.Group` needs resource-specific consent and is a different workflow. Teams service admins can access teams outside their membership in delegated mode. [List teams](https://learn.microsoft.com/en-us/graph/api/teams-list?view=graph-rest-1.0) · [Get team](https://learn.microsoft.com/en-us/graph/api/team-get?view=graph-rest-1.0) | Requires Teams provisioned and licensed. Inventory and per-team settings do not cover assigned meeting or federation policies. Evaluate command-by-command supported app and Teams RBAC before implementing the separate adapter. [Teams PowerShell application authentication](https://learn.microsoft.com/en-us/microsoftteams/teams-powershell-application-authentication) |
| Exchange Online | Fixed Exchange Online PowerShell cmdlets, starting with transport rules, remote domains and organization policy. Project rule flags, ordering, predicates, assignments and exceptions. | Exchange Online audience and certificate app-only `Exchange.ManageAsApp`, plus appropriately scoped Exchange RBAC. A custom read-only role group is the candidate. Delegated administration requires an Exchange Online session and scoped RBAC permitting the selected cmdlets. An Entra Graph grant alone cannot assign the Exchange role. [Exchange Online app-only PowerShell](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2) | Requires provisioned Exchange Online. Validate module versions, cmdlet support and scope. Mailbox application RBAC does not establish visibility into tenant configuration. Omit mailbox and message content. |
| Defender for Office 365 | Candidate Exchange Online/Exchange Online Protection PowerShell `Get-AntiPhishPolicy`, `Get-SafeLinksPolicy`, `Get-SafeAttachmentPolicy` and paired rules for assignments and exceptions. Existing Graph Security incidents and alerts are telemetry. | Use the validated Exchange audience and restricted role group for policy reads. For telemetry use Graph app-only or delegated `SecurityIncident.Read.All` and `SecurityAlert.Read.All`. Validate the signed-in user's security role in any delegated telemetry design. [Defender PowerShell](https://learn.microsoft.com/en-us/defender-office-365/preset-security-policies) · [Graph security API](https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview) | Defender for Office 365 Plan 1/2 and workload integration affect feature availability. Validate presets, exclusions, and policy priority separately. Avoid email content and identity-heavy hunting rows. |
| Microsoft Purview | Evaluate fixed Security & Compliance PowerShell reads for DLP and retention policy and rules, locations and exclusions. Graph Audit Search is operational telemetry and its POST creates a query object. | Evaluate certificate app-only `Exchange.ManageAsApp` for the Security & Compliance connection and workload-specific role groups per candidate cmdlet. Delegated Security & Compliance uses the signed-in user's assigned Purview roles. Graph Audit uses Graph and workload-specific `AuditLogsQuery-*.Read.All` roles where implemented. [Security & Compliance app-only PowerShell](https://learn.microsoft.com/en-us/powershell/exchange/app-only-auth-powershell-v2) · [Graph Audit Search](https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0) | Licensing differs across Audit, DLP, and retention. Treat query creation as outside the existing GET-only policy collection contract. Verify workload licensing and unsupported cmdlets before accepting coverage. Avoid document, audit payload and message content. |

## Service discovery and approval

Plans disclose licensing dependencies without calling the tenant. Graph
`GET /subscribedSkus` is implemented for the explicit `licensing` selection.
Standalone discovery requests `LicenseAssignment.Read.All`. When an approved
combined plan already needs `Directory.Read.All` for other collectors, the
broker uses it for both documented purposes. Discovery alone does not add a
directory-wide role. The projection retains SKU and service plan identifiers
and provider-reported states. It omits purchased and assigned seat counts and
user licensing. A service plan and its provisioning
status are hints, independently of a readiness response, user licensing,
tenant feature switches or actual enforcement. Track unsupported, unlicensed
when positively established, unavailable and readable separately.
[Graph subscription discovery](https://learn.microsoft.com/en-us/graph/api/subscribedsku-list?view=graph-rest-1.0)

Graph-only collectors fit the existing approval and certificate flow. For
Exchange, Teams PowerShell and Security & Compliance, prove cmdlet-level
authorization and the ability to create and revoke only the temporary workload
role binding. First evaluate a broker with narrow, short-lived administrative
authorization in the same interactive workflow. Microsoft may require a
separate resource token or role activation. Document any required engineer
interaction and security trade-off before implementation. Avoid permanent
workload credentials and skip unsupported authorization models.

For site-selected and Teams resource-specific grants, the extra resource scope
and grant lifecycle are separate capabilities. Validate explicit resource
selection, an immutable grant receipt, revocation and post-cleanup denial
before adding them. Keep content endpoints outside the collector registry.

## Implementation and acceptance gates

| Stage | Synthetic validation | Explicitly authorized live acceptance |
| --- | --- | --- |
| SharePoint Online and OneDrive tenant settings | Validate the fixed GET, both documented wrapped and direct responses, projection, absent properties, provider denial, exact scope selection, preserved baseline, snapshot and cleanup. | One sign-in, one temporary app, exactly `SharePointTenantSettings.Read.All` for the isolated profile. Compare a sharing setting with the admin center. Read sealed evidence and findings, verify receipt/hash and post-cleanup denial. |
| Teams | Mock list pagination, bounded team detail expansion, scope reuse, and empty/disabled service. Assert excluded message and membership content. | Verify full bounded inventory for a known test set, sampled guest and member settings, and verified application cleanup. Distinguish tenant-policy gaps. |
| Exchange Online | Validate constrained read-only adapter, exact commands, denial for write commands, sanitized failures and restart between app/RBAC writes. | Compare selected transport rules and remote domain settings using an approved test tenant. Verify teardown of app and Exchange role bindings and prove subsequent denial. |
| Defender for Office 365 | Test policy-to-rule joins, precedence and exclusion handling with fixtures, and separate telemetry from policy results. | Compare sample policies and rule scopes with the security portal. Confirm licensed and unavailable features differ, and verify teardown. |
| Purview and resource-scoped collectors | Check licensing and cmdlet support, scope and grant reconciliation, absent and unavailable states, and exclusion of data content. | Compare one retention or DLP policy and scoped assignment in a test tenant. Verify removal of all workload/resource artefacts. |

No preview or candidate adapter enters the named comprehensive profile without
permission review and separate live acceptance.

## Exchange Online and Defender for Office 365 adapter design

Use one temporary certificate identity for collection and an independently
authorized, short-lived Exchange-capable administrator session for lifecycle
writes. The existing delegated Graph broker token cannot manage Exchange
role groups. Before implementing an Exchange broker path, prove the approved
workflow can acquire the correct workload audience and verify the same tenant,
administrator and audit scope. Do not reuse an Exchange or Graph access token
across audiences. A requirement for separate activation or approval must be
shown before provisioning.

Start with a preconfigured tenant role group containing only reviewed read
cmdlets and parameters, with no standing audit member. In an isolated test
tenant, resolve command entries using `Get-ManagementRole -Cmdlet` and confirm
the lowest permitted management role and scope for each command. Prove that
the lifecycle approver can create the Exchange service principal reference and
add/remove only the temporary principal's membership. Keep role-management
authority off the collector identity. [Microsoft Exchange cmdlet permissions](https://learn.microsoft.com/powershell/exchange/find-exchange-cmdlet-permissions?view=exchange-ps) · [Exchange role groups](https://learn.microsoft.com/en-us/exchange/permissions-exo/role-groups)

Allowlist the PowerShell module version, commands, parameters and returned
fields. Use selected property reads for transport rules, remote domains and
organizational policy. For Defender for Office 365, pair anti-phish, Safe Links,
and Safe Attachments policy and rule objects by verified server identity.
Retain precedence, assignments and exclusions without message content. Model
preset and built-in policies explicitly, and use separate Graph telemetry to
support any enforcement assessment. [Microsoft Defender preset policies](https://learn.microsoft.com/en-us/defender-office-365/preset-security-policies)

Journal Exchange principal and membership writes before calling the workload.
During cleanup revoke only the recorded membership and service principal
reference, verify absence by immutable ID, then complete Entra cleanup and link
both results to the snapshot receipt. Tests must interrupt each write, reject
unapproved cmdlets and mismatched IDs, and prove post-cleanup denial.
Readiness or cleanup failures close the live lease and retain reconciliation
state. Exchange and Defender for Office 365 configuration adapters remain in
design.

See the [Exchange pilot scope and release gates](exchange-pilot.md) for the
staged worker, exact proposed permissions, and the production authorization
and reconciliation blockers.
