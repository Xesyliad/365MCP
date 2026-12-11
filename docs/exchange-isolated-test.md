# Exchange Online isolated authorization test

This procedure is for review. The live tenant remains outside its scope. Use
a separate Exchange Online tenant, a named approver, and an immutable tenant
UUID. The Exchange workload remains disabled in production MCP.

## Roles and changes to approve

| Identity | Exact proposed scope |
| --- | --- |
| Temporary collector | One certificate-backed Entra app and its tenant service principal. One Exchange application role, `Exchange.ManageAsApp` (`dc50a0fb-09a3-484d-be87-e023b12c6440`) on Office 365 Exchange Online (`00000002-0000-0ff1-ce00-000000000000`). Use the commercial Exchange audience `https://outlook.office365.com`. |
| Custom collector role group | New and initially empty. Its only role entries are `Get-OrganizationConfig` and `Get-TransportConfig`, each with no cmdlet-specific parameters. Assign no built-in role directly, no delegating assignments, and no standing audit members. Bind the test to the returned immutable role group GUID. |
| Lifecycle operator | Exchange delegated authorization to use `Get-ServicePrincipal -Identity`, `New-ServicePrincipal -AppId -ObjectId -DisplayName`, `Remove-ServicePrincipal -Identity`, `Get-RoleGroupMember -Identity -ResultSize`, `Add-RoleGroupMember -Identity -Member`, and `Remove-RoleGroupMember -Identity -Member`. Scope group operations to the exact pilot group and reference. Nominate the operator in the collector group's `ManagedBy`. This ownership check is separate from the effective role entries; do not use `BypassSecurityGroupManagerCheck`. |
| Bootstrap and preflight reviewer | A separately authorized operator able to create and trim new management roles, create the dedicated role group and inspect it. The read-only preflight needs `Get-ManagementRoleEntry`, `Get-ManagementRoleAssignment`, `Get-RoleGroup`, `Get-RoleGroupMember`, and `Get-ServicePrincipal`. Do not add these inspection permissions to the collector. |
| Entra lifecycle operator | Existing delegated Graph `Application.ReadWrite.All` and `AppRoleAssignment.ReadWrite.All` for the isolated app. No new Graph permissions are needed by the collector. Preflight involving directory role and application grants can be checked by an existing directory reviewer outside the temporary app. |

Exchange RBAC roles must be derived from parent management roles that contain the
exact entries in the isolated tenant. If one parent lacks an entry, derive a
separate child role from the correct parent and combine the restricted roles.
There is no validated universal parent role for the lifecycle operator. Group
ownership restricts membership changes, but does not constrain Exchange service
principal creation by application ID. The isolated lifecycle runner must enforce
the approved tenant, app, reference and group IDs independently. Reject broader
role assignments rather than assuming scope from a role name.
[Microsoft cmdlet permission discovery](https://learn.microsoft.com/powershell/exchange/find-exchange-cmdlet-permissions)
· [Microsoft role group management](https://learn.microsoft.com/en-us/exchange/permissions-exo/role-groups)
· [Microsoft app-only authentication](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2?view=exchange-ps)

## Read-only preflight

Use a fresh, already connected, delegated Exchange reviewer session in the
isolated tenant. Run the following before authorizing changes. Start with only
`-TenantId` to find candidate role entries. Add the group, both Entra IDs, and
operator only when their immutable IDs or approved principal identity are known.

```powershell
& ./auditor/powershell/exchange_preflight.ps1 -TenantId $TestTenantId
& ./auditor/powershell/exchange_preflight.ps1 -TenantId $TestTenantId `
  -RoleGroupId $ApprovedGroupGuid -AppId $TemporaryAppId `
  -EntraPrincipalId $TemporaryEnterpriseObjectId -LifecycleOperator $ApprovedOperator
```

The report includes candidate parent entries, group role assignments and
parameters, group members, matching Exchange references and operator
assignments. A failed or capped query is inconclusive. Review inherited and
direct Exchange assignments, Entra directory roles, app-role grants and
other group memberships independently. This report cannot prove aggregate
effective authorization. Never use a failed lookup as proof of absence.

## RBAC bootstrap after approval

1. From the preflight, review each parent role and parameter set. Allocate unique
   child role names and one unique role group name in the isolated tenant.
   Verify the names are unused. Stop on collisions or inconclusive queries.
2. For each reviewed command, create a child role and trim it before any group
   assignment. The following is the reviewed template for the two collector
   entries. Supply only preflight-validated parent names. Use the same
   derive-and-trim procedure with the six explicit command parameter lists in
   the lifecycle manifest if a dedicated operator role is required.

   ```powershell
   foreach ($command in @('Get-OrganizationConfig', 'Get-TransportConfig')) {
       $child = $ApprovedChildNameByCommand[$command]
       $parent = $ApprovedParentByCommand[$command]
       if (-not $child -or -not $parent -or $child -eq $parent) { throw 'Missing approved role mapping.' }
       New-ManagementRole -Name $child -Parent $parent -ErrorAction Stop
       foreach ($entry in Get-ManagementRoleEntry -Identity "$child\*") {
           if ($entry.Name -cne $command) {
               Remove-ManagementRoleEntry -Identity "$child\$($entry.Name)" -Confirm:$false -ErrorAction Stop
           }
       }
       Set-ManagementRoleEntry -Identity "$child\$command" -Parameters $null -ErrorAction Stop
       $actual = @(Get-ManagementRoleEntry -Identity "$child\*")
       if ($actual.Count -ne 1 -or $actual[0].Name -cne $command -or
           @($actual[0].Parameters | Where-Object { $_ }).Count) {
           throw 'Collector role entry verification failed.'
       }
   }
   New-RoleGroup -Name $ApprovedNewRoleGroupName -Roles @($ApprovedChildNameByCommand.Values) `
       -ManagedBy $ApprovedOperator -ErrorAction Stop
   ```

3. Capture the role group GUID and rerun preflight. Confirm it has exactly the
   two restricted roles, no members, and no delegating assignments. Bind the
   isolated run to this GUID. The authorized bootstrap may leave the empty
   reviewed group and child role definitions for reuse. A separately approved
   teardown can remove these one-time configuration objects after the run.
   [New-ManagementRole](https://learn.microsoft.com/powershell/module/exchangepowershell/new-managementrole)
   · [Set-ManagementRoleEntry](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/set-managementroleentry?view=exchange-ps)
   · [Exchange Online role groups](https://learn.microsoft.com/en-us/exchange/permissions-exo/role-groups)

## Interactive authorization and isolated lifecycle

1. Use a dedicated test broker registration. Start the existing Graph approval
   for the isolated tenant. Before writes, attempt a separate Exchange-audience
   authorize request with `prompt=none` in the same browser session, using
   independently bound state, PKCE and nonce. The registration must already
   have the validated delegated scope for **Exchange Online PowerShell**.
   Verify tenant, operator subject, audience and required delegated scope
   before attempting read-only Exchange lifecycle preflight. A documented
   Exchange Admin API delegated scope does not establish PowerShell access.
2. Record zero additional interaction only if the silent request yields the
   correct token and the read-only Exchange connection succeeds. If Microsoft
   returns `login_required`, `consent_required` or `interaction_required`,
   request one Exchange-specific interactive continuation. Do not provision
   during this test. The current broker excludes offline access and never
   reuses an authorization code or the Graph token for Exchange. The exact
   delegated PowerShell scope and one-visible-approval outcome still require
   isolated validation. [Microsoft authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
   · [Connect-ExchangeOnline](https://learn.microsoft.com/powershell/module/exchangepowershell/connect-exchangeonline)
3. After explicit authorization to provision, create one temporary Entra
   app with the approved certificate and Exchange role. Record its verified
   client and enterprise principal IDs. Use a dedicated Exchange administrator
   transport to inspect the group and bind the temporary app. The Python fixture
   harness `run_isolated_binding_test` expects a verified isolated app in
   the journal and a tenant-bound admin adapter. It requires independently
   captured collector proof and always attempts verified teardown. The
   authenticated production adapter remains outside this preparation.
4. In a fresh PowerShell process, pass the in-memory pilot certificate with its
   private key to `exchange_verify_rbac.ps1 -TenantId $TestTenantId
   -AppId $TemporaryAppId -Organization $TestPrimaryDomain -Certificate $PilotCertificate`.
   The verifier opens and closes its own **unfiltered** certificate app-only
   session for proof of server RBAC. It rejects preexisting connections.
   Confirm the two GETs return three Boolean settings and that no candidate
   write command is exported. Never invoke a write command as a probe.
   Compare the result with the administrator's independent role evidence.
5. Verify membership absence and then Exchange reference absence by immutable
   IDs. Preserve both journal timestamps and hold the run in reconciliation if
   either result is uncertain. Complete Entra cleanup only after both checks
   pass. Verify final denial and the eventual authenticated receipt. The
   synthetic fixture does not produce a live receipt or mutate Graph.

## MCP delegated preflight

The optional `compose.exchange-preflight.yaml` overlay adds an unpublished
worker port and enables the standalone broker session for the configured
test tenant. It pins PowerShell 7.6.11 and ExchangeOnlineManagement 3.11.1.
The worker runs only the fixed read-only preflight. No collector or lifecycle
commands are exposed through it.

1. Call `manage_audit_session` with the authorized tenant, `action="start"`
   and `exchange_preflight=true`. Optionally pass `role_group_id` for an
   existing Exchange role group. Do not pass an audit profile or workloads.
2. Open the returned `authorization_url` and complete ordinary Microsoft
   identity verification. The broker then makes a separate browser request
   with `prompt=none` for the delegated Office 365 Exchange Online scope
   `https://outlook.office365.com/Exchange.Manage`. The broker binds that
   callback to the first tenant and operator, validates Exchange audience,
   broker client, delegated scope and token lifetime, and lets Exchange
   validate the token when connecting.
3. Call `manage_audit_session` with `action="status"` and the returned
   `session_id`. Read `exchange_preflight` for silent authorization status
   and any read-only worker evidence. `consent_required` identifies the
   delegated resource and scope to review. `interaction_required` identifies
   a browser-session or policy barrier. Neither state triggers another
   prompt or grants consent. Stop for explicit approval. Token success does
   not imply the operator holds the Exchange RBAC needed by discovery.

## Independent operator RBAC review

Start an identity-only `manage_audit_session` with the tenant and
`action="start"`. Complete Microsoft sign-in and poll `action="status"`
with the returned session ID. A verified session exposes
`verified_identity.oid` and `verified_identity.tid` with
`live_audit_authorized=false`.

An existing authorized reviewer should match that tenant-local object ID to
the user's current Entra record and UPN. Review active Entra roles that grant
Exchange access, including roles activated through PIM or inherited through
role-assignable groups. Historical principal lists cannot establish the
identity or privileges of this session's operator.

From an existing authorized Exchange Online PowerShell connection in the
same tenant, run a read-only lookup for that UPN and inspect its enabled
regular assignments and scopes:

```powershell
$assignments = Get-ManagementRoleAssignment -RoleAssignee $VerifiedUpn -Delegating $false
$assignments | Format-List Role,RoleAssigneeName,RoleAssigneeType,AssignmentMethod,Enabled,*Scope*
$assignments | Where-Object Enabled | Select-Object -ExpandProperty Role -Unique |
    ForEach-Object { Get-ManagementRoleEntry "$_\*" | Select-Object Role,Name,Parameters }
```

The role-assignee lookup covers direct and indirect role group assignments.
If inheritance or effective membership remains ambiguous, corroborate the
specific role with `Get-ManagementRoleAssignment -Role <role>
-GetEffectiveUsers -Delegating $false`. Record which discovery cmdlets
and any write cmdlets the existing assignments allow, their parameters and
their applicable scopes. Record unresolved evidence as unknown. Use the
reviewer's existing Microsoft authentication for this review.
[Find Exchange cmdlet permissions](https://learn.microsoft.com/en-us/powershell/exchange/find-exchange-cmdlet-permissions)
