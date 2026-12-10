# Run in an isolated shell already connected as the authorized reviewer.
# A failed or oversized query makes the preflight inconclusive.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [guid]$RoleGroupId = [guid]::Empty,
    [guid]$EntraPrincipalId = [guid]::Empty,
    [guid]$AppId = [guid]::Empty,
    [string]$LifecycleOperator
)
$ErrorActionPreference = 'Stop'
if ($TenantId -eq [guid]::Empty -or
    (($EntraPrincipalId -eq [guid]::Empty) -ne ($AppId -eq [guid]::Empty))) {
    throw 'Supply a tenant and, when checking an application, both Entra IDs.'
}
$connections = @(Get-ConnectionInformation)
if ($connections.Count -ne 1 -or [guid]$connections[0].TenantID -ne $TenantId -or
    $connections[0].IsEopSession -ne $false) {
    throw 'Expected exactly one Exchange Online connection to the isolated tenant.'
}

$reads = @('Get-OrganizationConfig', 'Get-TransportConfig')
$lifecycle = [ordered]@{
    'Get-ServicePrincipal' = @('Identity')
    'New-ServicePrincipal' = @('AppId', 'ObjectId', 'DisplayName')
    'Remove-ServicePrincipal' = @('Identity')
    'Get-RoleGroupMember' = @('Identity', 'ResultSize')
    'Add-RoleGroupMember' = @('Identity', 'Member')
    'Remove-RoleGroupMember' = @('Identity', 'Member')
}
$roleEntries = [ordered]@{}
foreach ($command in @($reads) + @($lifecycle.Keys)) {
    $parameters = if ($lifecycle.Contains($command)) { $lifecycle[$command] } else { @() }
    $entries = if ($parameters.Count) {
        @(Get-ManagementRoleEntry -Identity "*\$command" -Parameters $parameters | Select-Object -First 101)
    } else {
        @(Get-ManagementRoleEntry -Identity "*\$command" | Select-Object -First 101)
    }
    if ($entries.Count -gt 100) { throw 'Role-entry preflight result is incomplete.' }
    $roleEntries[$command] = @($entries | Select-Object Role, Name, Parameters)
}

$matchingReferences = @()
if ($EntraPrincipalId -ne [guid]::Empty) {
    $references = @(Get-ServicePrincipal | Select-Object -First 101)
    if ($references.Count -gt 100) { throw 'Service principal preflight result is incomplete.' }
    $matchingReferences = @($references | Where-Object {
        [string]$_.ObjectId -eq [string]$EntraPrincipalId -or [string]$_.AppId -eq [string]$AppId
    } | Select-Object Identity, ObjectId, AppId)
}

$groupSummary = $null
$groupRoles = @()
$groupEntries = @()
$members = @()
if ($RoleGroupId -ne [guid]::Empty) {
    $group = @(Get-RoleGroup -Identity $RoleGroupId)
    if ($group.Count -ne 1 -or [guid]$group[0].Guid -ne $RoleGroupId) {
        throw 'Role group ID did not resolve exactly.'
    }
    $groupSummary = $group[0] | Select-Object Guid, ManagedBy, Roles
    $groupRoles = @(Get-ManagementRoleAssignment -RoleAssignee $RoleGroupId | Select-Object -First 101)
    if ($groupRoles.Count -gt 100) { throw 'Role assignments are incomplete.' }
    foreach ($role in @($groupRoles | Select-Object -ExpandProperty Role -Unique)) {
        $entries = @(Get-ManagementRoleEntry -Identity "$role\*" | Select-Object -First 101)
        if ($entries.Count -gt 100) { throw 'Group role entries are incomplete.' }
        $groupEntries += @($entries | Select-Object Role, Name, Parameters)
    }
    $members = @(Get-RoleGroupMember -Identity $RoleGroupId -ResultSize 101)
    if ($members.Count -gt 100) { throw 'Role group membership is incomplete.' }
    $members = @($members | Select-Object Guid, ExternalDirectoryObjectId)
}

$operatorAssignments = @()
if (-not [string]::IsNullOrWhiteSpace($LifecycleOperator)) {
    $operatorAssignments = @(Get-ManagementRoleAssignment -RoleAssignee $LifecycleOperator -Delegating $false |
        Select-Object -First 101)
    if ($operatorAssignments.Count -gt 100) { throw 'Operator role assignments are incomplete.' }
}
$unexpectedGroupEntries = @($groupEntries | Where-Object {
    $_.Name -cnotin $reads -or @($_.Parameters | Where-Object { $_ }).Count -gt 0
})
$observedReads = @($groupEntries | Where-Object { $_.Name -cin $reads } | Select-Object -ExpandProperty Name -Unique)
[ordered]@{
    tenant_id = $TenantId
    candidate_role_entries = $roleEntries
    role_group = $groupSummary
    group_assignments = @($groupRoles | Select-Object Role, RoleAssigneeType, AssignmentMethod, Delegating)
    group_entries = $groupEntries
    members = $members
    matching_service_principal_references = $matchingReferences
    operator_assignments = @($operatorAssignments | Select-Object Role, RoleAssigneeType, AssignmentMethod, RecipientWriteScope, ConfigWriteScope)
    potential_conflicts = [ordered]@{
        existing_members = $members.Count -gt 0
        existing_reference = $matchingReferences.Count -gt 0
        unexpected_group_entries = $unexpectedGroupEntries
        missing_required_reads = @($reads | Where-Object { $_ -cnotin $observedReads })
        delegating_assignments = @($groupRoles | Where-Object { $_.Delegating } | Select-Object -ExpandProperty Role)
    }
    effective_application_rbac = 'requires_independent_app_only_session_test'
} | ConvertTo-Json -Depth 8
