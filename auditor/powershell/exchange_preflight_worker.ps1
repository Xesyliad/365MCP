$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try {
    if ($PSVersionTable.PSVersion.ToString() -ne '7.6.11') { throw 'Unexpected runtime' }
    $inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
    $commands = @('Get-ManagementRoleEntry','Get-ManagementRoleAssignment','Get-RoleGroup',
                  'Get-RoleGroupMember','Get-ServicePrincipal')
    Connect-ExchangeOnline -AccessToken $inputData.access_token -UserPrincipalName $inputData.upn `
        -CommandName $commands -ShowBanner:$false -SkipLoadingFormatData | Out-Null
    $parameters = @{TenantId = [guid]$inputData.tenant_id}
    if ($inputData.role_group_id) { $parameters.RoleGroupId = [guid]$inputData.role_group_id }
    & /worker/exchange_preflight.ps1 @parameters
} catch {
    [Console]::Error.WriteLine('Exchange read-only discovery failed.')
    exit 1
} finally {
    $inputData = $null
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
