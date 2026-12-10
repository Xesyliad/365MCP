# Open a fresh, unfiltered certificate app-only session for independent proof.
# This script checks command availability. It never invokes a write cmdlet.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$AppId,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}\.onmicrosoft\.com$')][string]$Organization,
    [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
)
$ErrorActionPreference = 'Stop'
if ($TenantId -eq [guid]::Empty -or $AppId -eq [guid]::Empty -or -not $Certificate.HasPrivateKey) {
    throw 'A tenant, app and certificate with its private key are required.'
}
Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
if (@(Get-ConnectionInformation).Count -ne 0) {
    throw 'Start RBAC verification in a fresh PowerShell process.'
}
try {
    Connect-ExchangeOnline -AppId $AppId -Organization $Organization -Certificate $Certificate `
        -ShowBanner:$false -SkipLoadingFormatData | Out-Null
    $connections = @(Get-ConnectionInformation)
    if ($connections.Count -ne 1 -or [guid]$connections[0].TenantID -ne $TenantId -or
        [guid]$connections[0].AppId -ne $AppId -or $connections[0].IsEopSession -ne $false) {
        throw 'Expected exactly one certificate Exchange Online connection to the isolated tenant and pilot application.'
    }
    $writeCommands = @(
        'Set-OrganizationConfig', 'Set-TransportConfig', 'New-ServicePrincipal',
        'Remove-ServicePrincipal', 'Add-RoleGroupMember', 'Remove-RoleGroupMember'
    )
    foreach ($name in $writeCommands) {
        if (Get-Command -Name $name -ErrorAction SilentlyContinue) {
            throw "Unexpected Exchange command available: $name"
        }
    }
    $org = @(Get-OrganizationConfig | Select-Object -First 2)
    $transport = @(Get-TransportConfig | Select-Object -First 2)
    if ($org.Count -ne 1 -or $transport.Count -ne 1 -or
        $org[0].AuditDisabled -isnot [bool] -or
        $org[0].OAuth2ClientProfileEnabled -isnot [bool] -or
        $transport[0].SmtpClientAuthenticationDisabled -isnot [bool]) {
        throw 'Required Exchange configuration evidence was missing or ambiguous.'
    }
    [ordered]@{
        tenant_id = $TenantId
        app_id = $AppId
        reads = [ordered]@{
            AuditDisabled = $org[0].AuditDisabled
            OAuth2ClientProfileEnabled = $org[0].OAuth2ClientProfileEnabled
            SmtpClientAuthenticationDisabled = $transport[0].SmtpClientAuthenticationDisabled
        }
        unavailable_write_commands = $writeCommands
        write_commands_invoked = 0
    } | ConvertTo-Json -Depth 4
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
