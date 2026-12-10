$script:Connected = $false
function Connect-ExchangeOnline {
    param (
        [string]$AccessToken, [string]$Organization, [string[]]$CommandName,
        [bool]$ShowBanner, [switch]$SkipLoadingFormatData, [guid]$AppId,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )
    if ($Organization -ne 'fixture.onmicrosoft.com') { throw 'Unexpected organization' }
    if ($Certificate) {
        if ($AppId -ne '00000000-0000-0000-0000-000000000002' -or $CommandName) {
            throw 'RBAC proof must open an unfiltered app-only connection'
        }
    } elseif ($AccessToken -ne 'synthetic' -or
        ($CommandName -join ',') -ne 'Get-OrganizationConfig,Get-TransportConfig') {
        throw 'Unexpected worker connection scope'
    }
    $script:Connected = $true
}
function Get-ConnectionInformation {
    if (-not $script:Connected) { return }
    return @{TenantID='00000000-0000-0000-0000-000000000001'; AppId='00000000-0000-0000-0000-000000000002'; IsEopSession=$false}
}
function Get-OrganizationConfig {
    return @{AuditDisabled=$false; OAuth2ClientProfileEnabled=$true; PrivateField='must-not-leak'}
}
function Get-TransportConfig {
    return @{SmtpClientAuthenticationDisabled=$true; PrivateField='must-not-leak'}
}
function Get-RoleGroup {
    param([guid]$Identity)
    return @{ Guid=$Identity; ManagedBy=@('synthetic-operator'); Roles=@('FixtureRole') }
}
function Get-ManagementRoleAssignment {
    param($RoleAssignee, $Delegating)
    return @{Role='FixtureRole'; RoleAssigneeType='RoleGroup'; Delegating=$false}
}
function Get-ManagementRoleEntry {
    param([string]$Identity, [string[]]$Parameters)
    $name = $Identity.Split('\')[-1]
    if ($name -eq '*') {
        return @{Name='Get-OrganizationConfig'; Role='FixtureRole'; Parameters=@()},
            @{Name='Set-TransportConfig'; Role='FixtureRole'; Parameters=@('SmtpClientAuthenticationDisabled')}
    }
    return @{Name=$name; Role='FixtureRole'; Parameters=$Parameters}
}
function Get-RoleGroupMember {
    param($Identity, $ResultSize)
    return @{Guid='00000000-0000-0000-0000-000000000004'; ExternalDirectoryObjectId='00000000-0000-0000-0000-000000000005'}
}
function Get-ServicePrincipal {
    return @{Identity='00000000-0000-0000-0000-000000000004'; ObjectId='00000000-0000-0000-0000-000000000005'; AppId='00000000-0000-0000-0000-000000000002'}
}
function Disconnect-ExchangeOnline { param([switch]$Confirm) $script:Connected = $false }
Export-ModuleMember -Function *
