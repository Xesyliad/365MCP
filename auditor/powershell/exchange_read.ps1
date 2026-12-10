# Isolated pilot worker. The caller supplies a prevalidated app-only session
# token on stdin. No credentials are accepted on the command line.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $tenant = [guid]$request.tenant_id
    if ($request.organization -notmatch '^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}\.onmicrosoft\.com$') {
        throw 'Invalid organization'
    }
    Import-Module ExchangeOnlineManagement -RequiredVersion ([version]$request.module_version)
    Connect-ExchangeOnline -AccessToken $request.access_token -Organization $request.organization `
        -CommandName Get-OrganizationConfig,Get-TransportConfig -ShowBanner:$false -SkipLoadingFormatData | Out-Null
    $connections = @(Get-ConnectionInformation)
    if ($connections.Count -ne 1 -or [guid]$connections[0].TenantID -ne $tenant -or
        $connections[0].IsEopSession -ne $false) {
        throw 'Exchange connection scope mismatch'
    }
    $output = [ordered]@{}
    foreach ($command in @('Get-OrganizationConfig', 'Get-TransportConfig')) {
        try {
            $records = @(& $command | Select-Object -First 2)
            if ($records.Count -ne 1) { continue }
            $fields = if ($command -eq 'Get-OrganizationConfig') {
                @('AuditDisabled', 'OAuth2ClientProfileEnabled')
            } else {
                @('SmtpClientAuthenticationDisabled')
            }
            $projected = [ordered]@{}
            foreach ($field in $fields) {
                $value = $records[0].$field
                $projected[$field] = if ($value -is [bool]) { $value } else { $null }
            }
            $output[$command] = $projected
        } catch {
            $output[$command] = [ordered]@{}
        }
    }
    [Console]::Out.WriteLine(($output | ConvertTo-Json -Depth 3 -Compress))
} catch {
    [Console]::Error.WriteLine('Exchange pilot worker failed.')
    exit 1
} finally {
    $request = $null
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
}
