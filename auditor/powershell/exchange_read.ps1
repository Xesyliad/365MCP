# Isolated pilot worker. The caller supplies a prevalidated app-only session
# token on stdin. No credentials are accepted on the command line.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
try {
    if ($PSVersionTable.PSVersion.ToString() -ne '7.6.11') {
        throw 'Unexpected PowerShell version'
    }
    $buffer = [char[]]::new(32769)
    $length = [Console]::In.ReadBlock($buffer, 0, $buffer.Length)
    if ($length -ge $buffer.Length) { throw 'Request size limit exceeded' }
    $request = [string]::new($buffer, 0, $length) | ConvertFrom-Json -AsHashtable
    [Array]::Clear($buffer)
    if ($request -isnot [System.Collections.IDictionary] -or $request.Count -ne 3 -or
        -not $request.Contains('tenant_id') -or -not $request.Contains('organization') -or
        -not $request.Contains('access_token')) {
        throw 'Unexpected worker request fields'
    }
    if ($request.access_token -isnot [string] -or $request.access_token.Length -lt 1 -or $request.access_token.Length -gt 32768) {
        throw 'Invalid authorization input'
    }
    $tenant = [guid]$request.tenant_id
    if ($request.organization -notmatch '^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}\.onmicrosoft\.com$') {
        throw 'Invalid organization'
    }
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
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
