#!/usr/bin/env bash
# Credential-free Exchange worker validation. Network is only used for pinned package downloads.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
chmod 755 "$scratch"
version=7.6.11
module_version=3.11.1
module_rel="ExchangeOnlineManagement/$module_version"
image=mcr.microsoft.com/dotnet/runtime@sha256:521b9fe16b7ddb58d74c6b8c2a9a5cce1c1b75cfa9a76a51086a88362a10f4d8
mkdir -p "$scratch/pwsh" "$scratch/modules/$module_rel" "$scratch/fixture/$module_rel"

curl -fsSL --max-time 180 "https://github.com/PowerShell/PowerShell/releases/download/v${version}/powershell-${version}-linux-x64.tar.gz" -o "$scratch/pwsh.tar.gz"
curl -fsSL --max-time 180 "https://cdn.powershellgallery.com/packages/exchangeonlinemanagement.${module_version}.nupkg" -o "$scratch/module.nupkg"
(
    cd "$scratch"
    sha256sum -c <<'PINNED'
8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798  pwsh.tar.gz
0b412656b758d8ea57978af3ea6cd28db8443318c86cf52375545d4341e97591  module.nupkg
PINNED
)
tar -xzf "$scratch/pwsh.tar.gz" -C "$scratch/pwsh"
python3 -m zipfile -e "$scratch/module.nupkg" "$scratch/modules/$module_rel"
cp "$repo/tests/exchange_runtime/fixture.psm1" "$scratch/fixture/$module_rel/fixture.psm1"
printf "@{ RootModule = 'fixture.psm1'; ModuleVersion = '%s'; FunctionsToExport = '*' }\n" "$module_version" > "$scratch/fixture/$module_rel/ExchangeOnlineManagement.psd1"

run_worker() {
    local modules="$1"
    shift
    docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user 65532:65532 --tmpfs /tmp -e HOME=/tmp -e POWERSHELL_TELEMETRY_OPTOUT=1 \
        -e "PSModulePath=/runtime/$modules" -v "$scratch:/runtime:ro" \
        -v "$repo/auditor/powershell:/worker:ro" "$image" \
        /runtime/pwsh/pwsh -NoProfile -NonInteractive "$@"
}

run_worker modules -Command '
    $ErrorActionPreference = "Stop"
    if ($PSVersionTable.PSVersion.ToString() -ne "7.6.11") { throw "Unexpected runtime" }
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
    $connect = Get-Command Connect-ExchangeOnline
    foreach ($parameter in "AccessToken", "Organization", "CommandName", "ShowBanner", "SkipLoadingFormatData") {
        if (-not $connect.Parameters.ContainsKey($parameter)) { throw "Missing parameter" }
    }
    $null = Get-Command Get-ConnectionInformation,Disconnect-ExchangeOnline
    $errors = $null; $tokens = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile("/worker/exchange_read.ps1",[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "Worker syntax failure" }
    "Verified PowerShell $($PSVersionTable.PSVersion) and ExchangeOnlineManagement $((Get-Module ExchangeOnlineManagement).Version)"
'

payload='{"tenant_id":"00000000-0000-0000-0000-000000000001","organization":"fixture.onmicrosoft.com","access_token":"synthetic"}'
printf '%s' "$payload" | run_worker fixture -File /worker/exchange_read.ps1 > "$scratch/evidence.json"
python3 - "$scratch/evidence.json" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as stream:
    result = json.load(stream)
assert result == {
    "Get-OrganizationConfig": {"AuditDisabled": False, "OAuth2ClientProfileEnabled": True},
    "Get-TransportConfig": {"SmtpClientAuthenticationDisabled": True},
}
PYTHON

reject_request() {
    local input="$1"
    if printf '%s' "$input" | run_worker fixture -File /worker/exchange_read.ps1 > "$scratch/rejected.json"; then
        echo "Unexpected acceptance of out-of-scope worker request" >&2
        exit 1
    fi
    test ! -s "$scratch/rejected.json"
}
reject_request '{"tenant_id":"00000000-0000-0000-0000-000000000001","organization":"fixture.onmicrosoft.com","access_token":"synthetic","command":"Set-TransportConfig"}'
reject_request '{"tenant_id":"00000000-0000-0000-0000-000000000002","organization":"fixture.onmicrosoft.com","access_token":"synthetic"}'
echo "Worker verified against synthetic Exchange commands. A supplied write command and a mismatched tenant were rejected."

run_worker fixture -Command '
    $ErrorActionPreference="Stop"
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=synthetic", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddMinutes(5))
    & /worker/exchange_verify_rbac.ps1 -TenantId 00000000-0000-0000-0000-000000000001 `
        -AppId 00000000-0000-0000-0000-000000000002 -Organization fixture.onmicrosoft.com -Certificate $cert
' > "$scratch/rbac.json"
run_worker fixture -Command '
    $ErrorActionPreference="Stop"
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
    Connect-ExchangeOnline -AccessToken synthetic -Organization fixture.onmicrosoft.com -CommandName Get-OrganizationConfig,Get-TransportConfig
    & /worker/exchange_preflight.ps1 -TenantId 00000000-0000-0000-0000-000000000001 `
        -RoleGroupId 00000000-0000-0000-0000-000000000003 `
        -AppId 00000000-0000-0000-0000-000000000002 `
        -EntraPrincipalId 00000000-0000-0000-0000-000000000005
' > "$scratch/preflight.json"
if run_worker fixture -Command '
    $ErrorActionPreference="Stop"
    Import-Module ExchangeOnlineManagement -RequiredVersion 3.11.1
    function Set-TransportConfig { throw "Write must never be invoked" }
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=synthetic", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddMinutes(5))
    & /worker/exchange_verify_rbac.ps1 -TenantId 00000000-0000-0000-0000-000000000001 -AppId 00000000-0000-0000-0000-000000000002 -Organization fixture.onmicrosoft.com -Certificate $cert
' > "$scratch/rejected.json"; then
    echo "RBAC verification accepted an exposed write command" >&2
    exit 1
fi
test ! -s "$scratch/rejected.json"
python3 - "$scratch/rbac.json" "$scratch/preflight.json" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as stream:
    rbac = json.load(stream)
with open(sys.argv[2]) as stream:
    preflight = json.load(stream)
assert rbac["write_commands_invoked"] == 0
assert "Set-TransportConfig" in rbac["unavailable_write_commands"]
assert len(rbac["reads"]) == 3
conflicts = preflight["potential_conflicts"]
assert conflicts["existing_members"] and conflicts["existing_reference"]
assert conflicts["missing_required_reads"] == ["Get-TransportConfig"]
assert [entry["Name"] for entry in conflicts["unexpected_group_entries"]] == ["Set-TransportConfig"]
PYTHON
echo "Read-only preflight identified fixture conflicts, and unfiltered capability verification rejected a visible write cmdlet."
