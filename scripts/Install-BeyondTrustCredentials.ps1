<#
.SYNOPSIS
    Encrypts the Password Safe API key (and optional RunAs password) via DPAPI
    and writes them to disk for Sync-CerbyCredential.ps1 to consume.

    Run this AS THE ACCOUNT that will run the Scheduled Task -- DPAPI keys the
    file to that user + machine combo. To do that under a service account:

        runas /user:CORP\svc-cerbysync "powershell -File .\Install-BeyondTrustCredentials.ps1 ..."

    For NT AUTHORITY\SYSTEM, use Sysinternals PsExec:

        PsExec64.exe -s -i powershell.exe -File .\Install-BeyondTrustCredentials.ps1 ...

.PARAMETER OutputDirectory
    Where api-key.secret (and optionally runas-password.secret) will be written.

.PARAMETER IncludeRunAsPassword
    Set when the BeyondInsight API registration has "User Password Required".

.EXAMPLE
    .\Install-BeyondTrustCredentials.ps1 -OutputDirectory C:\ProgramData\CerbySync
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [switch]$IncludeRunAsPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$apiKeyPath = Join-Path $OutputDirectory 'api-key.secret'
$pwdPath    = Join-Path $OutputDirectory 'runas-password.secret'

Write-Host "Enter your BeyondTrust Password Safe API key (input is hidden)." -ForegroundColor Cyan
$apiKey = Read-Host -Prompt 'API key' -AsSecureString
$apiKey | ConvertFrom-SecureString | Set-Content -LiteralPath $apiKeyPath -Encoding utf8
$apiKey.Dispose()
Write-Host "Wrote DPAPI-encrypted API key to $apiKeyPath" -ForegroundColor Green

if ($IncludeRunAsPassword) {
    Write-Host "Enter the BeyondInsight RunAs user password (input is hidden)." -ForegroundColor Cyan
    $pwd = Read-Host -Prompt 'RunAs password' -AsSecureString
    $pwd | ConvertFrom-SecureString | Set-Content -LiteralPath $pwdPath -Encoding utf8
    $pwd.Dispose()
    Write-Host "Wrote DPAPI-encrypted RunAs password to $pwdPath" -ForegroundColor Green
}

# Lock down the directory: drop inherited ACEs, grant only owner + SYSTEM + Admins.
try {
    $acl = Get-Acl -LiteralPath $OutputDirectory
    $acl.SetAccessRuleProtection($true, $false)
    $rules = @(
        New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.NTAccount]"$env:USERDOMAIN\$env:USERNAME",
            'FullControl','ContainerInherit,ObjectInherit','None','Allow'),
        New-Object System.Security.AccessControl.FileSystemAccessRule(
            'NT AUTHORITY\SYSTEM','FullControl','ContainerInherit,ObjectInherit','None','Allow'),
        New-Object System.Security.AccessControl.FileSystemAccessRule(
            'BUILTIN\Administrators','FullControl','ContainerInherit,ObjectInherit','None','Allow')
    )
    foreach ($r in $rules) { $acl.AddAccessRule($r) }
    Set-Acl -LiteralPath $OutputDirectory -AclObject $acl
    Write-Host "Tightened ACL on $OutputDirectory (owner + SYSTEM + Administrators only)." -ForegroundColor Green
} catch {
    Write-Warning "Could not tighten ACL on $OutputDirectory : $($_.Exception.Message). Please review permissions manually."
}

Write-Host ""
Write-Host "Done. Reference these files from config.json:" -ForegroundColor Cyan
Write-Host "    `"apiKeyFile`":         `"$apiKeyPath`""
if ($IncludeRunAsPassword) {
    Write-Host "    `"runAsPasswordFile`": `"$pwdPath`""
}
Write-Host ""
Write-Host "Heads up: these files are DPAPI-encrypted to '$env:USERDOMAIN\$env:USERNAME' on THIS machine." -ForegroundColor Yellow
Write-Host "They will only decrypt when the Sync script runs as that same account here." -ForegroundColor Yellow
