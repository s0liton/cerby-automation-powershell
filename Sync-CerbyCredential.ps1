<#
.SYNOPSIS
    Pull a managed-account password from BeyondTrust Password Safe and push it
    into the Cerby connector. Designed to run unattended from a Scheduled Task.

.EXAMPLE
    .\Sync-CerbyCredential.ps1 -ConfigPath C:\ProgramData\CerbySync\config.json

.EXAMPLE
    # Test mode: skip BeyondTrust and just push a supplied password.
    .\Sync-CerbyCredential.ps1 -ConfigPath .\config.json -TestMode

.NOTES
    Exit codes:
        0 = ok
        2 = config / setup error
        3 = one or more mappings failed
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$LogPath,
    [switch]$TestMode,
    [securestring]$TestPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:EventSource   = 'CerbyCredentialSync'
# PS 5.1 doesn't define $IsWindows, so probe for it safely.
$script:IsWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop') -or
                       [bool](Get-Variable -Name IsWindows -Scope Global -ErrorAction SilentlyContinue -ValueOnly)

function Write-Log {
    param(
        [Parameter(Mandatory)][ValidateSet('INFO','WARN','ERROR')][string]$Level,
        [Parameter(Mandatory)][string]$Message
    )
    $ts   = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fffzzz')
    $line = "$ts [$Level] $Message"

    switch ($Level) {
        'INFO'  { Write-Host $line }
        'WARN'  { Write-Warning $Message }
        'ERROR' { Write-Host $line -ForegroundColor Red }
    }

    if ($LogPath) {
        try { Add-Content -LiteralPath $LogPath -Value $line -Encoding utf8 } catch { }
    }

    if ($script:IsWindowsHost) {
        try {
            $entryType = switch ($Level) {
                'INFO'  { 'Information' }
                'WARN'  { 'Warning'     }
                'ERROR' { 'Error'       }
            }
            if (-not [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
                # CreateEventSource needs admin; if we can't, skip silently.
                try { [System.Diagnostics.EventLog]::CreateEventSource($script:EventSource, 'Application') } catch { }
            }
            if ([System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
                Write-EventLog -LogName Application -Source $script:EventSource `
                    -EntryType $entryType -EventId 1000 -Message $Message
            }
        } catch { }
    }
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $scriptRoot 'src/BeyondTrust.PasswordSafe.psm1') -Force
Import-Module (Join-Path $scriptRoot 'src/CerbyConnector.psm1')          -Force

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Log -Level ERROR -Message "Config file not found: $ConfigPath"
    exit 2
}

try {
    $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding utf8 | ConvertFrom-Json
} catch {
    Write-Log -Level ERROR -Message "Failed to parse $ConfigPath : $($_.Exception.Message)"
    exit 2
}

function Test-HasProperty {
    param([Parameter(Mandatory)]$Object, [Parameter(Mandatory)][string]$Name)
    $Object.PSObject.Properties.Name -contains $Name
}

if ($PSBoundParameters.ContainsKey('TestPassword') -and -not $TestMode) {
    Write-Log -Level ERROR -Message "-TestPassword is only valid together with -TestMode."
    exit 2
}

if (-not (Test-HasProperty $config 'mappings')) {
    Write-Log -Level ERROR -Message "Config missing required section 'mappings'."
    exit 2
}

# Relative secret paths resolve against the config dir.
$configDir = Split-Path -Parent (Resolve-Path -LiteralPath $ConfigPath)
function Resolve-SecretPath([string]$p) {
    if ([System.IO.Path]::IsPathRooted($p)) { return $p }
    Join-Path $configDir $p
}

$bt            = $null
$apiKey        = $null
$runAsPassword = $null

if (-not $TestMode) {
    if (-not (Test-HasProperty $config 'beyondTrust')) {
        Write-Log -Level ERROR -Message "Config missing required section 'beyondTrust'."
        exit 2
    }
    $bt = $config.beyondTrust
    foreach ($req in 'baseUrl','runAsUser','apiKeyFile') {
        if (-not (Test-HasProperty $bt $req) -or -not $bt.$req) {
            Write-Log -Level ERROR -Message "Config beyondTrust.$req is missing."
            exit 2
        }
    }

    $apiKeyFile      = Resolve-SecretPath $bt.apiKeyFile
    $runAsPasswordFn = if ((Test-HasProperty $bt 'runAsPasswordFile') -and $bt.runAsPasswordFile) {
        Resolve-SecretPath $bt.runAsPasswordFile
    } else { $null }

    if (-not (Test-Path -LiteralPath $apiKeyFile)) {
        Write-Log -Level ERROR -Message "API key file not found: $apiKeyFile. Run Install-BeyondTrustCredentials.ps1 first."
        exit 2
    }

    # ConvertTo-SecureString without -Key uses DPAPI, scoped to the current user.
    try {
        $apiKey = Get-Content -LiteralPath $apiKeyFile -Raw -Encoding utf8 | ConvertTo-SecureString
    } catch {
        Write-Log -Level ERROR -Message "Failed to decrypt API key (wrong user? wrong machine?): $($_.Exception.Message)"
        exit 2
    }

    if ($runAsPasswordFn -and (Test-Path -LiteralPath $runAsPasswordFn)) {
        try {
            $runAsPassword = Get-Content -LiteralPath $runAsPasswordFn -Raw -Encoding utf8 | ConvertTo-SecureString
        } catch {
            Write-Log -Level ERROR -Message "Failed to decrypt RunAs password: $($_.Exception.Message)"
            exit 2
        }
    }
}

$cerbyPath = if ((Test-HasProperty $config 'cerbyConnectorPath') -and $config.cerbyConnectorPath) {
    $config.cerbyConnectorPath
} else { 'cerby-connector' }

$session     = $null
$failedCount = 0
$totalCount  = @($config.mappings).Count

# Grab the test password once and reuse it for every mapping.
if ($TestMode -and -not $TestPassword) {
    Write-Host ''
    Write-Host '*** TEST MODE *** BeyondTrust will NOT be contacted.' -ForegroundColor Yellow
    Write-Host 'Enter a test password to push to cerby-connector (input is hidden).' -ForegroundColor Yellow
    $TestPassword = Read-Host -Prompt 'Test password' -AsSecureString
    if (-not $TestPassword -or $TestPassword.Length -eq 0) {
        Write-Log -Level ERROR -Message "Test password is empty; aborting."
        exit 2
    }
}

try {
    if (-not $TestMode) {
        Write-Log -Level INFO -Message "Connecting to Password Safe at $($bt.baseUrl) as $($bt.runAsUser)."
        $connectArgs = @{
            BaseUrl   = $bt.baseUrl
            ApiKey    = $apiKey
            RunAsUser = $bt.runAsUser
        }
        if ($runAsPassword) { $connectArgs.RunAsPassword = $runAsPassword }
        $session = Connect-PasswordSafe @connectArgs
    } else {
        Write-Log -Level WARN -Message "TEST MODE active; using supplied password for all $totalCount mapping(s)."
    }

    foreach ($map in $config.mappings) {
        $cerbyUser = $map.cerbyUser
        if (-not $cerbyUser) {
            $failedCount++
            Write-Log -Level ERROR -Message "Mapping missing 'cerbyUser'; skipping."
            continue
        }

        $requestId = $null
        $secret    = $null
        try {
            if ($TestMode) {
                Write-Log -Level INFO -Message "[TEST] Pushing supplied test password to cerby-connector for user '$cerbyUser'."
                $null = Set-CerbySessionCredential -User $cerbyUser -Password $TestPassword -CerbyConnectorPath $cerbyPath
                Write-Log -Level INFO -Message "[TEST] Successfully updated Cerby session credential for '$cerbyUser'."
            } else {
                $sysName  = $map.systemName
                $acctName = $map.accountName
                $duration = if ((Test-HasProperty $map 'durationMinutes') -and $map.durationMinutes) { [int]$map.durationMinutes } else { 5 }
                $reason   = if ((Test-HasProperty $map 'reason') -and $map.reason) { [string]$map.reason } else { 'Automated Cerby credential sync' }

                Write-Log -Level INFO -Message "Resolving managed account: system='$sysName' account='$acctName'."
                $account = Get-PasswordSafeManagedAccount -Session $session -SystemName $sysName -AccountName $acctName

                Write-Log -Level INFO -Message "Requesting password (SystemId=$($account.SystemId), AccountId=$($account.AccountId))."
                $requestId = New-PasswordSafePasswordRequest -Session $session `
                    -SystemId        $account.SystemId `
                    -AccountId       $account.AccountId `
                    -DurationMinutes $duration `
                    -Reason          $reason

                Write-Log -Level INFO -Message "Retrieving credential for RequestId=$requestId."
                $secret = Get-PasswordSafeCredential -Session $session -RequestId $requestId

                Write-Log -Level INFO -Message "Pushing credential to cerby-connector for user '$cerbyUser'."
                $null = Set-CerbySessionCredential -User $cerbyUser -Password $secret -CerbyConnectorPath $cerbyPath

                Write-Log -Level INFO -Message "Successfully updated Cerby session credential for '$cerbyUser'."
            }
        } catch {
            $failedCount++
            $ctx = if ($TestMode) { "cerbyUser='$cerbyUser'" }
                   else           { "system='$($map.systemName)' account='$($map.accountName)' cerbyUser='$cerbyUser'" }
            Write-Log -Level ERROR -Message "Mapping failed ($ctx): $($_.Exception.Message)"
        } finally {
            # Per-mapping secret. The test password is owned by the caller and
            # disposed in the outer finally.
            if ($secret) {
                try { $secret.Dispose() } catch { }
                $secret = $null
            }
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()

            if ($requestId) {
                Complete-PasswordSafeRequest -Session $session -RequestId $requestId
            }
        }
    }
} catch {
    Write-Log -Level ERROR -Message "Fatal error: $($_.Exception.Message)"
    $failedCount = [Math]::Max($failedCount, 1)
} finally {
    if ($session)       { try { Disconnect-PasswordSafe -Session $session } catch { } }
    if ($apiKey)        { try { $apiKey.Dispose() }        catch { } }
    if ($runAsPassword) { try { $runAsPassword.Dispose() } catch { } }
    if ($TestPassword)  { try { $TestPassword.Dispose() }  catch { } }
    [System.GC]::Collect()
    [System.GC]::WaitForPendingFinalizers()
}

if ($failedCount -gt 0) {
    Write-Log -Level ERROR -Message "$failedCount of $totalCount mapping(s) failed."
    exit 3
}
Write-Log -Level INFO -Message "All $totalCount mapping(s) synced successfully."
exit 0
