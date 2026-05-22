<#
.SYNOPSIS
    Registers (or updates) the CerbyCredentialSync Scheduled Task.

    Triggers:
      - At startup, delayed 60s (lets DNS / domain trusts settle)
      - One-shot starting 2 minutes from now, repeating every -IntervalMinutes
        indefinitely

    Runs as -ServiceAccount (you'll be prompted for the password). Pass
    'NT AUTHORITY\SYSTEM' to skip the prompt.

.EXAMPLE
    .\Register-CerbySyncTask.ps1 `
        -ScriptPath      C:\Tools\cerby-automation-powershell\Sync-CerbyCredential.ps1 `
        -ConfigPath      C:\ProgramData\CerbySync\config.json `
        -LogPath         C:\ProgramData\CerbySync\sync.log `
        -ServiceAccount  CORP\svc-cerbysync `
        -IntervalMinutes 60
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string]$ConfigPath,
    [string]$LogPath,
    [Parameter(Mandatory)][string]$ServiceAccount,
    [ValidateRange(5, 1440)][int]$IntervalMinutes = 60,
    [string]$TaskName = 'CerbyCredentialSync'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($p in $ScriptPath, $ConfigPath) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Path not found: $p" }
}

$pwshArgs = "-NoProfile -ExecutionPolicy Bypass -NonInteractive -File `"$ScriptPath`" -ConfigPath `"$ConfigPath`""
if ($LogPath) { $pwshArgs += " -LogPath `"$LogPath`"" }

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $pwshArgs

$triggerStartup = New-ScheduledTaskTrigger -AtStartup
$triggerStartup.Delay = 'PT60S'

# Some Windows builds default repetition Duration to PT1D, which silently
# stops it after a day. Force indefinite.
$triggerRepeat = New-ScheduledTaskTrigger `
    -Once -At (Get-Date).AddMinutes(2) `
    -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$triggerRepeat.Repetition.Duration          = ''
$triggerRepeat.Repetition.StopAtDurationEnd = $false

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

$baseArgs = @{
    TaskName = $TaskName
    Action   = $action
    Trigger  = @($triggerStartup, $triggerRepeat)
    Settings = $settings
    Force    = $true
}

if ($ServiceAccount -ieq 'NT AUTHORITY\SYSTEM' -or $ServiceAccount -ieq 'SYSTEM') {
    $baseArgs.Principal = New-ScheduledTaskPrincipal `
        -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask @baseArgs | Out-Null
    Write-Host "Registered scheduled task '$TaskName' running as NT AUTHORITY\SYSTEM." -ForegroundColor Green
} else {
    Write-Host "Enter the password for $ServiceAccount (input hidden)." -ForegroundColor Cyan
    $secPwd = Read-Host -Prompt 'Password' -AsSecureString
    $bstr   = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPwd)
    try {
        # Register-ScheduledTask wants a plain string. Pull it out of unmanaged
        # memory and pass straight in; finally wipes the BSTR.
        $plainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $baseArgs.User     = $ServiceAccount
        $baseArgs.Password = $plainPwd
        $baseArgs.RunLevel = 'Highest'
        Register-ScheduledTask @baseArgs | Out-Null
        $plainPwd = $null
        $baseArgs.Password = $null
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $secPwd.Dispose()
        [System.GC]::Collect()
    }
    Write-Host "Registered scheduled task '$TaskName' running as $ServiceAccount." -ForegroundColor Green
}

Write-Host "Fires at startup (after 60s) and then every $IntervalMinutes minutes." -ForegroundColor Green
