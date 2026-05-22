# Cerby Automation Server - BeyondTrust Credential Sync Script

Pulls a password from BeyondTrust Password Safe and hands it to
`cerby-connector session-credentials set --password-stdin`, running
unattended via a Scheduled Task on Windows.

The password is held only as a `SecureString` end-to-end, piped into the
connector's stdin without ever becoming a managed `string`, and zero-wiped
afterwards. Not on the command line, not on disk, not in logs.

## Layout

```
Sync-CerbyCredential.ps1            entry point
config.example.json                 copy -> config.json and edit
src/
  BeyondTrust.PasswordSafe.psm1     REST wrapper
  CerbyConnector.psm1               Moves SecureString to stdin for cerby-connector
scripts/
  Install-BeyondTrustCredentials.ps1   one-time DPAPI secret setup
  Register-CerbySyncTask.ps1           registers the scheduled task
```

## Prereqs

- Windows Server / Win10+ with PowerShell 5.1 or 7+
- A BeyondInsight API registration with:
  - An API key
  - A RunAs user with permission on the smart rule containing the target
  managed account
  - If "User Password Required" is on, you'll also need the RunAs password
- `cerby-connector.exe` on the service account's `PATH` (or set
`cerbyConnectorPath` in config to an absolute path)
- A dedicated service account (e.g. `CORP\svc-cerbysync`). Don't reuse a
real user.

## Setup

### 1. Drop the code in place

```powershell
$dest = 'C:\Tools\cerby-automation-powershell'
New-Item -ItemType Directory $dest -Force | Out-Null
# copy the contents of this repo into $dest
```

### 2. Config

```powershell
$cfgDir = 'C:\ProgramData\CerbySync'
New-Item -ItemType Directory $cfgDir -Force | Out-Null
Copy-Item .\config.example.json (Join-Path $cfgDir 'config.json')
notepad (Join-Path $cfgDir 'config.json')
```

Fill in `baseUrl`, `runAsUser`, and at least one mapping. Each mapping pairs
a BeyondTrust managed account (system name + account name) with a Cerby user
(passed verbatim to `cerby-connector --user`).

### 3. Encrypt the API key

DPAPI keys the encrypted file to the Windows account that wrote it on the
specific machine. So this must run as the service account that will run the
task:

```powershell
# Option A: runas
runas /user:CORP\svc-cerbysync `
  "powershell -NoProfile -File C:\Tools\cerby-automation-powershell\scripts\Install-BeyondTrustCredentials.ps1 -OutputDirectory C:\ProgramData\CerbySync -IncludeRunAsPassword"

# Option B: as LocalSystem with Sysinternals PsExec
PsExec64.exe -s -i powershell.exe -NoProfile `
  -File C:\Tools\cerby-automation-powershell\scripts\Install-BeyondTrustCredentials.ps1 `
  -OutputDirectory C:\ProgramData\CerbySync
```

Drop `-IncludeRunAsPassword` if your API registration doesn't require the
RunAs user's password.

The script writes `api-key.secret` (and `runas-password.secret`) into the
directory and tightens the ACL.

### 4. Smoke test

```powershell
runas /user:CORP\svc-cerbysync `
  "powershell -NoProfile -File C:\Tools\cerby-automation-powershell\Sync-CerbyCredential.ps1 -ConfigPath C:\ProgramData\CerbySync\config.json"
```

Successful runs print `All N mapping(s) synced successfully.` and exit 0.
Errors land in the Application event log under source `CerbyCredentialSync`,
plus your `-LogPath` file if you pass one.

### 4b. Test mode (no Password Safe needed)

To validate the `cerby-connector` handoff without a BeyondTrust instance,
use `-TestMode`. The script prompts for a password (or you can pass one as
`-TestPassword <securestring>`) and pushes it to the connector for every
mapping. The `beyondTrust` section of the config is ignored.

```powershell
# interactive
.\Sync-CerbyCredential.ps1 -ConfigPath .\config.json -TestMode

# scripted
$pwd = Read-Host 'Test pwd' -AsSecureString
.\Sync-CerbyCredential.ps1 -ConfigPath .\config.json -TestMode -TestPassword $pwd
```

In test mode each mapping only needs a `cerbyUser`; `systemName` and
`accountName` are ignored. `-TestPassword` without `-TestMode` is an error.

### 5. Register the scheduled task

```powershell
.\scripts\Register-CerbySyncTask.ps1 `
    -ScriptPath      C:\Tools\cerby-automation-powershell\Sync-CerbyCredential.ps1 `
    -ConfigPath      C:\ProgramData\CerbySync\config.json `
    -LogPath         C:\ProgramData\CerbySync\sync.log `
    -ServiceAccount  CORP\svc-cerbysync `
    -IntervalMinutes 60
```

Two triggers: at startup (60s delay so the network is up), and a one-shot
2 minutes from registration that then repeats every `-IntervalMinutes`
indefinitely.

Use `-ServiceAccount 'NT AUTHORITY\SYSTEM'` to run as the machine account
(no password prompt).

## How a credential flows through this script

```
   DPAPI .secret file on disk
              |
              v  ConvertTo-SecureString
   SecureString API key
              |
              |  POST /Auth/SignAppIn  (Authorization header)
              v
   BeyondTrust Password Safe
     - GET  /ManagedAccounts
     - POST /Requests
     - GET  /Credentials/{id}
     - PUT  /Requests/{id}/Checkin
              |  password (HTTPS body)
              v
   SecureString password
              |
              |  SecureStringToBSTR, then read UTF-16 chars
              |  one at a time straight into the child's stdin
              v
   cerby-connector session-credentials set --user <u> --password-stdin
              |
              v
   ZeroFreeBSTR + SecureString.Dispose + GC.Collect
```

## Security notes

- TLS 1.2 forced; 1.3 OR'd in if the enum value is available (.NET 4.8+ / PS 7+).
- The retrieved password never becomes a `[string]`: it's appended to a
`SecureString` char-by-char as it's parsed out of the API response, and
for the stdin pipe it's read straight out of unmanaged memory (BSTR) and
written into the child process. `ZeroFreeBSTR` wipes the buffer in
`finally`, then `SecureString.Dispose() + GC.Collect()` cleans up.
- The transient managed string holding the JSON body is best-effort
zero-overwritten via a pinned `GCHandle`. The CLR doesn't formally
guarantee this works on every runtime, but combined with `GC.Collect` it's
the standard mitigation.
- API key + RunAs password live at rest as DPAPI-encrypted blobs scoped to
the service account on that machine. Copying them anywhere else gets you
nothing.
- The Cerby `--user` value is escaped per `CommandLineToArgvW` rules, so no
cmd.exe parsing of config-supplied values.
- `--password-stdin` keeps the password out of `Get-Process` command lines
and the 4688 process-creation event log.
- Task is registered `MultipleInstances=IgnoreNew` so a slow run doesn't
stack on itself.

## References

- [BeyondInsight & Password Safe API usage](https://docs.beyondtrust.com/bips/reference/beyondinsight-and-password-safe-api-usage)
- [REST API Guide (PowerShell examples)](https://docs.beyondtrust.com/bips/docs/api)
- [POST /Requests body schema](https://docs.beyondtrust.com/bips/v24.3/reference/request)

