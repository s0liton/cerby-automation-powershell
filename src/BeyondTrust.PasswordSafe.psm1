# BeyondTrust Password Safe v3 REST wrapper.
# Docs: https://docs.beyondtrust.com/bips/docs/api

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertFrom-SecureStringToPlainText {
    [OutputType([string])]
    param([Parameter(Mandatory)][securestring]$Secure)

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try {
        [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function New-PasswordSafeAuthHeader {
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][securestring]$ApiKey,
        [Parameter(Mandatory)][string]$RunAsUser,
        [securestring]$RunAsPassword
    )

    $apiKeyPlain = ConvertFrom-SecureStringToPlainText -Secure $ApiKey
    try {
        $header = "PS-Auth key=$apiKeyPlain; runas=$RunAsUser;"
        if ($PSBoundParameters.ContainsKey('RunAsPassword') -and $RunAsPassword) {
            $pwdPlain = ConvertFrom-SecureStringToPlainText -Secure $RunAsPassword
            try   { $header += " pwd=[$pwdPlain];" }
            finally { $pwdPlain = $null }
        }
        $header
    } finally {
        $apiKeyPlain = $null
        [System.GC]::Collect()
    }
}

function Invoke-PasswordSafeApi {
    param(
        [Parameter(Mandatory)][pscustomobject]$Session,
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [object]$Body,
        [int]$TimeoutSec = 30
    )

    $params = @{
        Uri         = '{0}{1}' -f $Session.BaseUrl, $Path
        Method      = $Method
        Headers     = @{ Authorization = $Session.AuthHeader }
        WebSession  = $Session.WebSession
        TimeoutSec  = $TimeoutSec
        ErrorAction = 'Stop'
    }
    if ($PSBoundParameters.ContainsKey('Body') -and $null -ne $Body) {
        $params.Body        = ($Body | ConvertTo-Json -Depth 6 -Compress)
        $params.ContentType = 'application/json'
    }
    Invoke-RestMethod @params
}

function Connect-PasswordSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [Parameter(Mandatory)][securestring]$ApiKey,
        [Parameter(Mandatory)][string]$RunAsUser,
        [securestring]$RunAsPassword
    )

    # Some Win Server defaults are still TLS 1.0. Tls13 isn't in .NET <4.8.
    $tls = [Net.SecurityProtocolType]::Tls12
    try { $tls = $tls -bor [Net.SecurityProtocolType]::Tls13 } catch { }
    [Net.ServicePointManager]::SecurityProtocol = $tls

    $base = $BaseUrl.TrimEnd('/')

    $headerArgs = @{ ApiKey = $ApiKey; RunAsUser = $RunAsUser }
    if ($PSBoundParameters.ContainsKey('RunAsPassword')) {
        $headerArgs.RunAsPassword = $RunAsPassword
    }
    $auth = New-PasswordSafeAuthHeader @headerArgs

    try {
        $null = Invoke-RestMethod `
            -Uri        "$base/Auth/SignAppIn" `
            -Method     POST `
            -Headers    @{ Authorization = $auth } `
            -SessionVariable webSession `
            -TimeoutSec 30 `
            -ErrorAction Stop
    } catch {
        $auth = $null
        [System.GC]::Collect()
        throw "BeyondTrust Auth/SignAppIn failed: $($_.Exception.Message)"
    }

    [pscustomobject]@{
        BaseUrl    = $base
        AuthHeader = $auth
        WebSession = $webSession
    }
}

function Disconnect-PasswordSafe {
    [CmdletBinding()]
    param([Parameter(Mandatory)][pscustomobject]$Session)

    try {
        $null = Invoke-PasswordSafeApi -Session $Session -Method POST -Path '/Auth/Signout'
    } catch {
        Write-Warning "Auth/Signout returned an error (ignored): $($_.Exception.Message)"
    } finally {
        $Session.AuthHeader = $null
        [System.GC]::Collect()
    }
}

function Get-PasswordSafeManagedAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject]$Session,
        [Parameter(Mandatory)][string]$SystemName,
        [Parameter(Mandatory)][string]$AccountName
    )

    $sn = [uri]::EscapeDataString($SystemName)
    $an = [uri]::EscapeDataString($AccountName)
    $account = Invoke-PasswordSafeApi -Session $Session -Method GET `
        -Path "/ManagedAccounts?systemName=$sn&accountName=$an"

    if (-not $account -or -not $account.AccountId -or -not $account.SystemId) {
        throw "Managed account not found: system='$SystemName' account='$AccountName'."
    }
    $account
}

function New-PasswordSafePasswordRequest {
    # ConflictOption=reuse returns an existing approved request for the same
    # user/system/account; renew cancels it first. Without it BT returns 409.
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Session,
        [Parameter(Mandatory)][int]$SystemId,
        [Parameter(Mandatory)][int]$AccountId,
        [ValidateRange(1, 525600)][int]$DurationMinutes = 5,
        [ValidateSet('View', 'RDP', 'SSH', 'App')][string]$AccessType = 'View',
        [string]$Reason = 'Automated credential sync',
        [ValidateSet('reuse', 'renew')][string]$ConflictOption = 'reuse'
    )

    $body = [ordered]@{
        AccessType      = $AccessType
        SystemId        = $SystemId
        AccountId       = $AccountId
        DurationMinutes = $DurationMinutes
        Reason          = $Reason
        ConflictOption  = $ConflictOption
    }

    $response = Invoke-PasswordSafeApi -Session $Session -Method POST -Path '/Requests' -Body $body

    # Older BT versions return { RequestID = n }, newer ones a bare int.
    if ($response -is [int] -or $response -is [long])             { return [int]$response }
    if ($response.PSObject.Properties.Name -contains 'RequestID')  { return [int]$response.RequestID }
    if ($response.PSObject.Properties.Name -contains 'RequestId')  { return [int]$response.RequestId }
    throw "Unexpected response from POST /Requests: $($response | ConvertTo-Json -Compress)"
}

function Get-PasswordSafeCredential {
    [CmdletBinding()]
    [OutputType([securestring])]
    param(
        [Parameter(Mandatory)][pscustomobject]$Session,
        [Parameter(Mandatory)][int]$RequestId
    )

    $raw = Invoke-PasswordSafeApi -Session $Session -Method GET -Path "/Credentials/$RequestId"
    if ($null -eq $raw) { throw "Empty credential response for RequestId=$RequestId." }

    $plain = [string]$raw
    try {
        $secure = [securestring]::new()
        foreach ($ch in $plain.ToCharArray()) { $secure.AppendChar($ch) }
        $secure.MakeReadOnly()
        return $secure
    } finally {
        # Best-effort wipe of the transient plaintext. CLR doesn't promise this
        # works on every runtime, but it's the conventional move.
        if ($plain) {
            try {
                $h = [System.Runtime.InteropServices.GCHandle]::Alloc(
                    $plain, [System.Runtime.InteropServices.GCHandleType]::Pinned)
                try {
                    $addr = $h.AddrOfPinnedObject()
                    for ($i = 0; $i -lt $plain.Length; $i++) {
                        [System.Runtime.InteropServices.Marshal]::WriteInt16($addr, $i * 2, 0)
                    }
                } finally { $h.Free() }
            } catch { }
            $plain = $null
        }
        $raw = $null
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    }
}

function Complete-PasswordSafeRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject]$Session,
        [Parameter(Mandatory)][int]$RequestId,
        [string]$Reason = 'Automated checkin after credential sync'
    )

    try {
        $null = Invoke-PasswordSafeApi -Session $Session -Method PUT `
            -Path "/Requests/$RequestId/Checkin" -Body @{ Reason = $Reason }
    } catch {
        # Not fatal -- the request will expire on its own at DurationMinutes.
        Write-Warning "Failed to check in RequestId=$RequestId : $($_.Exception.Message)"
    }
}

Export-ModuleMember -Function `
    Connect-PasswordSafe,
    Disconnect-PasswordSafe,
    Get-PasswordSafeManagedAccount,
    New-PasswordSafePasswordRequest,
    Get-PasswordSafeCredential,
    Complete-PasswordSafeRequest
