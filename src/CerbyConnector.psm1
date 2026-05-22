# Hands a SecureString password to `cerby-connector session-credentials set`
# via stdin. The plaintext never lives as a managed string.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-Win32CommandLineArgument {
    # Quotes one arg per the CommandLineToArgvW rules. ProcessStartInfo's
    # ArgumentList does this for us, but it's .NET 4.8+ only and we need
    # to support PS 5.1 on older boxes.
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Argument)

    if ($Argument -eq '')              { return '""' }
    if ($Argument -notmatch '[\s"]')   { return $Argument }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $i = 0
    while ($i -lt $Argument.Length) {
        $bs = 0
        while ($i -lt $Argument.Length -and $Argument[$i] -eq '\') { $bs++; $i++ }

        if ($i -eq $Argument.Length) {
            # trailing backslashes precede the closing quote -> double them
            [void]$sb.Append('\' * ($bs * 2))
        } elseif ($Argument[$i] -eq '"') {
            [void]$sb.Append('\' * ($bs * 2 + 1))
            [void]$sb.Append('"')
            $i++
        } else {
            [void]$sb.Append('\' * $bs)
            [void]$sb.Append($Argument[$i])
            $i++
        }
    }
    [void]$sb.Append('"')
    $sb.ToString()
}

function Set-CerbySessionCredential {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$User,
        [Parameter(Mandatory)][securestring]$Password,
        [string]$CerbyConnectorPath = 'cerby-connector',
        [int]$TimeoutSeconds = 60
    )

    if (-not (Get-Command $CerbyConnectorPath -ErrorAction SilentlyContinue)) {
        throw "cerby-connector executable not found: '$CerbyConnectorPath'."
    }

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName               = $CerbyConnectorPath
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.StandardInputEncoding  = [System.Text.Encoding]::UTF8
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding  = [System.Text.Encoding]::UTF8

    $argParts = @(
        ConvertTo-Win32CommandLineArgument 'session-credentials'
        ConvertTo-Win32CommandLineArgument 'set'
        ConvertTo-Win32CommandLineArgument '--user'
        ConvertTo-Win32CommandLineArgument $User
        ConvertTo-Win32CommandLineArgument '--password-stdin'
    )
    $psi.Arguments = ($argParts -join ' ')

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    [void]$proc.Start()

    $bstr = [IntPtr]::Zero
    try {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
        $len  = $Password.Length   # UTF-16 code units

        $stdin = $proc.StandardInput
        try {
            # Read char-by-char straight out of unmanaged memory and into the
            # child's stdin. No managed [string] is ever built from the BSTR.
            for ($i = 0; $i -lt $len; $i++) {
                $code = [System.Runtime.InteropServices.Marshal]::ReadInt16($bstr, $i * 2)
                $stdin.Write([char]$code)
            }
            $stdin.Flush()
        } finally {
            $stdin.Close()   # EOF for the child
        }
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $bstr = [IntPtr]::Zero
        }
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    }

    # Drain pipes first so we don't deadlock on a full buffer.
    $stdOut = $proc.StandardOutput.ReadToEnd()
    $stdErr = $proc.StandardError.ReadToEnd()

    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        # Kill(bool) is .NET Core 3+/.NET 5+ only; the no-arg form is universal.
        try { $proc.Kill() } catch { }
        throw "cerby-connector did not exit within $TimeoutSeconds seconds."
    }

    $result = [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdOut
        StdErr   = $stdErr
    }
    $proc.Dispose()

    if ($result.ExitCode -ne 0) {
        throw "cerby-connector exited with code $($result.ExitCode). stderr: $($result.StdErr)"
    }
    $result
}

Export-ModuleMember -Function Set-CerbySessionCredential
