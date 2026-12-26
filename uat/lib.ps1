# Helpers for the UAT scripts (run.ps1 runs them all; the Release workflow runs it on every RC).
# Credentials are generated per run and written only to the output folder ($env:UAT_OUT,
# default uat\out), which is git-ignored and never uploaded.
$script:Results = New-Object System.Collections.Generic.List[object]
$script:OutDir = if ($env:UAT_OUT) { $env:UAT_OUT } else { Join-Path $PSScriptRoot 'out' }
New-Item -ItemType Directory -Force $script:OutDir | Out-Null

function OutPath([string]$Name) { Join-Path $script:OutDir $Name }

# The lab (EASM_LAB=1 go test -run ^TestLab$) writes its control files to $env:EASM_LAB_DIR (default /tmp, C:\tmp on Windows).
function Get-LabDir { if ($env:EASM_LAB_DIR) { $env:EASM_LAB_DIR } else { 'C:\tmp' } }
function Get-LabSetupCode { (Get-Content (Join-Path (Get-LabDir) 'lab.setup-code') -Raw).Trim() }

# The setup code an agent wrote to setup-code.txt in its data folder (the indented line), or '' before v1.9.6.
function Get-SetupCode([string]$DataDir) {
    $f = Join-Path $DataDir 'setup-code.txt'
    if (-not (Test-Path $f)) { return '' }
    $line = Get-Content $f | Where-Object { $_ -match '^\s{4}\S' } | Select-Object -First 1
    if ($line) { $line.Trim() } else { '' }
}

function New-Secret([int]$n = 24) { -join ((48..57) + (97..122) | Get-Random -Count $n | ForEach-Object { [char]$_ }) }

function Start-Agent {
    # The passphrase is a random per-run test value (New-Secret) handed to the agent through its environment variable.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Passphrase', Justification = 'Random per-run UAT value; the agent reads it from EASM_KEY_PASSPHRASE as a string')]
    param([string]$Exe, [string]$DataDir, [int]$Port, [string]$Passphrase, [string[]]$Extra = @())
    $busy = $false; try { $null = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/healthz" -TimeoutSec 2; $busy = $true } catch {}
    if ($busy) { throw "port $Port is already serving an agent (left over from an earlier run?); stop it first" }
    $env:EASM_KEY_PASSPHRASE = $Passphrase
    $cfg = Join-Path (Split-Path $DataDir) ("agent-$Port.yaml")
    Set-Content -Path $cfg -Encoding ascii -Value ("logging:`r`n  level: info`r`n  file: " + (($DataDir -replace '\\', '/') + "/agent.log"))
    $argList = @('-data-dir', $DataDir, '-listen', "127.0.0.1:$Port", '-plain-http', '-config', $cfg) + $Extra
    $hidden = if ($IsLinux -or $IsMacOS) { @{} } else { @{ WindowStyle = 'Hidden' } }
    $p = Start-Process -FilePath $Exe -ArgumentList $argList -PassThru @hidden
    Remove-Item Env:EASM_KEY_PASSPHRASE
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 500
        try { if ((Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/healthz" -TimeoutSec 2).StatusCode -eq 200) { return $p } } catch {}
        if ($p.HasExited) { break }
    }
    throw "agent $Exe did not start on $Port (exited=$($p.HasExited))"
}

# A domain's page: /targets/{id} redirects to /findings?target={domain} (from v1.9.18). Follow it here:
# Invoke-Page turns redirects off, and Windows PowerShell 5.1 then throws on a GET redirect without the response.
function Get-TargetPage($Session, [string]$Base, $Id) {
    (Invoke-WebRequest -UseBasicParsing -WebSession $Session -Uri "$Base/targets/$Id" -MaximumRedirection 2 -ErrorAction Stop).Content
}

function Get-Csrf([string]$html) { if ($html -match 'name="csrf" value="([0-9a-f]+)"') { $Matches[1] } }

function Invoke-Page($Session, [string]$Base, [string]$Path, [hashtable]$Form = $null) {
    $p = @{ UseBasicParsing = $true; WebSession = $Session; Uri = "$Base$Path"; MaximumRedirection = 0; ErrorAction = 'Stop' }
    if ($Form) { $p.Method = 'Post'; $p.Body = $Form }
    try { $r = Invoke-WebRequest @p; return @{ c = [int]$r.StatusCode; b = $r.Content; l = $r.Headers.Location } }
    catch {
        $resp = $_.Exception.Response
        if (-not $resp) { throw }
        if ($resp.GetType().FullName -eq 'System.Net.Http.HttpResponseMessage') { # PowerShell 7: the body is in ErrorDetails (5.1 may not have the type loaded)
            $b = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { '' }
            $loc = if ($resp.Headers.Location) { $resp.Headers.Location.OriginalString } else { $null }
            return @{ c = [int]$resp.StatusCode; b = $b; l = $loc }
        }
        $sr = New-Object IO.StreamReader($resp.GetResponseStream())
        return @{ c = [int]$resp.StatusCode; b = $sr.ReadToEnd(); l = $resp.Headers['Location'] }
    }
}

function Connect-Agent {
    # Signs in through the web form, which takes the password as plain text; the values are random per-run test accounts.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password', Justification = 'Random per-run UAT account, posted to the sign-in form as text')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'Random per-run UAT account, posted to the sign-in form as text')]
    param([string]$Base, [string]$User, [string]$Password)
    $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $lg = Invoke-Page $s $Base '/login'
    $r = Invoke-Page $s $Base '/login' @{ csrf = (Get-Csrf $lg.b); username = $User; password = $Password }
    if ($r.c -ne 303 -and $r.b -notmatch 'action="/login/2fa"') { throw "sign-in as $User failed: $($r.c)" }
    if ($script:TotpKeys[$User]) { # the password is only the first half: this page asks for the code
        $r = Invoke-Page $s $Base '/login/2fa' @{ csrf = (Get-Csrf $r.b); ticket = [regex]::Match($r.b, 'name="ticket" value="([^"]+)"').Groups[1].Value; code = (Get-NextCode $User) }
        if ($r.c -ne 303) { throw "two-factor sign-in as $User failed: $($r.c)" }
    }
    elseif ((Invoke-Page $s $Base '/').l -eq '/account/2fa') { Register-TwoFactor $s $Base $User $Password }
    return $s
}

# New installs from v1.9.26 on require two-factor sign-in: the scripts play the authenticator app.
$script:TotpKeys = @{}; $script:TotpUsed = @{}
function Get-NextCode([string]$User) { # each code works once, and one step ahead is accepted
    $next = [long]$script:TotpUsed[$User] + 1
    while ($true) {
        $now = [long][Math]::Floor([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() / 30)
        if ($next -lt $now) { $next = $now }
        if ($next -le $now + 1) { break }
        Start-Sleep 1
    }
    $script:TotpUsed[$User] = $next
    $bits = -join ($script:TotpKeys[$User].ToCharArray() | ForEach-Object { [Convert]::ToString('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.IndexOf($_), 2).PadLeft(5, '0') })
    $key = [byte[]]@(for ($i = 0; $i + 8 -le $bits.Length; $i += 8) { [Convert]::ToByte($bits.Substring($i, 8), 2) })
    $msg = [BitConverter]::GetBytes($next); [Array]::Reverse($msg)
    $h = (New-Object Security.Cryptography.HMACSHA1 (, $key)).ComputeHash($msg)
    $o = $h[19] -band 15
    $n = (([long]($h[$o] -band 127)) * 16777216 + [long]$h[$o + 1] * 65536 + [long]$h[$o + 2] * 256 + $h[$o + 3]) % 1000000
    $n.ToString('000000')
}
function Register-TwoFactor {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password', Justification = 'Random per-run UAT account, posted to the form as text')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'Random per-run UAT account, posted to the form as text')]
    param($Session, [string]$Base, [string]$User, [string]$Password)
    $pg = Invoke-Page $Session $Base '/account/2fa'
    if ($pg.b -match 'action="/account/2fa/begin"') {
        $r = Invoke-Page $Session $Base '/account/2fa/begin' @{ csrf = (Get-Csrf $pg.b); current = $Password }
        $pg = if ($r.c -eq 303) { Invoke-Page $Session $Base '/account/2fa' } else { $r }
    }
    $key = [regex]::Match($pg.b, 'Key: <strong class="mono">([A-Z2-7 ]+)</strong>').Groups[1].Value -replace ' ', ''
    if (-not $key) { throw "no two-factor key shown to $User" }
    $script:TotpKeys[$User] = $key
    $null = Invoke-Page $Session $Base '/account/2fa/enable' @{ csrf = (Get-Csrf $pg.b); current = $Password; code = (Get-NextCode $User) }
}
# The names of the ticked boxes on the Settings page.
function Get-Ticked([string]$Html) { @([regex]::Matches($Html, '<input[^>]*type="checkbox"[^>]*name="([^"]+)"[^>]*\schecked') | ForEach-Object { $_.Groups[1].Value } | Sort-Object) }

# $Ok has no type on purpose: with [bool], a list or text made the call fail and the check vanish from the results.
function Check([string]$Id, [string]$Name, $Ok, [string]$Note = '') {
    $script:Results.Add([pscustomobject]@{ Id = $Id; Check = $Name; Result = $(if ($Ok) { 'PASS' } else { 'FAIL' }); Note = $Note })
    "{0} {1} {2}{3}" -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Id, $Name, $(if ($Note) { "  ($Note)" } else { '' })
}

function Stop-Agent($Proc) { if ($Proc -and -not $Proc.HasExited) { Stop-Process -Id $Proc.Id -Confirm:$false; $Proc.WaitForExit(10000) | Out-Null } }
