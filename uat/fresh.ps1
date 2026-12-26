# FR: a new installation is secure from the first start, with every check that needs no key switched on.
#   powershell -ExecutionPolicy Bypass -File .\uat\fresh.ps1 -Exe <easm-agent exe>
# Uses a throwaway data folder under the output folder and port 18104. No domain is added, so nothing is scanned.
param([Parameter(Mandatory)][string]$Exe)
. "$PSScriptRoot\lib.ps1"
$pass = New-Secret 24; $adminPw = (New-Secret 20) + '-Aa1'
$data = OutPath 'fresh-data'
Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory $data | Out-Null
$p = $null
try {
$p = Start-Agent $Exe $data 18104 $pass @('-no-browser')
$B = 'http://127.0.0.1:18104'
$s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$r = Invoke-Page $s $B '/setup'
$null = Invoke-Page $s $B '/setup' @{ csrf = (Get-Csrf $r.b); code = (Get-SetupCode $data); username = 'fradmin'; password = $adminPw; confirm = $adminPw }
$h = Invoke-Page $s $B '/settings'
Check 'FR-1.1' 'nothing opens before two-factor sign-in is set up' (($h.c -eq 303) -and ($h.l -eq '/account/2fa')) "$($h.c) $($h.l)"
$a = Connect-Agent $B 'fradmin' $adminPw # sets up two-factor
$null = Connect-Agent $B 'fradmin' $adminPw # and signs in with it
Check 'FR-1.2' 'the first administrator sets up two-factor and signs in with it' ((Invoke-Page $a $B '/').c -eq 200)
$st = (Invoke-Page $a $B '/settings').b; $on = Get-Ticked $st
$want = 'active_checks', 'active_snmp', 'lookalike_enabled', 'lookalike_probe', 'dependency_confusion', 'wayback_enabled', 'rapiddns_enabled', 'hudsonrock_enabled', 'archive_exposure_enabled', 'bad_domains_enabled', 'exploits_enabled', 'retirejs_enabled', 'rpki_enabled', 'drop_enabled', 'require_2fa'
$off = @($want | Where-Object { $on -notcontains $_ })
Check 'FR-2.1' 'every check that needs no key is on' ($off.Count -eq 0) ("off: " + ($off -join ','))
$risky = @('mcp_enabled', 'active_foreign', 'openphish_enabled', 'c2intel_enabled', 'shodan_enabled', 'censys_enabled' | Where-Object { $on -contains $_ })
Check 'FR-2.2' 'AI assistant access, other networks, non-commercial lists and services with a key are off' ($risky.Count -eq 0) ("on: " + ($risky -join ','))
Check 'FR-2.3' 'nothing is left to switch on' ($st -notmatch 'action="/settings/recommended"')
} finally { Stop-Agent $p }

$script:Results | Export-Csv (OutPath 'fresh-results.csv') -NoTypeInformation
"{0} passed, {1} failed" -f @($script:Results | Where-Object Result -eq 'PASS').Count, @($script:Results | Where-Object Result -eq 'FAIL').Count
