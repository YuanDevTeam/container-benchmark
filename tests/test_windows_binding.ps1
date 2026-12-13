# Synthetic log entries only. Do not start Windows networking or the VPN.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\fixtures\windows_egress\binding-evidence.ps1"

$session = @(
    'Windows network recovery requested after session cleanup'
    'Windows VPN Provider exit code=1 disconnected=true'
    'requesting one Windows VPN profile activation'
    'Session Host starting'
    'shared packet mapping opened'
    'Session Host stopped'
)
$both = 'binding approval anchor=13 verified=true revision=5 interfaces=[13, 51]'
$wireless = 'binding approval anchor=13 verified=false revision=2 interfaces=[13]'
$provider = @('Session Host stopped', 'shared packet mapping accepted by Session Host', $wireless)

function Assert-Step($Rows, $Approval, $Rebuilt, $Connected, $Old, $Expected) {
    $actual = try {
        if (Test-CableEvidence $Rows $Approval $Rebuilt $Connected $Old 51 13) { 'pass' } else { 'wait' }
    } catch { 'fail' }
    if ($actual -ne $Expected) {
        throw "Expected $Expected, got $actual (rebuilt=$Rebuilt connected=$Connected old=$Old)"
    }
}
Assert-Step $session $provider $true $false none pass
Assert-Step ($session -replace 'code=1','code=0') $provider $true $false none pass
Assert-Step ($session -replace 'code=1','code=2') $provider $true $false none fail
Assert-Step ($session -replace 'disconnected=true','disconnected=false') $provider $true $false none fail
Assert-Step ($session + $session[2]) $provider $true $false none fail
Assert-Step $session $provider[0,2] $true $false none fail
Assert-Step $session[0..4] $provider $true $false none wait
Assert-Step $session $provider $true $false draining fail
Assert-Step @() @($both) $false $true draining pass
Assert-Step @() @($wireless) $false $true draining wait
Assert-Step @() @($both.Replace('verified=true','verified=false')) $false $true draining wait
Assert-Step @() @($both.Replace('anchor=13','anchor=51')) $false $true draining wait
Assert-Step @() @($wireless) $false $false revoked pass
Assert-Step @() @($wireless) $false $false draining fail
Assert-Step @('binding probe withdrawn') @($both) $false $true revoked pass
Assert-Step $session @($both) $false $true draining fail
Write-Output 'Windows cable evidence checks passed'
