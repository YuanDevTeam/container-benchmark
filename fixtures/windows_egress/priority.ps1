#Requires -RunAsAdministrator
# One bounded sweep of two live IPv4 interfaces. Only B's active metric is
# changed. No persistent task, network service, or host default route is added.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$Ethernet,
    [Parameter(Mandatory)][int]$Wifi,
    [Parameter(Mandatory)][string]$RunDir,
    [Parameter(Mandatory)][ValidateSet('Wintun','Uwp','Both','ManualWintun','RapidWintun','WifiWintun')][string]$Backend,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$TestSHA256
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $RunDir).Path
. "$PSScriptRoot\rapid-cable.ps1"
. "$PSScriptRoot\receipt.ps1"
$report = Join-Path $root 'priority.log'
if (Test-Path -LiteralPath $report) { throw 'Use a fresh run directory' }
function Write-Observation([string]$Message) {
    Add-BindingReceipt $report $Message
}
function Get-Cost([int]$Index) {
    $routes = @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $Index -DestinationPrefix '0.0.0.0/0')
    if ($routes.Count -ne 1 -or $routes[0].NextHop -eq '0.0.0.0') { throw 'Expected one gateway on each card' }
    return ([long]$routes[0].RouteMetric + [long]$routes[0].InterfaceMetric)
}
function Confirm-Uplinks([int]$Expected) {
    $current = @(Get-NetAdapter -InterfaceIndex $Ethernet,$Wifi)
    if ($current.Count -ne 2 -or ($current | Where-Object {
        $_.Status -ne 'Up' -or $_.InterfaceGuid -ne $ids[[int]$_.ifIndex]
    })) { throw 'Both original adapters must stay up' }
    $a = Get-Cost $Ethernet
    $b = Get-Cost $Wifi
    Write-Observation "ethernet=$a wifi=$b expected=$Expected"
    if ($a -eq $b -or ($a -lt $b) -ne ($Expected -eq $Ethernet)) { throw 'Unexpected interface costs' }
}
function Restore-Uplink {
    if (!$script:changed) { return }
    $nic = Get-NetAdapter -InterfaceIndex $Wifi
    if ($nic.InterfaceGuid -ne $ids[$Wifi]) { throw 'Wi-Fi identity changed' }
    Set-NetIPInterface @scope -InterfaceMetric $original.InterfaceMetric
    if ($original.AutomaticMetric -eq 'Enabled') { Set-NetIPInterface @scope -AutomaticMetric Enabled }
    $now = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $Wifi
    if ($now.AutomaticMetric -ne $original.AutomaticMetric -or $now.InterfaceMetric -ne $original.InterfaceMetric) {
        throw 'Could not restore original Wi-Fi settings'
    }
    $script:changed = $false
    Write-Observation "restored automatic=$($now.AutomaticMetric) metric=$($now.InterfaceMetric)"
}
function Set-Uplink([int]$Index) {
    if ($Index -eq $Wifi) {
        $script:changed = $true
        Set-NetIPInterface @scope -InterfaceMetric 5
    } else {
        Restore-Uplink
    }
    Confirm-Uplinks $Index
}
function Wait-Evidence([string]$Path, [string]$Pattern, [int]$Limit = 18) {
    $until = [DateTime]::UtcNow.AddSeconds($Limit)
    while ([DateTime]::UtcNow -lt $until) {
        if (Test-Path -LiteralPath "$root\cancel") { throw 'Run cancelled' }
        if (Test-Path -LiteralPath $Path) {
            $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_ -match $Pattern })
            if ($lines.Count) { return $lines[-1] }
        }
        if ($proc -and $proc.HasExited) { throw "Wintun test exited $($proc.ExitCode) before $Pattern" }
        Start-Sleep -Milliseconds 120
    }
    throw "Timed out waiting for $Pattern"
}
function Wait-WintunCleanup {
    if (!$script:proc) { return }
    # Let the Rust test release its route and device, even if the outer
    # observer was cancelled. Its per-step deadline is at most 150 seconds.
    if (!$script:proc.WaitForExit(165000)) { throw 'Wintun test still running, check teardown' }
    $until = [datetime]::UtcNow.AddSeconds(12)
    while ((Get-NetAdapter -Name 'VoleUplinkTest' -ErrorAction SilentlyContinue) -or
        (Get-NetRoute -DestinationPrefix '10.253.0.5/32' -ErrorAction SilentlyContinue)) {
        if ([datetime]::UtcNow -ge $until) { throw 'Wintun adapter or capture route still present' }
        Start-Sleep -Milliseconds 200
    }
    $script:proc = $null
}
function Invoke-WintunSweep([switch]$WifiStart) {
    $test = Join-Path $root 'binding-test.exe'
    $dll = Join-Path $root 'wintun.dll'
    if (!$TestSHA256 -or (Get-FileHash -LiteralPath $test).Hash -ne $TestSHA256 -or
        (Get-FileHash -LiteralPath $dll).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE' -or
        (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') { throw 'Unexpected Wintun test binary or driver' }
    if ((Get-NetAdapter -Name 'VoleUplinkTest' -ErrorAction SilentlyContinue) -or
        (Get-NetRoute -DestinationPrefix '10.253.0.5/32' -ErrorAction SilentlyContinue)) { throw 'Conflicting test adapter or route' }
    $env:VOLE_WINDOWS_IF_A = "$Ethernet"
    $env:VOLE_WINDOWS_IF_B = "$Wifi"
    $rapid = $Backend -eq 'RapidWintun' -and !$WifiStart
    $manual = $Backend -eq 'ManualWintun' -or $rapid -or $WifiStart
    $env:VOLE_WINDOWS_MANUAL = if ($manual) { '1' } else { '0' }
    $env:VOLE_WINDOWS_STEPS = if ($WifiStart) { 'BA' } elseif ($manual) { 'ABABA' } else { 'ABABABA' }
    $name = if ($WifiStart) { 'wintun-wifi' } else { 'wintun' }
    $stdout = "$root\$name.out"
    $script:proc = Start-Process -FilePath $test -WorkingDirectory $root -WindowStyle Hidden -PassThru -ArgumentList @(
        '--exact','dialer::windows_binding_tests::wintun_interface_no_send','--ignored','--nocapture','--test-threads=1'
    ) -RedirectStandardOutput $stdout -RedirectStandardError "$root\$name.err"
    # Windows PowerShell can lose ExitCode for a redirected Start-Process
    # child unless its process handle is retained before the child exits.
    $null = $proc.Handle
    Write-Observation "Wintun process=$($proc.Id)"
    for ($i=0; $i -lt $env:VOLE_WINDOWS_STEPS.Length; $i++) {
        $index = if ($env:VOLE_WINDOWS_STEPS[$i] -eq 'A') { $Ethernet } else { $Wifi }
        if (!$manual) { Set-Uplink $index }
        $old = if (!$i) { 'none' } elseif ($manual -and $index -eq $Wifi) { 'revoked' } else { 'draining' }
        $limit = if ($manual) { 152 } else { 47 }
        $line = Wait-Evidence $stdout "VOLE_WINDOWS_STEP step=$($i+1) role=. ifIndex=$index revision=\d+ tcp=ok udp=ok old=$old" $limit
        Write-Observation $line
        if ($manual) {
            $wifiCard = Get-NetAdapter -InterfaceIndex $Wifi
            # Pulling a USB adapter removes its entire interface. Never
            # accept a different adapter reusing the previous interface index.
            $wiredCard = Get-NetAdapter -InterfaceIndex $Ethernet -ErrorAction SilentlyContinue
            if ($wifiCard.Status -ne 'Up' -or $wifiCard.InterfaceGuid -ne $ids[$Wifi] -or
                ($wiredCard -and $wiredCard.InterfaceGuid -ne $ids[$Ethernet]) -or
                (($wiredCard.Status -eq 'Up') -ne ($index -eq $Ethernet))) {
                throw 'Expected a cable change with Wi-Fi continuously up'
            }
            if ($index -eq $Ethernet) { Confirm-Uplinks $Ethernet }
            if ($rapid -and $i -in 0,2) {
                $delay = $i + 1
                Write-Observation "ready to unplug delay=$delay"
                Wait-WiredLink $false $delay $ids[$Ethernet] $ids[$Wifi] ${function:Write-Observation}
            } elseif ($rapid -and $i -in 1,3) {
                Wait-WiredLink $true $i $ids[$Ethernet] $ids[$Wifi] ${function:Write-Observation}
            } elseif (!$rapid -and $i+1 -lt $env:VOLE_WINDOWS_STEPS.Length) {
                $next = if ($index -eq $Wifi) { 'plug' } else { 'unplug' }
                Write-Observation "ready to $next"
            }
        }
    }
    if (!$proc.WaitForExit(12000) -or $proc.ExitCode -ne 0) { throw "Wintun exit status '$($proc.ExitCode)'" }
    if (!(Select-String -LiteralPath $stdout -SimpleMatch 'test result: ok. 1 passed; 0 failed')) { throw 'Missing Wintun test receipt' }
    Wait-WintunCleanup
    if ($rapid) { Write-Observation 'Wintun rapid bindings verified' }
    elseif ($WifiStart) { Write-Observation 'Wintun Wi-Fi startup PASS' }
    else { Write-Observation 'Wintun PASS' }
}
function Invoke-UwpSweep {
    # The non-elevated owner starts/stops its own VPN. Only consume its PID.
    $pkg = Get-AppxPackage -Name Vole.BindingProbe.Dev
    if (!$pkg) { throw 'Missing signed UWP probe' }
    $log = "$env:LOCALAPPDATA\Packages\$($pkg.PackageFamilyName)\LocalState\logs\windows-vpn-session.log"
    $offset = @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue).Count
    Write-Observation 'waiting UWP'
    $ready = Wait-Evidence "$root\uwp.ready" '^\d+$' 480
    $session = Get-Process -Id ([int]$ready)
    if ($session.Path -ne "$($pkg.InstallLocation)\vole-windows-session-host.exe") {
        throw 'Unexpected Session Host'
    }
    $revision = -1
    for ($i=0; $i -lt 7; $i++) {
        $index = $steps[$i]
        Set-Uplink $index
        $old = if ($i) { 'draining' } else { 'none' }
        $until = [DateTime]::UtcNow.AddSeconds(18)
        do {
            if ($session.HasExited -or (Test-Path -LiteralPath "$root\cancel")) { throw 'UWP stopped or replaced' }
            $last = Get-Content -LiteralPath $log | Select-Object -Skip $offset |
                Where-Object { $_ -match "^binding probe pid=$ready " } | Select-Object -Last 1
            if ($last -match "ifIndex=$index source=(\S+) revision=(\d+) tcp=ok udp=ok old=$old$" -and [long]$Matches[2] -gt $revision) {
                $revision = [long]$Matches[2]
                $ip = $Matches[1]
                if (!(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -IPAddress $ip -AddressState Preferred)) { throw 'Source unavailable' }
                $capture = Get-NetRoute -DestinationPrefix '10.253.0.5/32' -AddressFamily IPv4
                if (!(Get-NetIPAddress -InterfaceIndex $capture.InterfaceIndex -IPAddress '198.18.0.2')) { throw 'Missing UWP capture' }
                Write-Observation $last
                break
            }
            if ([DateTime]::UtcNow -ge $until) { throw "UWP binding timeout for step $($i+1)" }
            Start-Sleep -Milliseconds 150
        } while ($true)
        Start-Sleep -Milliseconds 800
    }
    if ($session.HasExited) { throw 'UWP session was replaced' }
    Write-Observation 'UWP bindings verified'
    $null = Wait-Evidence "$root\uwp.log" 'UWP priority PASS$' 45
    Write-Observation 'UWP PASS'
}
$changed = $false
$proc = $null
$ids = @{}
$steps = @($Ethernet,$Wifi,$Ethernet,$Wifi,$Ethernet,$Wifi,$Ethernet)
$scope = @{ InterfaceIndex = $Wifi; AddressFamily = 'IPv4'; PolicyStore = 'ActiveStore'; Confirm = $false }
try {
    foreach ($adapter in Get-NetAdapter -Physical -InterfaceIndex $Ethernet,$Wifi) {
        $ids[[int]$adapter.ifIndex] = $adapter.InterfaceGuid
    }
    $original = Get-NetIPInterface -InterfaceIndex $Wifi -AddressFamily IPv4
    if ($ids.Count -ne 2 -or $original.InterfaceMetric -le 5) { throw 'Expected two physical adapters and Wi-Fi metric > 5' }
    Write-Observation "initial automatic=$($original.AutomaticMetric) metric=$($original.InterfaceMetric)"
    Confirm-Uplinks $Ethernet
    if ($Backend -notin 'Uwp','WifiWintun') { Invoke-WintunSweep }
    if ($Backend -in 'RapidWintun','WifiWintun') {
        Write-Observation 'ready to unplug wifi-only'
        Wait-WiredLink $false 0 $ids[$Ethernet] $ids[$Wifi] ${function:Write-Observation}
        $null = Get-Cost $Wifi
        Invoke-WintunSweep -WifiStart
    }
    if ($Backend -in 'Uwp','Both') { Invoke-UwpSweep }
} catch {
    Write-Observation "FAIL $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    throw
} finally {
    try { Restore-Uplink } finally { Wait-WintunCleanup }
    Write-Observation 'finished'
}
