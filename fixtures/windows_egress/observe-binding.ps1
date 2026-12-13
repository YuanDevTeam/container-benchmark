# Run as the interactive user. The separate priority helper owns the metric.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunDir,
    [Parameter(Mandatory)][int]$Ethernet,
    [Parameter(Mandatory)][int]$Wifi,
    [switch]$WifiStart,
    [switch]$Rapid,
    [switch]$ApprovalOnly,
    [switch]$Manual
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $RunDir).Path
$report = Join-Path $root 'uwp.log'
$control = Join-Path $root 'priority.log'
$pkg = Get-AppxPackage -Name Vole.BindingProbe.Dev
if (!$pkg) { throw 'Install the signed Vole.BindingProbe.Dev diagnostic package first' }
$entry = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\vole-binding-probe.exe'
$logs = "$env:LOCALAPPDATA\Packages\$($pkg.PackageFamilyName)\LocalState\logs"
. "$PSScriptRoot\receipt.ps1"
function Write-Receipt([string]$Message) {
    Add-BindingReceipt $report $Message
}
function Invoke-ProbeHost([string]$Action) {
    $arguments = @($Action)
    if ($Action -eq 'start') { $arguments += '10.253.0.5' }
    $response = & $entry @arguments | ConvertFrom-Json
    if (!$response.success -or $LASTEXITCODE -ne 0) {
        throw "Binding probe $Action failed ($LASTEXITCODE) $($response.error)"
    }
    $response.data.status
}
function Get-ResolverState([switch]$Connected) {
    $indices = if ($Manual -or $WifiStart) { @($Wifi) } else { @($Wifi,$Ethernet) }
    $adapters = @(Get-DnsClientServerAddress -InterfaceIndex $indices |
        Sort-Object InterfaceIndex,AddressFamily | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
    $rules = @(Get-DnsClientNrptPolicy -Effective)
    if ($Connected) {
        # Windows adds an exemption for this profile's literal server URI.
        # Allow only the URI entry without a DNS or DirectAccess resolver.
        $rules = @($rules | Where-Object {
            $_.Namespace -ne 'https://192.0.2.1' -or $_.NameServers -or
                $_.DirectAccessDnsServers -or $_.DirectAccessEnabled -or
                $_.DnsSecValidationRequired -or $_.DnsSecIPsecRequired -or
                $_.QueryPolicy -ne 'QueryIPv6Only'
        })
        $tun = Get-NetIPAddress -IPAddress '198.18.0.2' -AddressFamily IPv4
        if ((Get-DnsClientServerAddress -InterfaceIndex $tun.InterfaceIndex | Where-Object ServerAddresses) -or
            (Get-NetRoute -DestinationPrefix '0.0.0.0/1','128.0.0.0/1' -ErrorAction SilentlyContinue)) {
            throw 'Unexpected VPN resolver or split default'
        }
    }
    $rules = @($rules | Select-Object Namespace,NameServers,DirectAccessDnsServers,DirectAccessEnabled,QueryPolicy)
    [ordered]@{ dns = $adapters; rules = $rules } | ConvertTo-Json -Depth 6 -Compress
}
function Get-SessionEvidence([string]$Owner) {
    $path = Join-Path $logs "windows-vpn-$Owner.log"
    if (Test-Path -LiteralPath $path) { Get-Content -LiteralPath $path }
}
function Test-ActiveOwner {
    if (Get-Process -Name 'vole-windows-session-host' -ErrorAction SilentlyContinue) { return $true }
    # Windows can cache the disconnected app container in a suspended state.
    # Accept only this installed package with no runnable provider thread.
    foreach ($provider in Get-Process -Name 'vole-windows-vpn-host' -ErrorAction SilentlyContinue) {
        if ($provider.Path -ne "$($pkg.InstallLocation)\vole-windows-vpn-host.exe" -or
            !$provider.Threads.Count -or ($provider.Threads | Where-Object {
                $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended'
            })) { return $true }
    }
    return $false
}
. "$PSScriptRoot\binding-evidence.ps1"
. "$PSScriptRoot\rapid-cable.ps1"
function Wait-WifiStart {
    $wired = Get-NetAdapter -Physical -InterfaceIndex $Ethernet
    $card = Get-NetAdapter -Physical -InterfaceIndex $Wifi
    if ($wired.Status -ne 'Up' -or $card.Status -ne 'Up' -or $wired.InterfaceGuid -eq $card.InterfaceGuid) {
        throw 'Start with both physical adapters online'
    }
    $saved = @{
        Ethernet = $wired.InterfaceGuid
        Wifi = $card.InterfaceGuid
        Dns = @(Get-DnsClientServerAddress -InterfaceIndex $Ethernet -AddressFamily IPv4).ServerAddresses
    }
    $until = [datetime]::UtcNow.AddSeconds(150)
    Write-Receipt 'ready to unplug wifi-only'
    while ([datetime]::UtcNow -lt $until -and !(Test-Path "$root\cancel")) {
        $card = Get-NetAdapter -InterfaceIndex $Wifi
        if ($card.Status -ne 'Up' -or $card.InterfaceGuid -ne $saved.Wifi) { throw 'Wi-Fi dropped or changed' }
        $wired = Get-NetAdapter -InterfaceIndex $Ethernet -ErrorAction SilentlyContinue
        if ($wired -and $wired.InterfaceGuid -ne $saved.Ethernet) { throw 'Unexpected Ethernet identity' }
        if ($wired.Status -ne 'Up' -and
            (Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $Wifi -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                Where-Object NextHop -ne '0.0.0.0') -and
            (Get-NetIPAddress -InterfaceIndex $Wifi -AddressFamily IPv4 -AddressState Preferred -ErrorAction SilentlyContinue)) {
            Write-Receipt "step=1 observed linkUp=False Wi-Fi default ready ifIndex=$Wifi"
            return $saved
        }
        Start-Sleep -Milliseconds 200
    }
    throw 'Waiting for Wi-Fi-only start timed out or cancelled'
}
function Invoke-CableCheck($InitialOwner, [string]$Resolvers, $SingleWifi = $null) {
    if ($SingleWifi) {
        $interface = $SingleWifi.Ethernet
        $wireless = $SingleWifi.Wifi
        $wiredDns = $SingleWifi.Dns
        $steps = @(2)
    } else {
        $interface = (Get-NetAdapter -InterfaceIndex $Ethernet).InterfaceGuid
        $wireless = (Get-NetAdapter -InterfaceIndex $Wifi).InterfaceGuid
        $wiredDns = @(Get-DnsClientServerAddress -InterfaceIndex $Ethernet -AddressFamily IPv4).ServerAddresses
        $steps = 1..4
    }
    $previous = $InitialOwner
    foreach ($step in $steps) {
        $connect = ($step % 2 -eq 0)
        $action = if ($connect) { 'plug' } else { 'unplug' }
        $wanted = if ($connect) { $Ethernet } else { $Wifi }
        $offset = @(Get-SessionEvidence 'session').Count
        $approvalOffset = @(Get-SessionEvidence 'provider').Count
        $until = [datetime]::UtcNow.AddSeconds(150)
        $event = $null
        if ($Rapid) {
            if (!$connect) {
                $delay = $step
                Write-Receipt "ready to unplug delay=$delay"
            }
            Wait-WiredLink $connect $delay $interface $wireless ${function:Write-Receipt}
            $event = [datetime]::UtcNow
        } else {
            Write-Receipt "ready to $action"
        }
        while ($true) {
            if ([datetime]::UtcNow -gt $until -or (Test-Path "$root\cancel")) { throw "Cable step $step timed out or cancelled" }
            $card = Get-NetAdapter -InterfaceIndex $Wifi
            if ($card.Status -ne 'Up' -or $card.InterfaceGuid -ne $wireless) { throw 'Wi-Fi dropped or changed' }
            $wire = Get-NetAdapter -InterfaceIndex $Ethernet -ErrorAction SilentlyContinue
            if ($wire -and $wire.InterfaceGuid -ne $interface) { throw 'Unexpected Ethernet identity' }
            if (($wire.Status -eq 'Up') -eq $connect) {
                if (!$event) {
                    $event = [datetime]::UtcNow
                    Write-Receipt "step=$step observed linkUp=$connect"
                }
                $rows = @(Get-SessionEvidence 'session' | Select-Object -Skip $offset)
                $last = $rows | Where-Object { $_ -match 'binding probe pid=' } | Select-Object -Last 1
                if ($last -match "^binding probe pid=(\d+) ifIndex=$wanted source=(\S+) revision=\d+ tcp=ok udp=ok old=(\w+)$") {
                    $activeId = [int]$Matches[1]
                    $source = $Matches[2]
                    $old = $Matches[3]
                    $process = Get-Process -Id $activeId -ErrorAction SilentlyContinue
                    $rebuild = $activeId -ne $previous.Id
                    if ($SingleWifi -and ($rebuild -or $old -ne 'draining')) {
                        throw 'Wi-Fi start requires the same session and a draining Wi-Fi path'
                    }
                    $provider = @(Get-SessionEvidence 'provider' | Select-Object -Skip $approvalOffset)
                    if ($process -and $process.Path -eq "$($pkg.InstallLocation)\vole-windows-session-host.exe" -and
                        $previous.HasExited -eq $rebuild -and
                        (Test-CableEvidence $rows $provider $rebuild $connect $old $Ethernet $Wifi) -and
                        (Invoke-ProbeHost 'status') -eq 'connected') {
                        if (!(Get-NetIPAddress -InterfaceIndex $wanted -IPAddress $source -AddressState Preferred)) { throw 'Wrong source address' }
                        $capture = Get-NetRoute -DestinationPrefix '10.253.0.5/32'
                        if (!(Get-NetIPAddress -InterfaceIndex $capture.InterfaceIndex -IPAddress '198.18.0.2')) { throw 'Wrong TUN' }
                        if ($Resolvers -ne (Get-ResolverState -Connected)) { throw 'Resolver state changed' }
                        if ($connect -and (@(Get-DnsClientServerAddress -InterfaceIndex $Ethernet -AddressFamily IPv4).ServerAddresses -join ',') -ne ($wiredDns -join ',')) {
                            throw 'Wired IPv4 resolver changed after reattachment'
                        }
                        Write-Receipt ($provider -match '^binding approval ' | Select-Object -Last 1)
                        Write-Receipt "step=$step rebuilt=$rebuild $last"
                        $previous = $process
                        break
                    }
                }
                if (([DateTime]::UtcNow - $event).TotalSeconds -gt 35) { throw "No new binding after cable event $step" }
            }
            Start-Sleep -Milliseconds 200
        }
    }
}
if (Test-Path -LiteralPath $report) { throw 'Use a fresh run directory' }
if (@($Manual,$ApprovalOnly,$WifiStart,$Rapid).Where({ $_ }).Count -gt 1) { throw 'Choose a single mode' }
if ($Rapid) { $Manual = $true }
$started = $false
$result = $null
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(100)
    while (!$Manual -and !$WifiStart -and !$ApprovalOnly -and (!(Test-Path -LiteralPath $control) -or !(Select-String -LiteralPath $control -SimpleMatch 'waiting UWP'))) {
        if ([DateTime]::UtcNow -gt $deadline -or
            ((Test-Path -LiteralPath $control) -and (Select-String -LiteralPath $control -SimpleMatch 'FAIL '))) {
            throw 'No ready priority helper'
        }
        Start-Sleep -Milliseconds 250
    }
    if ($WifiStart) {
        if ((Invoke-ProbeHost 'status') -ne 'disconnected' -or (Test-ActiveOwner) -or
            (Get-VpnConnection | Where-Object ConnectionStatus -ne Disconnected)) { throw 'Active VPN before cable removal' }
        $saved = Wait-WifiStart
    }
    if ((Invoke-ProbeHost 'status') -ne 'disconnected' -or
        (Get-VpnConnection | Where-Object ConnectionStatus -ne Disconnected) -or
        (Test-ActiveOwner) -or
        (Get-NetIPAddress -IPAddress '198.18.0.1','198.18.0.2' -ErrorAction SilentlyContinue) -or
        (Get-NetRoute -DestinationPrefix '10.253.0.5/32','198.18.0.1/32','0.0.0.0/1','128.0.0.0/1' -ErrorAction SilentlyContinue)) {
        throw 'Conflicting session or test addresses'
    }
    $baseline = Get-ResolverState
    $offset = @(Get-SessionEvidence 'provider').Count
    $sessionStart = @(Get-SessionEvidence 'session').Count
    $started = $true
    Write-Receipt "starting package=$($pkg.Version)"
    if ((Invoke-ProbeHost 'start') -ne 'connected') { throw 'UWP did not connect' }
    $until = [DateTime]::UtcNow.AddSeconds(18)
    do {
        $approved = Get-SessionEvidence 'provider' | Select-Object -Skip $offset |
            Where-Object { $_ -match '^binding approval ' } | Select-Object -Last 1
        if ($approved -and $approved -match "interfaces=.*\b$Wifi\b") {
            if ($WifiStart) {
                if ($approved -match "^binding approval anchor=$Wifi " -and $approved -notmatch "interfaces=.*\b$Ethernet\b") {
                    $first = Get-SessionEvidence 'session' | Select-Object -Skip $sessionStart |
                        Where-Object { $_ -match '^binding probe pid=' } | Select-Object -First 1
                    if ($first) { break }
                }
            } elseif ($approved -match "^binding approval anchor=$Ethernet verified=true " -and
                $approved -match "interfaces=.*\b$Ethernet\b") { break }
        }
        if ([DateTime]::UtcNow -gt $until) { throw 'Missing initial binding or approval' }
        Start-Sleep -Milliseconds 200
    } while ($true)
    Write-Receipt $approved
    $owner = @(Get-Process -Name 'vole-windows-session-host' -ErrorAction SilentlyContinue |
        Where-Object Path -eq "$($pkg.InstallLocation)\vole-windows-session-host.exe")
    Write-Receipt "owners=$($owner.Count) resolverUnchanged=$($baseline -eq (Get-ResolverState -Connected))"
    if ($owner.Count -ne 1) { throw 'Expected one signed session host' }
    if ($baseline -ne (Get-ResolverState -Connected)) { throw 'DNS state changed' }
    if ($WifiStart) {
        if ($first -notmatch "^binding probe pid=$($owner[0].Id) ifIndex=$Wifi source=(\S+) revision=\d+ tcp=ok udp=ok old=none$" -or
            !(Get-NetIPAddress -InterfaceIndex $Wifi -IPAddress $Matches[1] -AddressState Preferred) -or
            (Get-NetAdapter -InterfaceIndex $Ethernet -ErrorAction SilentlyContinue).Status -eq 'Up' -or
            (Get-NetAdapter -InterfaceIndex $Wifi).InterfaceGuid -ne $saved.Wifi) {
            throw 'Expected a Wi-Fi-only initial binding'
        }
        $capture = Get-NetRoute -DestinationPrefix '10.253.0.5/32'
        if (!(Get-NetIPAddress -InterfaceIndex $capture.InterfaceIndex -IPAddress '198.18.0.2')) { throw 'Wrong TUN' }
        Write-Receipt $first
        Invoke-CableCheck $owner[0] $baseline $saved
        $result = 'UWP Wi-Fi start'
        return
    }
    if ($ApprovalOnly) {
        Write-Receipt "approval only pid=$($owner[0].Id) DNS unchanged"
        $result = 'UWP approval'
        return
    }
    if ($Manual) {
        $first = Get-SessionEvidence 'session' | Select-Object -Skip $sessionStart |
            Where-Object { $_ -match "^binding probe pid=$($owner[0].Id) ifIndex=$Ethernet .* tcp=ok udp=ok old=none$" } | Select-Object -Last 1
        if (!$first) { throw 'Expected an Ethernet binding before the first cable event' }
        Write-Receipt $first
        Invoke-CableCheck $owner[0] $baseline
        $result = if ($Rapid) { 'UWP rapid' } else { 'UWP cable' }
        return
    }
    $owner[0].Id | Set-Content -LiteralPath "$root\uwp.ready" -Encoding ascii
    $until = [DateTime]::UtcNow.AddSeconds(145)
    while (!(Select-String -LiteralPath $control -SimpleMatch 'UWP bindings verified')) {
        if ([DateTime]::UtcNow -gt $until -or $owner[0].HasExited -or
            (Select-String -LiteralPath $control -SimpleMatch 'FAIL ')) { throw 'UWP priority check did not complete' }
        Start-Sleep -Milliseconds 200
    }
    if ((Invoke-ProbeHost 'status') -ne 'connected' -or $baseline -ne (Get-ResolverState -Connected)) {
        throw 'UWP status or resolver state changed'
    }
    Write-Receipt "verified same session pid=$($owner[0].Id) DNS unchanged"
    $result = 'UWP priority'
} catch {
    Write-Receipt "FAIL $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
    Set-Content -LiteralPath "$root\cancel" -Value 'stop'
    throw
} finally {
    if ($started) {
        $status = Invoke-ProbeHost 'stop'
        $until = [DateTime]::UtcNow.AddSeconds(25)
        while ([DateTime]::UtcNow -lt $until -and ($status -ne 'disconnected' -or (Test-ActiveOwner))) {
            Start-Sleep -Milliseconds 400
            $status = Invoke-ProbeHost 'status'
        }
        if ($status -ne 'disconnected' -or (Test-ActiveOwner) -or
            (Get-NetRoute -DestinationPrefix '10.253.0.5/32','198.18.0.1/32' -ErrorAction SilentlyContinue) -or
            $baseline -ne (Get-ResolverState)) { throw 'Check UWP teardown and resolver state' }
        Write-Receipt 'disconnected and cleaned up'
        if ($result) {
            $sessions = @(Get-SessionEvidence 'session' | Select-Object -Skip $sessionStart)
            $providers = @(Get-SessionEvidence 'provider' | Select-Object -Skip $offset)
            $count = @($sessions -eq 'Session Host starting').Count
            if (!$count -or ($WifiStart -and $count -ne 1) -or @($sessions -eq 'Session Host stopped').Count -ne $count -or
                @($providers -eq 'Session Host stopped').Count -ne $count -or
                (($sessions + $providers) -match 'Session Host (startup )?failed|shared packet channel failed')) {
                Write-Receipt 'FAIL incomplete or failed session shutdown'
                throw 'Check the session and provider logs for this run'
            }
            Write-Receipt "$result PASS"
        }
    }
}
