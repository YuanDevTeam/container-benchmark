# In-memory adapters only. No CIM, WLAN, network commands or elevation.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'
. "$PSScriptRoot\..\fixtures\windows_egress\network.ps1"

function Assert-Condition($Value, $Why) { if (!$Value) { throw $Why } }
function New-Fixture {
    $script:lab = @{
        req = @{ action='init'; ethernet=51; wifi=13; via='192.168.8.200'; profile='mock'; tunIP='198.18.0.2' }
        a = @{ InterfaceGuid=[guid]::NewGuid(); ifIndex=51; InterfaceType=6; Status='Up'; IPAddress='192.168.8.106'; InterfaceMetric=20; AutomaticMetric='Enabled' }
        b = @{ InterfaceGuid=[guid]::NewGuid(); ifIndex=13; InterfaceType=71; Status='Up'; IPAddress='192.168.8.226'; InterfaceMetric=30; AutomaticMetric='Enabled' }
        routes = @(); dns = '192.168.8.1'; state = @{ started=$false; preferB=$false; offline=$false }
    }
}
function Get-NetAdapter([switch]$Physical, [switch]$IncludeHidden, $InterfaceIndex) {
    Assert-Condition $Physical 'Expected a physical adapter'
    foreach ($nic in $lab.a,$lab.b) {
        if ($lab.removed -and $nic.InterfaceType -eq 6) { continue }
        if (!$InterfaceIndex -or $nic.ifIndex -eq $InterfaceIndex) { $nic }
    }
}
function Get-NetIPAddress($AddressFamily, $InterfaceIndex, $IPAddress, $AddressState) {
    if ($IPAddress -and $lab.tun) { return @{ IPAddress=$lab.tun; InterfaceIndex=99 } }
    foreach ($nic in $lab.a,$lab.b) {
        if ((!$InterfaceIndex -or $nic.ifIndex -eq $InterfaceIndex) -and $nic.Status -eq 'Up') {
            @{IPAddress=$nic.IPAddress; InterfaceIndex=$nic.ifIndex; PrefixLength=24; AddressState='Preferred'; SkipAsSource=$false}
        }
    }
}
function Get-NetIPInterface($InterfaceIndex,$PolicyStore,$AddressFamily) {
    Get-NetAdapter -Physical -InterfaceIndex $InterfaceIndex
}
function Set-NetIPInterface($InterfaceIndex,$PolicyStore,$AddressFamily,$AutomaticMetric,$InterfaceMetric,$Confirm) {
    Assert-Condition ($InterfaceIndex -eq $lab.b.ifIndex -and $PolicyStore -eq 'ActiveStore' -and $AddressFamily -eq 'IPv4') 'Out-of-scope metric change'
    if ($AutomaticMetric) { $lab.b.AutomaticMetric = $AutomaticMetric }
    else { $lab.b.AutomaticMetric = 'Disabled'; $lab.b.InterfaceMetric = $InterfaceMetric }
}
function Get-DnsClientServerAddress($InterfaceIndex,$AddressFamily) { @{ ServerAddresses=@($lab.dns) } }
function Get-NetRoute($AddressFamily,$InterfaceIndex,$DestinationPrefix,$PolicyStore) {
    Assert-Condition ($PolicyStore -eq 'ActiveStore') 'Invalid policy store'
    foreach ($nic in $lab.a,$lab.b) {
        if ((!$InterfaceIndex -or $nic.ifIndex -eq $InterfaceIndex) -and $nic.Status -eq 'Up') {
            @{InterfaceIndex=$nic.ifIndex; DestinationPrefix='0.0.0.0/0'; NextHop='192.168.8.1'; RouteMetric=0}
        }
    }
    if (!$DestinationPrefix) { $lab.routes }
}
function New-NetRoute($InterfaceIndex,$DestinationPrefix,$NextHop,$RouteMetric,$PolicyStore,$Confirm) {
    Assert-Condition ($DestinationPrefix -eq '10.253.0.4/31' -and $RouteMetric -eq 10 -and
        $NextHop -eq '192.168.8.200' -and $PolicyStore -eq 'ActiveStore') 'Unexpected route write'
    if ($lab.injectFailure -and $InterfaceIndex -eq 13) { throw 'mock private value' }
    $lab.routes += @{ InterfaceIndex=$InterfaceIndex; DestinationPrefix=$DestinationPrefix; NextHop=$NextHop; RouteMetric=$RouteMetric; State='Alive' }
}
function Remove-NetRoute($InterfaceIndex,$DestinationPrefix,$NextHop,$PolicyStore,$Confirm) {
    Assert-Condition ($DestinationPrefix -eq '10.253.0.4/31' -and $NextHop -eq '192.168.8.200' -and $PolicyStore -eq 'ActiveStore') 'Unexpected route deletion'
    $lab.routes = @($lab.routes | Where-Object { $_.InterfaceIndex -ne $InterfaceIndex -or $_.DestinationPrefix -ne $DestinationPrefix })
}
function Find-NetRoute($RemoteIPAddress,$InterfaceIndex) {
    Get-NetIPAddress -InterfaceIndex $InterfaceIndex
    $lab.routes | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex }
}
function Disable-NetAdapter($InputObject,$Confirm) {
    Assert-Condition ($InputObject -eq $lab.b) 'Only B can be disabled'
    $lab.b.Status = 'Disabled'
    $lab.routes = @($lab.routes | Where-Object { $_.InterfaceIndex -ne $lab.b.ifIndex })
    $lab.b.ifIndex = 0
}
function Enable-NetAdapter($InputObject,$Confirm) {
    Assert-Condition ($InputObject -eq $lab.b) 'Only B can be enabled'
    $lab.b.Status = 'Disconnected'
    $lab.b.ifIndex = 27
}
function Invoke-EgressWlan($State,$Action) {
    if ($State.profile -cne 'mock') { throw 'Unexpected WLAN profile' }
    if ($Action -eq 'disconnect') { $lab.b.Status = 'Disconnected' }
    if ($Action -eq 'connect') { $lab.b.Status = 'Up' }
}
function Wait-EgressRapid($State,$Seconds) {
    if ($Seconds -notin 1,3) { throw 'Unexpected wait' }
    $lab.delay = $Seconds
}
function Get-EgressInternetAdapter {
    if (!$lab.transports -or !$lab.transports.Count) { throw 'Unexpected WinRT query' }
    $lab.transports.Dequeue()
}
function Show-EgressCablePrompt([bool]$Connect, [int]$Seconds, [scriptblock]$Ready) {
    Assert-Condition ($lab.b.Status -eq 'Up' -and $lab.b.InterfaceMetric -eq 5) 'Wi-Fi must stay preferred'
    Assert-Condition ($lab.routes.Count -eq 1 -and $lab.routes[0].InterfaceIndex -eq 13) 'Expected only Wi-Fi lab route'
    $lab.a.Status = if ($Connect) { 'Up' } else { 'Disconnected' }
    $lab.removed = $lab.usb -and !$Connect
    Assert-Condition (& $Ready) 'Cable event was not detected'
}
function Send-MockRequest($Action, $Seconds) {
    $req = if ($Action -eq 'init') { $lab.req } else { @{ action=$Action; seconds=$Seconds } }
    Invoke-EgressRequest $lab.state $req
}
function Invoke-MockPipe([string[]]$Actions) {
    $lines = @($lab.req | ConvertTo-Json -Compress)
    foreach ($action in $Actions) { $lines += @{ action=$action } | ConvertTo-Json -Compress }
    $writer = [IO.StringWriter]::new()
    Invoke-EgressController ([IO.StringReader]::new(($lines -join "`n"))) $writer
    $writer.ToString().Trim().Split("`n") | ForEach-Object { $_ | ConvertFrom-Json }
}
function Assert-Restored {
    Assert-Condition (!$lab.routes.Count -and $lab.b.Status -eq 'Up' -and
        $lab.b.AutomaticMetric -eq 'Enabled' -and $lab.b.InterfaceMetric -eq 30) 'Unrestored lab state'
}
function Assert-Rejected([scriptblock]$Run) {
    try { $null = & $Run } catch { return }
    throw 'Expected rejection'
}

New-Fixture
$start = Send-MockRequest init
Assert-Condition ($start.ok -and $lab.routes.Count -eq 2 -and $start.ethernetGuid -eq $lab.a.InterfaceGuid.ToString('D')) 'Invalid initial state'
$lab.tun = '198.18.0.2'
$lab.routes += @{ DestinationPrefix='10.253.0.5/32'; InterfaceIndex=99 }
foreach ($round in 1..3) {
    $null = Send-MockRequest prefer-b
    Assert-Condition ($lab.b.InterfaceMetric -eq 5) 'Wi-Fi did not take priority'
    $null = Send-MockRequest prefer-a
    Assert-Condition ($lab.b.AutomaticMetric -eq 'Enabled') 'Did not restore priority'
}
foreach ($mode in 'disconnect','disable') {
    $null = Send-MockRequest prefer-b
    $down = Send-MockRequest $mode
    Assert-Condition ($down.events[-1].event -eq 'offline' -and $lab.routes.Count -eq 2) 'No observed Wi-Fi loss'
    $up = Send-MockRequest reconnect
    Assert-Condition ($up.events[-1].event -eq 'online' -and $lab.routes.Count -eq 3 -and $lab.b.InterfaceMetric -eq 5) 'Recovery failed'
}
Assert-Condition ($up.wifi -eq 27 -and $up.wifiGuid -eq $start.wifiGuid) 'Did not rediscover adapter by GUID'
foreach ($delay in 1,3) {
    $rapid = Send-MockRequest rapid $delay
    Assert-Condition ($lab.delay -eq $delay -and ($rapid.events.event -join ',') -eq 'disconnect-request,offline,reconnect-request,online') 'Missing rapid event evidence'
}
$lab.routes = @($lab.routes | Where-Object { $_.InterfaceIndex -ne 99 })
$null = Send-MockRequest restore
Assert-Restored

New-Fixture
$null = Send-MockRequest init
$lab.transports = [Collections.Queue]::new()
foreach ($id in $lab.a.InterfaceGuid, $lab.b.InterfaceGuid, $lab.b.InterfaceGuid) { $lab.transports.Enqueue($id) }
$waited = Invoke-EgressRequest $lab.state @{ action='prefer-b'; awaitWifiTransport=$true }
Assert-Condition (!$lab.transports.Count -and ($waited.events.event -join ',') -eq 'winrt-ethernet,winrt-wifi') 'No stable Wi-Fi observation'
$null = Send-MockRequest restore
Assert-Restored

foreach ($case in 'cable','usb','rollback') {
    New-Fixture
    $lab.usb = $case -ne 'cable'
    $lab.req.manualCable = $true
    $lab.transports = [Collections.Queue]::new()
    1..2 | ForEach-Object { $lab.transports.Enqueue($lab.b.InterfaceGuid) }
    $null = Send-MockRequest init
    $null = Send-MockRequest prefer-b
    $out = Send-MockRequest cable-out
    Assert-Condition (($out.events.event -join ',') -eq 'unplug-prompt,ethernet-disconnected,winrt-wifi') 'No Wi-Fi-only observation'
    Assert-Rejected { Send-MockRequest disconnect }
    Assert-Rejected { Send-MockRequest disable }
    if ($case -ne 'rollback') {
        $up = Send-MockRequest cable-in
        Assert-Condition ($lab.routes.Count -eq 2 -and $up.events[-1].event -eq 'ethernet-ready') 'Ethernet not ready'
        Assert-Rejected { Send-MockRequest cable-out }
    }
    $null = Send-MockRequest restore
    Assert-Condition ($lab.a.Status -eq 'Up') 'Cable not restored'
    Assert-Restored
}
New-Fixture
$null = Send-MockRequest init
$null = Send-MockRequest prefer-b
Assert-Rejected { Send-MockRequest cable-out }
$null = Send-MockRequest restore
Assert-Restored

foreach ($prefix in '10.253.0.4/32','10.253.0.5/32','10.253.0.4/31','10.253.0.0/24','10.0.0.0/8') {
    New-Fixture
    $lab.routes += @{ DestinationPrefix=$prefix; InterfaceIndex=99 }
    Assert-Rejected { Send-MockRequest init }
    Assert-Condition (!$lab.state.started -and $lab.routes.Count -eq 1) 'Touched a conflicting route'
}
foreach ($bad in '192.168.8.0','192.168.8.255','192.168.8.1','192.168.8.106','192.168.9.41','203.0.113.1') {
    New-Fixture
    $lab.req.via = $bad
    Assert-Rejected { Send-MockRequest init }
    Assert-Restored
}
New-Fixture
$null = Send-MockRequest init
$lab.tun = '198.18.0.2'
$lab.routes += @{ DestinationPrefix='10.253.0.5/32'; InterfaceIndex=99 }
$end = Send-MockRequest restore
Assert-Condition ($end.restored -and $lab.routes.Count -eq 1) 'Ignored the parent VPN ownership boundary'
New-Fixture
$null = Send-MockRequest init
$lab.tun = '198.18.0.1'
$lab.routes += @{ DestinationPrefix='10.253.0.5/32'; InterfaceIndex=99 }
Assert-Rejected { Send-MockRequest restore }
Assert-Condition ($lab.routes.Count -eq 1) 'Removed unrelated VPN route'
New-Fixture
$lab.req.via = $null
$results = @(Invoke-MockPipe prefer-b,disconnect,reconnect,restore)
Assert-Condition ($results.Count -eq 5 -and $results[-1].restored -and $results[-1].ok) 'Default-route scenario failed'
Assert-Restored
New-Fixture
$results = @(Invoke-MockPipe prefer-b,disable)
Assert-Condition ($results.Count -eq 3 -and $results[-1].ok) 'Unexpected EOF result'
Assert-Restored
New-Fixture
$pipe = [pscustomobject]@{ lines = @($lab.req, @{action='prefer-b'}, @{action='disconnect'}).GetEnumerator() }
$pipe | Add-Member ScriptMethod ReadLineAsync {
    $task = [pscustomobject]@{ Result = $null }
    if ($this.lines.MoveNext()) { $task.Result = $this.lines.Current | ConvertTo-Json -Compress }
    $task | Add-Member ScriptMethod Wait { param($Budget) return $Budget -eq 360000 -and $null -ne $this.Result }
    return $task
}
$responses = [IO.StringWriter]::new()
Invoke-EgressController $pipe $responses
$records = @($responses.ToString().Trim().Split("`n") | ForEach-Object { $_ | ConvertFrom-Json })
Assert-Condition ($records.Count -eq 4 -and !$records[-1].ok -and $records[-1].restored) 'Lease expiry skipped rollback'
Assert-Restored
New-Fixture
$null = Send-MockRequest init
$null = Send-MockRequest disconnect
$lab.a.Status = 'Disconnected'
Assert-Rejected { Send-MockRequest reconnect }
Assert-Rejected { Send-MockRequest restore }
Assert-Restored
New-Fixture
$results = @(Invoke-MockPipe prefer-b,disconnect,invalid)
Assert-Condition (!$results[-1].ok -and $results[-1].restored) 'Command failure skipped cleanup'
Assert-Restored
New-Fixture
$lab.injectFailure = $true
$results = @(Invoke-MockPipe)
Assert-Condition (!$results[-1].ok -and $results[-1].restored -and $results[-1].error -notmatch 'private') 'Partial route rollback or privacy failure'
Assert-Restored
New-Fixture
$null = Send-MockRequest init
$lab.routes[0].RouteMetric = 11
Assert-Rejected { Send-MockRequest restore }
Assert-Condition ($lab.routes.Count -eq 1 -and $lab.routes[0].RouteMetric -eq 11) 'Modified route overwritten'
New-Fixture
$null = Send-MockRequest init
$lab.dns = '192.168.8.2'
Assert-Rejected { Send-MockRequest restore }
Assert-Restored
New-Fixture
$null = Send-MockRequest init
$lab.b.InterfaceGuid = [guid]::NewGuid()
Assert-Rejected { Send-MockRequest prefer-b }
Assert-Condition ($lab.b.InterfaceMetric -eq 30) 'Replacement adapter modified'
Write-Output 'Offline Windows egress network checks passed'
