# One elevated, short-lived controller. Only JSON commands on stdin, one
# receipt per command on stdout. Never run the controller when dot sourced.
$ErrorActionPreference = 'Stop'

. "$PSScriptRoot\cable-prompt.ps1"

function Initialize-EgressWlan {
    # Query the actual saved profile by interface GUID. An SSID, a connection
    # profile name, and the name of a WLAN profile need not be the same.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class EgressWlan {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct Connection {
        public int mode;
        [MarshalAs(UnmanagedType.LPWStr)] public string profile;
        public IntPtr ssid, bssid;
        public int bssType, flags;
    }
    [DllImport("wlanapi.dll")] static extern int WlanOpenHandle(int version, IntPtr reserved, out int negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll")] static extern int WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern int WlanQueryInterface(IntPtr h, ref Guid id, int opcode, IntPtr reserved, out int size, out IntPtr data, IntPtr type);
    [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr data);
    [DllImport("wlanapi.dll")] static extern int WlanDisconnect(IntPtr h, ref Guid id, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern int WlanConnect(IntPtr h, ref Guid id, ref Connection connection, IntPtr reserved);
    static void Check(int code) { if (code != 0) throw new Win32Exception(code); }
    public static void Request(Guid id, string action, string profile) {
        IntPtr h, data, nil = IntPtr.Zero;
        int version, size;
        Check(WlanOpenHandle(2, nil, out version, out h));
        try {
            if (action == "connect") {
                var cfg = new Connection { mode=0, profile=profile, bssType=3 };
                Check(WlanConnect(h, ref id, ref cfg, nil));
                return;
            }
            // wlan_intf_opcode_current_connection, WLAN_CONNECTION_ATTRIBUTES
            Check(WlanQueryInterface(h, ref id, 7, nil, out size, out data, nil));
            try {
                int mode = size >= 8 ? Marshal.ReadInt32(data, 4) : -1;
                // A saved profile can also be selected by WLAN AutoConfig.
                if (size < 520 || Marshal.ReadInt32(data) != 1 || (mode != 0 && mode != 4) ||
                    Marshal.PtrToStringUni(IntPtr.Add(data, 8), 256).Split('\0')[0] != profile)
                    throw new InvalidOperationException("Expected the original saved WLAN profile");
            } finally { WlanFreeMemory(data); }
            if (action == "disconnect") Check(WlanDisconnect(h, ref id, nil));
        } finally { WlanCloseHandle(h, nil); }
    }
}
'@
}

function Invoke-EgressWlan($State, $Action) {
    [EgressWlan]::Request($State.b.guid, $Action, $State.profile)
}

function Add-EgressEvent($State, $Name) {
    $row = @{ event = $Name; atMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
    if ($Name -eq 'offline') { $State.offlineClock = [Diagnostics.Stopwatch]::StartNew() }
    if ($Name -eq 'online' -and $State.offlineClock) { $row.offlineMs = $State.offlineClock.ElapsedMilliseconds }
    $State.events += $row
}

function Get-EgressAdapter($Card, [switch]$Reenumerating, [switch]$AllowMissing) {
    # A newly enumerated adapter can have a different index. Resolve the
    # original physical device again before every mutating operation.
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do {
        $matches = @(Get-NetAdapter -Physical -IncludeHidden | Where-Object {
            [guid]$_.InterfaceGuid -eq $Card.guid -and [int]$_.InterfaceType -eq $Card.kind
        })
        if (!$matches.Count -and $AllowMissing) { return $null }
        if ($matches.Count -eq 1) {
            # A disabled adapter may not have an active IP interface. Preserve
            # the last known index in its offline receipt, never use a recycled
            # index to modify another adapter.
            $idx = [int]$matches[0].ifIndex
            if ($idx -gt 0) { $Card.index = $idx }
            if ($idx -gt 0 -or $matches[0].Status -eq 'Disabled') { return $matches[0] }
        }
        if (!$Reenumerating) { break }
        Start-Sleep -Milliseconds 150
    } while ($wait.Elapsed.TotalSeconds -lt 4)
    throw 'Original physical adapter unavailable'
}

function Test-EgressPrefix([string]$Prefix, [string]$IP) {
    $network, $length = $Prefix.Split('/')
    $a = [ipaddress]::Parse($network).GetAddressBytes()
    $b = [ipaddress]::Parse($IP).GetAddressBytes()
    for ($i = 0; $i * 8 -lt [int]$length; $i++) {
        $drop = [Math]::Max(0, 8 * ($i + 1) - [int]$length)
        if (($a[$i] -shr $drop) -ne ($b[$i] -shr $drop)) { return $false }
    }
    return $true
}

function Get-EgressCost($State, $Card, [switch]$Initial) {
    if ((Get-EgressAdapter $Card).Status -ne 'Up') { throw 'Required link unavailable' }
    $scope = @{ InterfaceIndex = $Card.index; AddressFamily = 'IPv4' }
    $ips = @(Get-NetIPAddress @scope | Where-Object {
        $_.AddressState -eq 'Preferred' -and !$_.SkipAsSource
    })
    $gateway = @(Get-NetRoute @scope -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore)
    if ($ips.Count -ne 1 -or $gateway.Count -ne 1 -or $gateway[0].NextHop -eq '0.0.0.0') {
        throw 'Expected one preferred IPv4 address and one gateway per physical link'
    }
    $ip = $ips[0].IPAddress
    $prefix = "$ip/$($ips[0].PrefixLength)"
    if ($State.via) {
        $bytes = [ipaddress]::Parse($State.via).GetAddressBytes()
        [array]::Reverse($bytes)
        $size = [Math]::Pow(2, 32 - $ips[0].PrefixLength)
        $offset = [BitConverter]::ToUInt32($bytes, 0) % $size
        if ($State.via -in $ip,$gateway[0].NextHop -or $offset -in 0,($size - 1) -or
            !(Test-EgressPrefix $prefix $State.via)) { throw 'Expected a distinct local Ubuntu next hop' }
    }
    $settings = Get-NetIPInterface @scope -PolicyStore ActiveStore
    $snapshot = [ordered]@{
        ip = $ip; prefix = $prefix; gateway = $gateway[0].NextHop
        routeMetric = [int]$gateway[0].RouteMetric
        dns = @(Get-DnsClientServerAddress -InterfaceIndex $Card.index |
            Sort-Object AddressFamily | ForEach-Object { $_.ServerAddresses })
    } | ConvertTo-Json -Compress
    if ($Initial) {
        $Card.baseline = $snapshot
        $Card.ip = $ip
        $Card.metric = [int]$settings.InterfaceMetric
        $Card.automatic = [string]$settings.AutomaticMetric
    }
    if ($Card.baseline -ne $snapshot) { throw 'Physical IP, gateway or DNS changed' }
    if ($Card.kind -eq 71 -and $State.preferB) {
        if ($settings.InterfaceMetric -ne 5 -or $settings.AutomaticMetric -ne 'Disabled') {
            throw 'Wi-Fi priority change not applied'
        }
    } elseif ($Card.metric -ne $settings.InterfaceMetric -or $Card.automatic -ne $settings.AutomaticMetric) {
        throw 'Original interface metric not restored'
    }
    return ([long]$gateway[0].RouteMetric + [long]$settings.InterfaceMetric)
}

function Test-EgressOwned($State, $Card, $Route) {
    return $Card.owned -and $Route.InterfaceIndex -eq $Card.index -and
        $Route.DestinationPrefix -eq '10.253.0.4/31' -and $Route.NextHop -eq $State.via -and
        $Route.RouteMetric -eq 10
}

function Confirm-EgressRoutes($State, [switch]$Baseline, [switch]$Restoring) {
    $expected = @()
    if (!$State.cableOut) { $expected += $State.a }
    if (!$State.offline) { $expected += $State.b }
    $seen = @{}
    $capture = $false
    foreach ($r in Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore) {
        $prefix = $r.DestinationPrefix
        if ($prefix -eq '0.0.0.0/0' -or (!(Test-EgressPrefix $prefix '10.253.0.4') -and
            !(Test-EgressPrefix $prefix '10.253.0.5'))) { continue }
        if ((!$Baseline -or $Restoring) -and !$capture -and $prefix -eq '10.253.0.5/32' -and
            $r.InterfaceIndex -notin $State.a.index,$State.b.index) {
            $tun = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $State.tunIP -AddressState Preferred)
            if ($tun.Count -eq 1 -and $tun[0].IPAddress -eq $State.tunIP -and
                $tun[0].InterfaceIndex -eq $r.InterfaceIndex) {
                $capture = $true
                continue
            }
        }
        $owners = @($expected | Where-Object { Test-EgressOwned $State $_ $r })
        if ($Baseline -or $owners.Count -ne 1 -or $seen[$r.InterfaceIndex] -or $r.State -ne 'Alive') {
            throw 'Unowned, stale or conflicting route in the lab prefix'
        }
        $seen[$r.InterfaceIndex] = $true
    }
    if ($Baseline -or !$State.via) { return }
    if ($seen.Count -ne $expected.Count) { throw 'Missing lab route' }
    foreach ($card in $expected) {
        $chosen = @(Find-NetRoute -RemoteIPAddress '10.253.0.5' -InterfaceIndex $card.index)
        $routes = @($chosen | Where-Object DestinationPrefix)
        $sources = @($chosen | Where-Object IPAddress)
        if ($routes.Count -ne 1 -or !(Test-EgressOwned $State $card $routes[0]) -or
            $sources.Count -ne 1 -or $sources[0].IPAddress -ne $card.ip) {
            throw 'Per-interface route or source selection mismatch'
        }
    }
}

function Add-EgressRoute($State, $Card) {
    if (!$State.via) { return }
    $adapter = Get-EgressAdapter $Card
    if ($adapter.Status -ne 'Up') { throw 'Link lost before route installation' }
    $present = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {
        $_.InterfaceIndex -eq $Card.index -and $_.DestinationPrefix -eq '10.253.0.4/31'
    })
    if ($present.Count) {
        if ($present.Count -eq 1 -and (Test-EgressOwned $State $Card $present[0])) { return }
        throw 'Refusing to replace an existing lab route'
    }
    $null = New-NetRoute -InterfaceIndex $Card.index -DestinationPrefix '10.253.0.4/31' `
        -NextHop $State.via -RouteMetric 10 -PolicyStore ActiveStore -Confirm:$false
    $Card.owned = $true
}

function Remove-EgressRoute($State, $Card) {
    if (!$Card.owned) { return }
    $adapter = Get-EgressAdapter $Card
    if (!$adapter.ifIndex) { return }
    $present = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {
        $_.InterfaceIndex -eq $Card.index -and $_.DestinationPrefix -eq '10.253.0.4/31'
    })
    # Windows may already have removed the route when a device went down.
    # Keep its ownership until the adapter is back in case the row returns.
    if (!$present.Count) { return }
    if ($present.Count -ne 1 -or !(Test-EgressOwned $State $Card $present[0])) {
        throw 'Refusing to remove a modified or unowned lab route'
    }
    Remove-NetRoute -InterfaceIndex $Card.index -DestinationPrefix '10.253.0.4/31' `
        -NextHop $State.via -PolicyStore ActiveStore -Confirm:$false
    $Card.owned = $false
}

function Set-EgressPriority($State, [bool]$WifiFirst) {
    if (!$WifiFirst -and !$State.preferB) { return }
    $adapter = Get-EgressAdapter $State.b
    if (!$adapter.ifIndex) { throw 'Missing Wi-Fi interface' }
    $scope = @{ InterfaceIndex = $State.b.index; AddressFamily = 'IPv4'; PolicyStore = 'ActiveStore'; Confirm = $false }
    if ($WifiFirst) {
        $State.preferB = $true
        Set-NetIPInterface @scope -InterfaceMetric 5
    } else {
        Set-NetIPInterface @scope -InterfaceMetric $State.b.metric
        if ($State.b.automatic -eq 'Enabled') { Set-NetIPInterface @scope -AutomaticMetric Enabled }
        $State.preferB = $false
    }
}

function Confirm-EgressLinks($State, [switch]$Initial) {
    if ($State.cableOut) {
        if ($State.offline -or !(Test-EgressCableOut $State)) {
            throw 'Expected only Wi-Fi during manual startup'
        }
        Invoke-EgressWlan $State 'check'
        $null = Get-EgressCost $State $State.b
        return
    }
    $a = Get-EgressCost $State $State.a -Initial:$Initial
    if ($State.offline) {
        if ((Get-EgressAdapter $State.b).Status -eq 'Up') { throw 'Wi-Fi returned unexpectedly' }
        return
    }
    Invoke-EgressWlan $State 'check'
    $b = Get-EgressCost $State $State.b -Initial:$Initial
    if ($State.a.ip -eq $State.b.ip -or $a -eq $b -or ($b -lt $a) -ne $State.preferB) {
        throw 'Expected distinct sources and strict default route priority'
    }
    if ($State.via -and ($State.a.metric -ge $State.b.metric -or $State.a.metric -le 5)) {
        throw 'Lab routes and default routes would select different adapters'
    }
}

function Start-EgressNetwork($State, $Request) {
    if ($State.a -or $Request.tunIP -notin '198.18.0.1','198.18.0.2' -or
        [string]::IsNullOrWhiteSpace($Request.profile) -or $Request.profile.Length -gt 255 -or
        $Request.profile.Contains([char]0)) { throw 'Invalid init request' }
    $State.profile = $Request.profile
    $State.tunIP = $Request.tunIP
    $State.manualCable = $Request.manualCable -eq $true -and $Request.tunIP -eq '198.18.0.2'
    $State.via = $Request.via
    if ($null -ne $State.via -and ($State.via -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -or
        [ipaddress]::Parse($State.via).ToString() -ne $State.via)) { throw 'Expected a private IPv4 next hop' }
    foreach ($role in 'a','b') {
        $index = if ($role -eq 'a') { [int]$Request.ethernet } else { [int]$Request.wifi }
        $kind = if ($role -eq 'a') { 6 } else { 71 }
        $nic = Get-NetAdapter -Physical -InterfaceIndex $index
        $guid = [guid]$nic.InterfaceGuid
        if (!$nic -or $guid -eq [guid]::Empty -or $nic.InterfaceType -ne $kind) {
            throw 'Expected physical Ethernet and Wi-Fi'
        }
        $State[$role] = @{ index = $index; kind = $kind; guid = $guid; owned = $false }
    }
    if ($State.a.guid -eq $State.b.guid) { throw 'Expected distinct interface identities' }
    Confirm-EgressLinks $State -Initial
    Confirm-EgressRoutes $State -Baseline
    $State.started = $true
    Add-EgressRoute $State $State.a
    Add-EgressRoute $State $State.b
}

function Disconnect-EgressWifi($State, [bool]$Disable) {
    if ($State.offline) { throw 'Wi-Fi already offline' }
    Confirm-EgressLinks $State
    $adapter = Get-EgressAdapter $State.b
    $State.offline = $true
    $State.disabled = $Disable
    if ($Disable) {
        Add-EgressEvent $State 'disable-request'
        Disable-NetAdapter -InputObject $adapter -Confirm:$false
    } else {
        Add-EgressEvent $State 'disconnect-request'
        Invoke-EgressWlan $State 'disconnect'
    }
    $limit = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ((Get-EgressAdapter $State.a).Status -ne 'Up') { throw 'Lost Ethernet' }
        $status = (Get-EgressAdapter $State.b -Reenumerating).Status
        if (($Disable -and $status -eq 'Disabled') -or (!$Disable -and $status -eq 'Disconnected')) {
            Add-EgressEvent $State 'offline'
            return
        }
        Start-Sleep -Milliseconds 100
    } while ($limit.Elapsed.TotalSeconds -lt 12)
    throw 'Wi-Fi did not go offline'
}

function Wait-EgressRapid($State, $Seconds) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ((Get-EgressAdapter $State.a).Status -ne 'Up' -or
            (Get-EgressAdapter $State.b).Status -ne 'Disconnected') {
            throw 'Unexpected link change during rapid recovery'
        }
        $remaining = $Seconds * 1000 - $timer.ElapsedMilliseconds
        if ($remaining -le 0) { return }
        Start-Sleep -Milliseconds ([Math]::Min(100L, $remaining))
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
}

function Connect-EgressWifi($State, [switch]$Restoring) {
    if (!$State.offline) { throw 'No owned Wi-Fi disconnection' }
    $adapter = Get-EgressAdapter $State.b -Reenumerating
    if ($State.disabled -and $adapter.Status -eq 'Disabled') {
        Add-EgressEvent $State 'enable-request'
        Enable-NetAdapter -InputObject $adapter -Confirm:$false
    }
    $limit = [Diagnostics.Stopwatch]::StartNew()
    $requested = $false
    $linked = $false
    do {
        # On a failed test still reconnect B, even if A was lost externally.
        if (!$Restoring -and (Get-EgressAdapter $State.a).Status -ne 'Up') { throw 'Lost Ethernet' }
        $status = (Get-EgressAdapter $State.b -Reenumerating).Status
        if ($status -eq 'Disconnected' -and !$requested) {
            $at = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            try {
                Invoke-EgressWlan $State 'connect'
                $State.events += @{ event = 'reconnect-request'; atMs = $at }
                $requested = $true
            } catch {
                # WLAN AutoConfig can lag behind re-enumeration after enable.
                if (!$State.disabled -or $limit.Elapsed.TotalSeconds -ge 5) { throw }
            }
        }
        if ($status -eq 'Up') {
            if (!$linked) { Add-EgressEvent $State 'online'; $linked = $true }
            $default = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {
                $_.InterfaceIndex -eq $State.b.index -and $_.DestinationPrefix -eq '0.0.0.0/0'
            })
            $ready = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
                $_.InterfaceIndex -eq $State.b.index -and $_.AddressState -eq 'Preferred' -and
                !$_.SkipAsSource -and $_.IPAddress -notlike '169.254.*'
            })
            if ($default.Count -and $ready.Count) {
                Invoke-EgressWlan $State 'check'
                $State.offline = $false
                $State.disabled = $false
                return
            }
        }
        Start-Sleep -Milliseconds 200
    } while ($limit.Elapsed.TotalSeconds -lt 35)
    throw 'Wi-Fi reconnection timed out'
}

function Test-EgressCableOut($State) {
    # Unplugging a USB Ethernet adapter removes the entire device. Only allow
    # absence here. Reconnection and route writes still require the same GUID.
    $adapter = Get-EgressAdapter $State.a -AllowMissing
    return !$adapter -or $adapter.Status -in 'Disconnected','Not Present'
}

function Wait-EgressCableOut($State) {
    if (!$State.manualCable -or !$State.preferB -or $State.cableUsed -or $State.offline) {
        throw 'Unexpected manual cable request'
    }
    Confirm-EgressLinks $State
    # Remove the owned lab route while the Ethernet adapter is still reachable.
    Remove-EgressRoute $State $State.a
    $State.cableUsed = $true
    Add-EgressEvent $State 'unplug-prompt'
    try {
        Show-EgressCablePrompt $false 75 {
            if ((Get-EgressAdapter $State.b).Status -ne 'Up') { throw 'Lost Wi-Fi' }
            return Test-EgressCableOut $State
        }
    } finally {
        $State.cableOut = Test-EgressCableOut $State
    }
    if (!$State.cableOut) { throw 'Cable remained connected' }
    Add-EgressEvent $State 'ethernet-disconnected'
    Wait-EgressWifiTransport $State
}

function Wait-EgressCableIn($State, [switch]$Restoring) {
    if (!$State.manualCable -or !$State.cableOut -or $State.offline) { throw 'Unexpected cable return' }
    $State.returnRequested = $true
    if ((Get-EgressAdapter $State.a -AllowMissing).Status -ne 'Up') {
        Add-EgressEvent $State 'plug-prompt'
        Show-EgressCablePrompt $true 75 { return (Get-EgressAdapter $State.a -AllowMissing).Status -eq 'Up' }
    }
    Add-EgressEvent $State 'ethernet-connected'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            # DHCP, route, DNS and automatic metric can settle after link up.
            $null = Get-EgressCost $State $State.a
            break
        } catch {
            if ($timer.Elapsed.TotalSeconds -ge 30) { throw }
            Start-Sleep -Milliseconds 300
        }
    } while ($true)
    $State.cableOut = $false
    if (!$Restoring) { Add-EgressRoute $State $State.a }
    Add-EgressEvent $State 'ethernet-ready'
}

function Restore-EgressNetwork($State) {
    if (!$State.started) { return }
    $failed = @()
    if ($State.cableOut) {
        try {
            if ($State.returnRequested) { throw 'Ethernet was not restored' }
            Wait-EgressCableIn $State -Restoring
        } catch { $failed += 'Ethernet' }
    }
    try { if ($State.offline) { Connect-EgressWifi $State -Restoring } } catch { $failed += 'Wi-Fi' }
    try { Set-EgressPriority $State $false } catch { $failed += 'metric' }
    foreach ($role in 'b','a') {
        try { Remove-EgressRoute $State $State[$role] } catch { $failed += "route $role" }
    }
    try { Confirm-EgressLinks $State } catch { $failed += 'link baseline' }
    try { Confirm-EgressRoutes $State -Baseline -Restoring } catch { $failed += 'route baseline' }
    if ($failed.Count) { throw "Restoration incomplete: $($failed -join ', ')" }
    $State.started = $false
}

function Get-EgressInternetAdapter {
    $api = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
    return $api::GetInternetConnectionProfile().NetworkAdapter.NetworkAdapterId
}

function Wait-EgressWifiTransport($State) {
    # WinRT may lag behind IPv4 route changes. Never force or pin an anchor.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $previous = ''
    do {
        $id = Get-EgressInternetAdapter
        $current = if ($id -eq $State.b.guid) { 'wifi' } elseif ($id -eq $State.a.guid) { 'ethernet' } else { 'unknown' }
        if ($previous -ne $current) { Add-EgressEvent $State "winrt-$current" }
        elseif ($current -eq 'wifi') { return }
        $previous = $current
        Start-Sleep -Milliseconds 300
    } while ($timer.Elapsed.TotalSeconds -lt 15)
    # The signed Provider remains authoritative when the shell disagrees.
}

function Invoke-EgressRequest($State, $Request) {
    $State.events = @()
    if ($Request.action -isnot [string] -or ($State.offline -and $Request.action -notin 'restore','reconnect')) {
        throw 'Unexpected network command'
    }
    if (!$State.started -and $Request.action -ne 'init') { throw 'Expected init' }
    if ($State.cableOut -and $Request.action -notin 'cable-in','restore') {
        throw 'Reconnect Ethernet before any other action'
    }
    switch ($Request.action) {
        'init' { Start-EgressNetwork $State $Request }
        'cable-out' { Wait-EgressCableOut $State }
        'cable-in' { Wait-EgressCableIn $State }
        'prefer-a' { Set-EgressPriority $State $false }
        'prefer-b' {
            Set-EgressPriority $State $true
            if ($Request.awaitWifiTransport) { Wait-EgressWifiTransport $State }
        }
        { $_ -in 'disconnect','disable','rapid' } {
            $rapid = $Request.action -eq 'rapid'
            if ($rapid -and $Request.seconds -notin 1,3) { throw 'Expected 1 or 3 seconds' }
            Disconnect-EgressWifi $State ($Request.action -eq 'disable')
            if ($rapid) {
                Wait-EgressRapid $State $Request.seconds
                Connect-EgressWifi $State
                if ('reconnect-request' -notin $State.events.event) { throw 'Wi-Fi returned before rapid reconnect' }
                Set-EgressPriority $State $true
                Add-EgressRoute $State $State.b
            } else { Remove-EgressRoute $State $State.b }
        }
        'reconnect' {
            Connect-EgressWifi $State
            Set-EgressPriority $State $true
            Add-EgressRoute $State $State.b
        }
        'restore' { Restore-EgressNetwork $State }
        default { throw 'Unsupported network action' }
    }
    if ($State.started) {
        Confirm-EgressLinks $State
        Confirm-EgressRoutes $State
    }
    return @{
        ok = $true; ethernet = $State.a.index; wifi = $State.b.index
        ethernetGuid = $State.a.guid.ToString('D'); wifiGuid = $State.b.guid.ToString('D')
        aIP = $State.a.ip; bIP = $State.b.ip; events = $State.events
        initialEthernetMetric = $State.a.metric; initialWifiMetric = $State.b.metric
        initialWifiAutomaticMetric = $State.b.automatic
        routeMetric = if ($State.via) { 10 } else { $null }; restored = !$State.started
    }
}

function Invoke-EgressController($Reader, $Writer) {
    $state = @{ started = $false; preferB = $false; offline = $false }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $failure = $null
    try {
        do {
            $line = $Reader.ReadLineAsync()
            $budget = [int][Math]::Min(360000L, 1800000L - $timer.ElapsedMilliseconds)
            if ($budget -le 0 -or !$line.Wait($budget)) { throw 'Controller lease expired' }
            if ($null -eq $line.Result) { break }
            $result = Invoke-EgressRequest $state ($line.Result | ConvertFrom-Json)
            $Writer.WriteLine(($result | ConvertTo-Json -Compress -Depth 6))
            $Writer.Flush()
        } while ($state.started)
    } catch {
        # A provider exception may echo WLAN names or other untrusted values.
        $failure = "Network control failed at line $($_.InvocationInfo.ScriptLineNumber)"
    } finally {
        try { Restore-EgressNetwork $state } catch { $failure = "$failure Network restoration incomplete" }
    }
    if ($failure) {
        $Writer.WriteLine((@{ ok = $false; error = $failure; restored = !$state.started } | ConvertTo-Json -Compress))
        $Writer.Flush()
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $encoding = [Text.UTF8Encoding]::new($false)
    $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $encoding)
    $writer = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $encoding)
    try {
        $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Requires elevated PowerShell' }
        Initialize-EgressWlan
    } catch {
        $writer.WriteLine('{"ok":false,"restored":true,"error":"Elevated WLAN helper unavailable"}')
        $writer.Flush()
        return
    }
    Invoke-EgressController $reader $writer
}
