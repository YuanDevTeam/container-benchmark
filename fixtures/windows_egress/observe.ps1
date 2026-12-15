# Read only. Receive the literal addresses and executable name as JSON.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$plan = $env:VOLE_EGRESS_OBSERVE | ConvertFrom-Json
$family = $plan.family
$zero = if ($family -eq 'IPv4') { '0.0.0.0/0' } else { '::/0' }

function Get-ProbeRoute([string]$Address, [int]$Index = 0) {
    $options = @{ RemoteIPAddress = $Address; ErrorAction = 'SilentlyContinue' }
    if ($Index) { $options.InterfaceIndex = $Index }
    $selected = @(Find-NetRoute @options)
    $route = $selected | Where-Object DestinationPrefix | Select-Object -First 1
    $source = $selected | Where-Object IPAddress | Select-Object -First 1
    if (!$route -or !$source) { return }
    [ordered]@{
        index = [int]$route.InterfaceIndex
        source = [string]$source.IPAddress
        prefix = [string]$route.DestinationPrefix
        gateway = [string]$route.NextHop
    }
}

$capture = Get-ProbeRoute $plan.target
$bypass = if ($plan.bypass) { Get-ProbeRoute $plan.bypass }
$addresses = @(Get-NetIPAddress -AddressFamily $family -ErrorAction SilentlyContinue |
    Where-Object { $_.AddressState -eq 'Preferred' -and !$_.SkipAsSource })
$tunnel = @($addresses | Where-Object IPAddress -eq $plan.tun)
$routes = @(Get-NetRoute -AddressFamily $family -PolicyStore ActiveStore -ErrorAction Stop)
$defaults = @($routes | Where-Object DestinationPrefix -eq $zero)
$dns = if ($plan.managed) { @(Get-DnsClientServerAddress) } else { @(Get-DnsClientServerAddress -AddressFamily $family) }
$unexpected = @()
$v6TunnelRoutes = @()
if ($plan.managed -and $tunnel.Count) {
    # Reject accidental broad capture even when the test /32 also wins.
    $allowed = @('10.253.0.5/32', '198.18.0.0/30', '198.18.0.1/32', '198.18.0.2/32',
        '198.18.0.3/32', '224.0.0.0/4', '255.255.255.255/32')
    $unexpected = @($routes | Where-Object {
        $_.InterfaceIndex -in $tunnel.InterfaceIndex -and $_.DestinationPrefix -notin $allowed
    })
    $v6TunnelRoutes = @(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object {
        $_.InterfaceIndex -in $tunnel.InterfaceIndex
    })
    $unexpected += @($v6TunnelRoutes | Where-Object {
        $_.DestinationPrefix -notmatch '^(ff00::/8|fe80::/64|fe80::[a-f0-9:]+/128)$'
    })
}
$hostModel = Get-CimInstance Win32_ComputerSystem -Property Manufacturer, Model
$vmware = $hostModel.Manufacturer -match 'VMware' -or $hostModel.Model -match '^VMware'
$uplinks = @(foreach ($nic in Get-NetAdapter -IncludeHidden:([bool]$plan.managed)) {
    $idx = [int]$nic.ifIndex
    $paths = @($defaults | Where-Object InterfaceIndex -eq $idx)
    $ips = @($addresses | Where-Object InterfaceIndex -eq $idx)
    if ($idx -in $tunnel.InterfaceIndex) { continue }
    if ($idx -notin $plan.indices -and
        ($nic.Status -ne 'Up' -or !$paths.Count -or !$ips.Count)) { continue }
    $physical = if ($plan.managed -and $nic.Status -eq 'Up' -and $idx -in $plan.indices) {
        Get-ProbeRoute $plan.target $idx
    }
    [ordered]@{
        index = $idx
        guid = ([string]$nic.InterfaceGuid).Trim('{}').ToLowerInvariant()
        kind = [int]$nic.InterfaceType
        external = ($nic.HardwareInterface -or
            ($vmware -and $nic.PnPDeviceID -like 'PCI\*')) -and
            $nic.InterfaceDescription -notmatch 'VMnet|host.only|Wintun|Hyper-V|WSL|loopback'
        online = ($nic.Status -eq 'Up')
        physicalRoute = $physical
        addresses = @($ips | ForEach-Object { [string]$_.IPAddress })
        dns = @($dns | Where-Object InterfaceIndex -eq $idx |
            ForEach-Object { $_.ServerAddresses })
        defaults = @(foreach ($path in $paths) {
            [ordered]@{
                metric = ([long]$path.RouteMetric + [long]$path.InterfaceMetric)
                interfaceMetric = [long]$path.InterfaceMetric
                gateway = [string]$path.NextHop
            }
        })
    }
})
# Return only prefixes matching this synthetic remote, never the full route table.
$targetBytes = [IPAddress]::Parse($plan.target).GetAddressBytes()
$conflicts = @(foreach ($row in $routes) {
    if ($row.DestinationPrefix -eq $zero -or
        $row.InterfaceIndex -in $tunnel.InterfaceIndex) { continue }
    $parts = $row.DestinationPrefix.Split('/')
    $net = [IPAddress]::Parse($parts[0]).GetAddressBytes()
    $left = [int]$parts[1]
    $match = $true
    for ($i = 0; $left -gt 0; $i++) {
        $drop = [Math]::Max(0, 8 - $left)
        if (($targetBytes[$i] -shr $drop) -ne ($net[$i] -shr $drop)) {
            $match = $false
            break
        }
        $left -= 8
    }
    if ($match -or ($plan.via -and $row.DestinationPrefix -eq '10.253.0.4/32')) {
        [ordered]@{
            index = [int]$row.InterfaceIndex
            prefix = [string]$row.DestinationPrefix
            gateway = [string]$row.NextHop
            routeMetric = [long]$row.RouteMetric
            metric = ([long]$row.RouteMetric + [long]$row.InterfaceMetric)
            active = ($row.ValidLifetime -gt [TimeSpan]::Zero -and $row.State -eq 'Alive')
        }
    }
})

$owners = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($plan.core)) -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -eq $plan.core })
$sessions = @(foreach ($proc in $owners) {
    [ordered]@{
        pid = [int]$proc.Id
        creation = $proc.StartTime.ToFileTimeUtc().ToString()
    }
})
$tcp = @(Get-NetTCPConnection -RemoteAddress $plan.target -RemotePort $plan.port -State Established -ErrorAction SilentlyContinue |
    Where-Object { $_.OwningProcess -in $owners.Id } | ForEach-Object {
        [ordered]@{ pid = [int]$_.OwningProcess; ip = [string]$_.LocalAddress; port = [int]$_.LocalPort }
    })
$udp = @(foreach ($proc in $owners) {
    Get-NetUDPEndpoint -OwningProcess $proc.Id -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -in $addresses.IPAddress } | ForEach-Object {
            [ordered]@{ pid = [int]$_.OwningProcess; ip = [string]$_.LocalAddress; port = [int]$_.LocalPort }
        }
})
$binding = $plan.managed -and $plan.profile -eq 'Vole Binding Probe'
$vpn = if ($binding) {
    # The profile is managed by the signed VPN plug-in. Never export its token.
    $entry = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\vole-binding-probe.exe'
    $state = & $entry status | ConvertFrom-Json
    $LASTEXITCODE -eq 0 -and $state.success -and $state.data.status -eq 'connected'
} elseif ($plan.profile) {
    @(Get-VpnConnection | Where-Object {
        $_.Name -eq $plan.profile -and $_.ConnectionStatus -eq 'Connected'
    }).Count -eq 1
}
$package = if ($plan.profile -and $vpn) {
    $installed = @(Get-AppxPackage -PackageTypeFilter Main | Where-Object {
        $_.InstallLocation -and !$_.IsDevelopmentMode -and
        (!$binding -or $_.Name -eq 'Vole.BindingProbe.Dev') -and
        $_.Status -eq 'Ok' -and $_.SignatureKind -and $_.SignatureKind -ne 'None' -and
        $plan.core.StartsWith(($_.InstallLocation.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)
    })
    if ($installed.Count -eq 1) {
        [ordered]@{
            name = [string]$installed[0].PackageFullName
            signature = [string]$installed[0].SignatureKind
            architecture = [string]$installed[0].Architecture
        }
    }
}
$wintun = if (!$plan.profile -and $capture) {
    @(Get-NetAdapter -IncludeHidden | Where-Object {
        $_.ifIndex -eq $capture.index -and
        ($_.DriverFileName -eq 'wintun.sys' -or $_.InterfaceDescription -match 'Wintun')
    }).Count -eq 1
}

$tunDns = @($dns | Where-Object { $_.InterfaceIndex -in $tunnel.InterfaceIndex } |
    ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
$fallbackDns = @()
# An unconfigured IPv6 stack on the fresh Wintun adapter can report these
# three site-local defaults. Retain evidence and require link-local routes only.
if ($plan.managed -and $wintun -and $tunnel.Count -eq 1 -and
    $capture.index -eq $tunnel[0].InterfaceIndex -and !$unexpected.Count -and
    ($tunDns -join ',') -eq 'fec0:0:0:ffff::1,fec0:0:0:ffff::2,fec0:0:0:ffff::3') {
    $fallbackDns = $tunDns
    $tunDns = @()
}
[ordered]@{
    tunnel = @($tunnel | ForEach-Object { [int]$_.InterfaceIndex })
    dns = $tunDns
    ipv6FallbackDns = $fallbackDns
    capture = $capture
    bypass = $bypass
    conflicts = $conflicts
    unexpectedCapture = $unexpected.Count
    uplinks = $uplinks
    vmwareGuest = $vmware
    vpn = $vpn
    package = $package
    wintun = $wintun
    owners = $sessions
    tcp = $tcp
    udp = $udp
} | ConvertTo-Json -Compress -Depth 6
