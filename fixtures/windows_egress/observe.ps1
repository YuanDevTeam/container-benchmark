# Read only. Receive the literal addresses and executable name as JSON.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$plan = $env:VOLE_EGRESS_OBSERVE | ConvertFrom-Json
$family = $plan.family
$zero = if ($family -eq 'IPv4') { '0.0.0.0/0' } else { '::/0' }

function Get-ProbeRoute([string]$Address) {
    $selected = @(Find-NetRoute -RemoteIPAddress $Address -ErrorAction SilentlyContinue)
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
$routes = @(Get-NetRoute -AddressFamily $family -ErrorAction SilentlyContinue)
$defaults = @($routes | Where-Object DestinationPrefix -eq $zero)
$dns = @(Get-DnsClientServerAddress -AddressFamily $family)
$hostModel = Get-CimInstance Win32_ComputerSystem -Property Manufacturer, Model
$vmware = $hostModel.Manufacturer -match 'VMware' -or $hostModel.Model -match '^VMware'
$uplinks = @(foreach ($nic in Get-NetAdapter) {
    $idx = [int]$nic.ifIndex
    $paths = @($defaults | Where-Object InterfaceIndex -eq $idx)
    $ips = @($addresses | Where-Object InterfaceIndex -eq $idx)
    if ($idx -in $tunnel.InterfaceIndex) { continue }
    if ($idx -notin $plan.indices -and
        ($nic.Status -ne 'Up' -or !$paths.Count -or !$ips.Count)) { continue }
    [ordered]@{
        index = $idx
        guid = ([string]$nic.InterfaceGuid).Trim('{}').ToLowerInvariant()
        kind = [int]$nic.InterfaceType
        external = ($nic.HardwareInterface -or
            ($vmware -and $nic.PnPDeviceID -like 'PCI\*')) -and
            $nic.InterfaceDescription -notmatch 'VMnet|host.only|Wintun|Hyper-V|WSL|loopback'
        online = ($nic.Status -eq 'Up')
        addresses = @($ips | ForEach-Object { [string]$_.IPAddress })
        dns = @($dns | Where-Object InterfaceIndex -eq $idx |
            ForEach-Object { $_.ServerAddresses })
        defaults = @(foreach ($path in $paths) {
            [ordered]@{
                metric = ([long]$path.RouteMetric + [long]$path.InterfaceMetric)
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
    if ($match) {
        [ordered]@{ index = [int]$row.InterfaceIndex; prefix = [string]$row.DestinationPrefix }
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
$vpn = if ($plan.profile) {
    @(Get-VpnConnection | Where-Object {
        $_.Name -eq $plan.profile -and $_.ConnectionStatus -eq 'Connected'
    }).Count -eq 1
}
$package = if ($plan.profile -and $vpn) {
    $installed = @(Get-AppxPackage -PackageTypeFilter Main | Where-Object {
        $_.InstallLocation -and !$_.IsDevelopmentMode -and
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

[ordered]@{
    tunnel = @($tunnel | ForEach-Object { [int]$_.InterfaceIndex })
    dns = @($dns | Where-Object { $_.InterfaceIndex -in $tunnel.InterfaceIndex } |
        ForEach-Object { $_.ServerAddresses })
    capture = $capture
    bypass = $bypass
    conflicts = $conflicts
    uplinks = $uplinks
    vmwareGuest = $vmware
    vpn = $vpn
    package = $package
    wintun = $wintun
    owners = $sessions
    tcp = $tcp
    udp = $udp
} | ConvertTo-Json -Compress -Depth 6
