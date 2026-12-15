# No native network access. Deliberately disable command autoloading as well.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'

function Get-NetAdapter([switch]$IncludeHidden) {
    if (!$IncludeHidden) { throw 'Missing hidden adapter check' }
    foreach ($id in 51,13,39) {
        [pscustomobject]@{
            ifIndex=$id; InterfaceGuid=[guid]::NewGuid(); Status='Up'; HardwareInterface=$true
            InterfaceType=if ($id -eq 13) { 71 } else { 6 }
            InterfaceDescription=if ($id -eq 39) { 'Wintun' } else { 'lab' }
        }
    }
}
function Get-NetIPAddress {
    foreach ($id in 51,13,39) {
        [pscustomobject]@{
            InterfaceIndex=$id; AddressState='Preferred'; SkipAsSource=$false
            IPAddress=if ($id -eq 39) { '198.18.0.1' } else { "10.10.1.$id" }
        }
    }
}
function Get-NetRoute($AddressFamily,$PolicyStore) {
    if ($PolicyStore -ne 'ActiveStore') { throw 'Expected active routes' }
    if ($AddressFamily -eq 'IPv6') {
        if ($extraV6) { [pscustomobject]@{ InterfaceIndex=39; DestinationPrefix='fd00:1::/64' } }
        if ($includeSplit) { [pscustomobject]@{ InterfaceIndex=39; DestinationPrefix='8000::/1' } }
        return
    }
    foreach ($id in 51,13) {
        $cost = if ($id -eq 51) { 20 } else { 30 }
        [pscustomobject]@{ InterfaceIndex=$id; DestinationPrefix='0.0.0.0/0'
            NextHop='10.10.1.1'; InterfaceMetric=$cost; RouteMetric=0 }
        [pscustomobject]@{ InterfaceIndex=$id; DestinationPrefix='10.253.0.4/31'
            NextHop='10.10.1.200'; InterfaceMetric=$cost; RouteMetric=10; State='Alive'
            ValidLifetime=[TimeSpan]::MaxValue }
    }
    [pscustomobject]@{ InterfaceIndex=39; DestinationPrefix='10.253.0.5/32'; NextHop='0.0.0.0' }
    if ($includeSplit) {
        [pscustomobject]@{ InterfaceIndex=39; DestinationPrefix='0.0.0.0/1' }
        [pscustomobject]@{ InterfaceIndex=39; DestinationPrefix='128.0.0.0/1' }
    }
}
function Find-NetRoute($RemoteIPAddress,$InterfaceIndex) {
    if ($RemoteIPAddress -ne '10.253.0.5') { throw 'Unexpected test IP' }
    if (!$InterfaceIndex) { $InterfaceIndex = 39 }
    Get-NetIPAddress | Where-Object InterfaceIndex -eq $InterfaceIndex
    Get-NetRoute IPv4 ActiveStore | Where-Object {
        $_.InterfaceIndex -eq $InterfaceIndex -and $_.DestinationPrefix -like '10.253.*'
    }
}
function Get-DnsClientServerAddress {
    if ($resolvers) { [pscustomobject]@{ InterfaceIndex=39; ServerAddresses=$resolvers } }
}
function Get-CimInstance { [pscustomobject]@{ Manufacturer='lab' } }
function Get-Process {
    [pscustomobject]@{ Id=17; Path='lab.exe'; StartTime=[datetime]::UtcNow }
}
function Get-NetTCPConnection {
    [pscustomobject]@{ LocalPort=49000; LocalAddress='10.10.1.51'; OwningProcess=17 }
}
function Get-NetUDPEndpoint {
    [pscustomobject]@{ LocalPort=49001; LocalAddress='10.10.1.51'; OwningProcess=17 }
}

$old = $env:VOLE_EGRESS_OBSERVE
try {
    $env:VOLE_EGRESS_OBSERVE = @{
        managed=$true; indices=@(51,13); family='IPv4'; target='10.253.0.5'
        core='lab.exe'; tun='198.18.0.1'; via='10.10.1.200'; port=28091
    } | ConvertTo-Json -Compress
    $resolvers = @()
    foreach ($includeSplit in $false,$true) {
        $data = & "$PSScriptRoot\..\fixtures\windows_egress\observe.ps1" | ConvertFrom-Json
        if (!$data.wintun -or $data.capture.index -ne 39 -or $data.capture.prefix -ne '10.253.0.5/32' -or
            $data.uplinks.Count -ne 2 -or $data.uplinks[1].physicalRoute.source -ne '10.10.1.13' -or
            $data.uplinks[0].defaults[0].interfaceMetric -ne 20 -or $data.conflicts.Count -ne 2 -or
            !$data.conflicts[0].active -or $data.conflicts[1].metric -ne 40 -or
            $data.dns.Count -ne 0 -or $data.unexpectedCapture -ne (3 * [int]$includeSplit) -or
            $data.owners[0].pid -ne 17 -or $data.udp[0].port -ne 49001 -or $data.tcp[0].port -ne 49000) {
            throw "Unexpected observer evidence $($data | ConvertTo-Json -Depth 6)"
        }
    }
    $includeSplit = $false
    $resolvers = @('fec0:0:0:ffff::1','fec0:0:0:ffff::2','fec0:0:0:ffff::3')
    $data = & "$PSScriptRoot\..\fixtures\windows_egress\observe.ps1" | ConvertFrom-Json
    if ($data.dns.Count -or $data.ipv6FallbackDns.Count -ne 3) { throw 'Lost Wintun fallback evidence' }
    $extraV6 = $true
    $data = & "$PSScriptRoot\..\fixtures\windows_egress\observe.ps1" | ConvertFrom-Json
    if ($data.dns.Count -ne 3 -or $data.ipv6FallbackDns.Count -or $data.unexpectedCapture -ne 1) {
        throw 'Ignored extra IPv6 tunnel route with fallback resolvers'
    }
    $extraV6 = $false
    $resolvers += '198.18.0.2'
    $data = & "$PSScriptRoot\..\fixtures\windows_egress\observe.ps1" | ConvertFrom-Json
    if ($data.dns.Count -ne 4 -or $data.ipv6FallbackDns.Count) { throw 'Ignored unexpected resolver' }
} finally {
    $env:VOLE_EGRESS_OBSERVE = $old
}
Write-Output 'Synthetic observation checks passed'
