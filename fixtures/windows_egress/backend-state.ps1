# Read-only checks shared by startup and teardown. The network controller owns
# the two optional /31 routes and may have already disconnected Wi-Fi.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$plan = $env:VOLE_EGRESS_BACKEND | ConvertFrom-Json
$package = $null
$family = $null
$probe = @(Get-AppxPackage -Name Vole.BindingProbe.Dev)
if ($plan.backend -eq 'uwp') {
    if ($probe.Count -ne 1 -or $probe[0].IsDevelopmentMode -or
        !$probe[0].SignatureKind -or $probe[0].SignatureKind -eq 'None' -or
        $probe[0].Status -ne 'Ok' -or $probe[0].Architecture -ne 'X64' -or
        $plan.core -ne "$($probe[0].InstallLocation)\vole-windows-session-host.exe") {
        throw 'Expected the installed signed x64 Vole.BindingProbe.Dev Session Host'
    }
    $package = [string]$probe[0].PackageFullName
    $family = [string]$probe[0].PackageFamilyName
} elseif ($plan.backend -eq 'wintun') {
    $dll = Join-Path ([IO.Path]::GetDirectoryName($plan.core)) 'wintun.dll'
    if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
        throw 'Invalid Wintun signature'
    }
} else {
    throw 'Unknown backend'
}

$owners = @(Get-Process -Name 'vole-windows-session-host' -ErrorAction SilentlyContinue)
if ($plan.backend -eq 'wintun') {
    $owners += @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($plan.core)) -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $plan.core })
}
# Windows may retain a suspended AppContainer after a successful disconnect.
foreach ($app in Get-Process -Name 'vole-windows-vpn-host' -ErrorAction SilentlyContinue) {
    if ($probe.Count -ne 1 -or $app.Path -ne "$($probe[0].InstallLocation)\vole-windows-vpn-host.exe" -or
        !$app.Threads.Count -or ($app.Threads | Where-Object {
            $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended'
        })) { $owners += $app }
}
$vpn = @(Get-VpnConnection) + @(Get-VpnConnection -AllUserConnection)
$reserved = @('10.253.0.5/32', '198.18.0.1/32', '198.18.0.2/32', '198.18.0.0/30',
    '0.0.0.0/1', '128.0.0.0/1')
$busy = $owners.Count -gt 0 -or
    [bool]($vpn | Where-Object ConnectionStatus -ne 'Disconnected') -or
    [bool](Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'VoleEgressTest') -or
    [bool](Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.IPAddress -in @('198.18.0.1', '198.18.0.2', '10.253.0.5')
    }) -or
    [bool](Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in $reserved })
$rules = @(Get-DnsClientNrptPolicy -Effective | Sort-Object Namespace |
    Select-Object Namespace,NameServers,DirectAccessDnsServers,DirectAccessEnabled,QueryPolicy,DnsSecValidationRequired,DnsSecIPsecRequired)
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $nrpt = $hash.ComputeHash([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $rules -Depth 6 -Compress)))
    [ordered]@{
        package = $package
        family = $family
        busy = $busy
        nrpt = [Convert]::ToBase64String($nrpt)
    } | ConvertTo-Json -Compress
} finally {
    $hash.Dispose()
}
