# Run in the x64 Visual Studio Developer shell with Windows SDK packaging tools.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^vole=.+')][string]$Source,
    [Parameter(Mandatory)][string]$LabRoot,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$Thumbprint,
    [switch]$Egress,
    [switch]$BindingProbe,
    [string]$CargoTargetDir,
    [switch]$Install
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Invoke-BuildTool([string]$Name, [string[]]$Arguments) {
    & $Name @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Build step failed ($Name)" }
}

$Core = (Resolve-Path -LiteralPath $Source.Substring(5)).Path
$Root = [IO.Path]::GetFullPath($LabRoot)
$Target = 'x86_64-pc-windows-msvc'
$Cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (!$Cert.HasPrivateKey) { throw 'Select the existing test package signing identity' }
if ($BindingProbe -and !$Egress) { throw 'Use -BindingProbe only with -Egress' }
$Identity = if ($BindingProbe) { 'Vole.BindingProbe.Dev' } elseif ($Egress) { 'Vole.Egress.Dev' } else { 'Vole.UwpWslEnv.Dev' }
$Archive = Join-Path $Root "packages\$($Identity)_$($Version)_x64.msix"
$Work = Join-Path $Root "staging\$Version"
$Package = Join-Path $Work 'package'
if ((Test-Path -LiteralPath $Work) -or (Test-Path -LiteralPath $Archive)) {
    throw 'Choose a fresh benchmark package version'
}
New-Item -ItemType Directory -Path $Package | Out-Null
[IO.Directory]::CreateDirectory((Split-Path $Archive)) | Out-Null
$EnvFile = Join-Path $Work 'build.env'
$Cargo = Join-Path $Root 'target'
if ($CargoTargetDir) { $Cargo = [IO.Path]::GetFullPath($CargoTargetDir) }
$Profile = if ($BindingProbe) { 'ci-release' } else { 'release' }
$Binaries = Join-Path $Cargo "$Target\$Profile"
$Before = @{}
Push-Location $Core
try {
    $Revision = (Invoke-BuildTool git @('rev-parse','HEAD')).Trim()
    if (Invoke-BuildTool git @('status','--porcelain')) { throw 'Select a clean Vole revision' }
    Invoke-BuildTool uv @('run','--locked','--project','scripts','vole-scripts','deps',
        '--target',$Target,'--backend','uwp','--github-env',$EnvFile)
    foreach ($line in [IO.File]::ReadAllLines($EnvFile)) {
        $key, $value = $line -split '=',2
        $Before[$key] = [Environment]::GetEnvironmentVariable($key)
        [Environment]::SetEnvironmentVariable($key, $value)
    }
    $Features = 'ffi,windows-uwp,interop-test,interop-test-hy2-hop'
    if ($Egress) { $Features = 'ffi,windows-uwp' }
    $Before.VOLE_UWP_VERIFY_BINDING = $env:VOLE_UWP_VERIFY_BINDING
    $env:VOLE_UWP_VERIFY_BINDING = $null
    $Extra = @()
    if ($BindingProbe) {
        $Features = 'ffi,windows-uwp,interop-test'
        $env:VOLE_UWP_VERIFY_BINDING = '1'
        $Extra = @('--config','profile.ci-release.package.vole.opt-level=0',
                   '--config','profile.ci-release.package.vole.codegen-units=128')
    }
    Invoke-BuildTool cargo (@('build','--locked','--profile',$Profile,'--target',$Target,
        '--target-dir',$Cargo,'--no-default-features','--features',$Features,'--lib',
        '--bin','vole-windows-vpn-host','--bin','vole-windows-session-host') + $Extra)
    if ((Invoke-BuildTool git @('rev-parse','HEAD')).Trim() -ne $Revision -or
            (Invoke-BuildTool git @('status','--porcelain'))) {
        throw 'Vole changed while the UWP hosts were being built'
    }
}
finally {
    foreach ($key in $Before.Keys) {
        [Environment]::SetEnvironmentVariable($key, $Before[$key])
    }
    Pop-Location
}
foreach ($file in 'vole.dll','vole-windows-vpn-host.exe','vole-windows-session-host.exe') {
    Copy-Item -LiteralPath (Join-Path $Binaries $file) -Destination $Package
}
$Entry = if ($Egress) { "$PSScriptRoot\..\windows_egress\Egress.cpp" } else { "$PSScriptRoot\Matrix.cpp" }
$HostName = if ($Egress) { 'VoleEgress' } else { 'VoleMatrix' }
$Defines = if ($BindingProbe) { '/DBINDING_PROBE=1' } else { '/DBINDING_PROBE=0' }
Invoke-BuildTool cl.exe @('/nologo','/std:c++20','/EHsc','/MD','/O2',$Defines,"/I$Core\include",
    $Entry,"/Fo$Work\$HostName.obj","/Fe$Package\$HostName.exe",
    '/link',"$Binaries\vole.dll.lib",'windowsapp.lib')
$Manifest = [IO.File]::ReadAllText("$PSScriptRoot\AppxManifest.xml.in")
if ($Egress) {
    $Manifest = $Manifest.Replace('Vole.UwpWslEnv.Dev',$Identity).Replace('Matrix','Egress').Replace('vole-uwp-benchmark.exe','vole-egress.exe')
    if ($BindingProbe) {
        $Manifest = $Manifest.Replace('vole-egress.exe','vole-binding-probe.exe').Replace('Vole Egress Test','Vole Binding Probe')
    }
}
$Publisher = [Security.SecurityElement]::Escape($Cert.Subject)
$Manifest = $Manifest.Replace('__VERSION__',$Version).Replace('__PUBLISHER__',$Publisher)
[IO.File]::WriteAllText("$Package\AppxManifest.xml",$Manifest)
Add-Type -AssemblyName System.Drawing
$Image = [Drawing.Bitmap]::new(150,150)
$Drawing = [Drawing.Graphics]::FromImage($Image)
try {
    $Drawing.Clear([Drawing.Color]::MidnightBlue)
    $Drawing.DrawLines([Drawing.Pens]::White, [Drawing.Point[]]@(
        [Drawing.Point]::new(32,30), [Drawing.Point]::new(75,120), [Drawing.Point]::new(118,30)))
    $Image.Save("$Package\Logo.png", [Drawing.Imaging.ImageFormat]::Png)
}
finally {
    $Drawing.Dispose()
    $Image.Dispose()
}
Invoke-BuildTool makeappx.exe @('pack','/d',$Package,'/p',$Archive)
Invoke-BuildTool signtool.exe @('sign','/s','My','/sha1',$Thumbprint,'/fd','SHA256',$Archive)
Invoke-BuildTool signtool.exe @('verify','/pa',$Archive)
$Receipt = @{
    coreCommit = $Revision
    coreSHA256 = (Get-FileHash "$Package\vole.dll").Hash.ToLowerInvariant()
    packageSHA256 = (Get-FileHash $Archive).Hash.ToLowerInvariant()
    features = $Features
    profile = $Profile
    bindingProbe = [bool]$BindingProbe
    target = $Target
}
[IO.File]::WriteAllText("$Archive.json", ($Receipt | ConvertTo-Json))
if ($Install) {
    if (Get-Process -Name 'vole-windows-vpn-host','vole-windows-session-host' -ErrorAction SilentlyContinue) {
        throw 'A VPN owner is still active. Close its session before updating'
    }
    Add-AppxPackage -Path $Archive
}
