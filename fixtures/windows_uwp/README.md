# Windows UWP matrix host

Use the x64 Visual Studio Developer shell with Windows SDK packaging tools and
the isolated Docker lab from [the Windows guide](../../docs/windows-docker.md).
Select an existing trusted signing certificate matching the lab package family
`Vole.UwpWslEnv.Dev_wzs806n91pjvy`. The build reads it from the current user's
certificate store. Each package needs a new version.

```powershell
.\fixtures\windows_uwp\build.ps1 -Source "vole=$Core" -LabRoot $LabRoot -Version $Version -Thumbprint $Thumbprint -Install
$PrivateRoot = Join-Path $env:LOCALAPPDATA VoleBenchmarkPrivate
uv run --locked python -m container_benchmark.windows_uwp_compound --build-generator --source "vole=$Core" --output "$PrivateRoot\generator"
uv run --locked python -m container_benchmark.windows_uwp_compound --source "vole=$Core" --output "$PrivateRoot\direct-js" --generator-build "$PrivateRoot\generator\build.json" --profile direct --mode js --lab-root $LabRoot --package-version $Version --system-dns $SystemDns --image $Image --origin-build $OriginBuild --geodata $GeoData --revision $Revision --linux-reference-build $ReferenceBuild
```

The package contains the VPN provider and session host. The shared generator
runs outside the package and binds to the scoped VPN interface. Use a fresh
window directory for each invocation. For a proxy window supply
`--peer-artifacts` and run `--preflight-only` before measuring.
