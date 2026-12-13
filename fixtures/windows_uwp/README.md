# Windows UWP matrix host for a fixed uplink

Use the x64 Visual Studio Developer shell with Windows SDK packaging tools and
the isolated Docker lab from [the Windows guide](../../docs/windows-docker.md).
Select an existing trusted signing certificate matching the lab package family
`Vole.UwpWslEnv.Dev_wzs806n91pjvy`. The build reads it from the current user's
certificate store. Each package needs a new version. Set `$Core` to the absolute
path of the Vole checkout and supply the lab inputs from the Windows guide.
Run the commands from the benchmark repository root.

```powershell
.\fixtures\windows_uwp\build.ps1 -Source "vole=$Core" -LabRoot $LabRoot -Version $Version -Thumbprint $Thumbprint -Install
$PrivateRoot = uv run --locked python -c "from container_benchmark.windows_private import private_windows_root; print(private_windows_root())"
if ($LASTEXITCODE -ne 0) { throw 'Private staging root unavailable' }
$Generator = Join-Path $PrivateRoot "generator-$Version"
$Campaign = Join-Path $PrivateRoot ("direct-js-" + [guid]::NewGuid().ToString("N"))
uv run --locked container-benchmark matrix --platform windows-uwp --build-generator --source "vole=$Core" --output $Generator
if ($LASTEXITCODE -ne 0) { throw 'Generator build failed' }
uv run --locked container-benchmark matrix --platform windows-uwp --source "vole=$Core" --root $Campaign --generator-build "$Generator\build.json" --profile direct --mode js --lab-root $LabRoot --package-version $Version --system-dns $SystemDns --image $Image --origin-build $OriginBuild --geodata $GeoData --revision $Revision --linux-reference-build $ReferenceBuild
```

Use a fresh `--output` directory when building the generator. Reuse a verified
matching build for later windows. Each matrix invocation needs a fresh `--root`.
The scheduler runs group preflight when needed and creates window directories.
For a proxy window supply `--peer-artifacts`. Use `--preflight-only` for a
diagnostic run without a formal window.

This x64 package requires `interop-test`, `policy.testIpv4Egress` and
`captureOnlyDestinations`. It restricts VPN capture to the lab host routes.
The generator binds business traffic to the tunnel. Its physical interface
index identifies the control connection. Keep these isolation checks in the
ordinary matrix. [Windows route and uplink validation](../../docs/windows-docker.md#自动路由与动态选卡专项)
requires a separate harness and evidence of the actual outbound socket.
