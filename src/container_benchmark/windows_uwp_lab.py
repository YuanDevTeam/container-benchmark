"""Inspect and control the installed Windows benchmark VPN."""

import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .windows_private import private_windows_path
from .windows_uwp_docker_net import SUBNET, WINDOWS_SOURCE

PROFILE = "Vole Docker Benchmark"
GATEWAY = WINDOWS_SOURCE

PACKAGE_NAME = "Vole.UwpWslEnv.Dev"


PACKAGE_FAMILY = "Vole.UwpWslEnv.Dev_wzs806n91pjvy"


PROVIDER_COUNTERS = re.compile(r"^disconnect: (?:\w+=\d+ ?)+$", re.MULTILINE)

READ_ROUTES = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$addresses = @('__PRIMARY__', '__SECONDARY__')
$routes = @(foreach ($address in $addresses) {
    $results = @(Find-NetRoute -RemoteIPAddress $address)
    $route = $results | Where-Object { $_.DestinationPrefix } | Select-Object -First 1
    $source = $results | Where-Object { $_.IPAddress } | Select-Object -First 1
    if (!$route -or !$source) { throw "No selected route for $address" }
    $adapter = Get-NetAdapter -IncludeHidden |
        Where-Object ifIndex -eq $route.InterfaceIndex | Select-Object -First 1
    [ordered]@{
        address = $address
        source = [string]$source.IPAddress
        interfaceIndex = [int]$route.InterfaceIndex
        interfaceAlias = [string]$route.InterfaceAlias
        adapterId = ([string]$adapter.InterfaceGuid).Trim('{}').ToLowerInvariant()
        prefix = [string]$route.DestinationPrefix
        nextHop = [string]$route.NextHop
    }
})
$profiles = @(Get-VpnConnection) + @(Get-VpnConnection -AllUserConnection)
$active = @($profiles | Where-Object ConnectionStatus -ne 'Disconnected')
$owned = @($profiles | Where-Object Name -eq '__PROFILE__')
$split = @(Get-NetRoute -AddressFamily IPv4 | Where-Object {
    $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1')
})
$defaults = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0')
$physical = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
$physicalDns = @(foreach ($adapter in $physical) {
    if ($adapter.ifIndex -notin $defaults.InterfaceIndex) { continue }
    $index = $adapter.ifIndex
    $dns = Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4
    $dns.ServerAddresses
})
[ordered]@{
    targets = $routes
    activeVpnCount = $active.Count
    existingOwnedProfileCount = $owned.Count
    splitDefaultCount = $split.Count
    configuredPhysicalDns = ('__DNS__' -in $physicalDns)
} | ConvertTo-Json -Compress -Depth 5
"""


def windows_routes(args):
    commands = (
        READ_ROUTES.replace("__PRIMARY__", args.primary_ip)
        .replace("__SECONDARY__", args.second_ip)
        .replace("__PROFILE__", PROFILE)
        .replace("__DNS__", args.system_dns)
    )
    return json.loads(
        subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", commands],
            timeout=18,
            encoding="utf-8",
        )
    )


def bridge(args, report, name, method, payload, *, request_dir=None):
    request = {"bridgeVersion": 3, "method": method, "payload": payload}
    if request_dir is not None:
        request_dir = private_windows_path(request_dir)
    path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".json", delete=False, dir=request_dir
        ) as stream:
            path = Path(stream.name)
            json.dump(request, stream)
        command = subprocess.run(
            [str(args.alias), "invoke", str(path)],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=35,
        )
        report[name] = {
            "exit": command.returncode,
            "stdout": command.stdout,
            "stderr": command.stderr,
        }
        result = json.loads(command.stdout)
        if result.get("success") is not True or command.returncode:
            raise RuntimeError(f"{method} failed: {result.get('error')}")
        data = result.get("data") or {}
        report[name]["data"] = data
        return data.get("status")
    finally:
        if path is not None:
            path.unlink(missing_ok=True)


def require_status(args, report, label, expected):
    status = bridge(args, report, label, "getVpnStatus", {"profileName": PROFILE})
    if status != expected:
        raise RuntimeError(f"owned profile status {status!r} differs from {expected!r}")


def preflight_windows(args, report, hosts):
    before = report["routesBefore"] = windows_routes(args)
    if [route["address"] for route in before["targets"]] != list(hosts):
        raise RuntimeError(
            "Windows route observations did not cover both owned targets"
        )
    if before["activeVpnCount"] or before["splitDefaultCount"]:
        raise RuntimeError("an active VPN or split-default route already exists")
    if before["existingOwnedProfileCount"] > 1:
        raise RuntimeError("the owned VPN name is ambiguous")
    if not before["configuredPhysicalDns"]:
        raise RuntimeError(
            "--system-dns is not configured on an active physical default"
        )
    for route in before["targets"]:
        if (route["source"], route["prefix"], route["nextHop"]) != (
            GATEWAY,
            str(SUBNET),
            "0.0.0.0",
        ) or "WSL" not in route["interfaceAlias"]:
            raise RuntimeError(
                "an owned target does not route via the Docker Desktop uplink"
            )
    if args.case == "candidate":
        adapters = {
            (route["adapterId"], route["interfaceIndex"]) for route in before["targets"]
        }
        if len(adapters) != 1:
            raise RuntimeError(
                "the two origins must route via the same Docker Desktop uplink"
            )
        ((adapter_id, _),) = adapters
        if not adapter_id or uuid.UUID(adapter_id).int == 0:
            raise RuntimeError(
                "the selected Docker Desktop route has no usable adapter GUID"
            )
        if args.egress_adapter_id is None:
            args.egress_adapter_id = adapter_id
        elif adapter_id != args.egress_adapter_id:
            raise RuntimeError("candidate adapter GUID differs from the WSL route")
    require_status(args, report, "providerBefore", "disconnected")


def local_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def stop_vpn(args, report):
    try:
        bridge(args, report, "providerStop", "stopVpn", {"profileName": PROFILE})
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        report["stopInvokeError"] = str(error)
    try:
        require_status(args, report, "providerAfter", "disconnected")
    finally:
        for _ in range(3):
            after = report["routesAfter"] = windows_routes(args)
            if (
                not after["activeVpnCount"]
                and not after["splitDefaultCount"]
                and after["targets"] == report["routesBefore"]["targets"]
            ):
                break
            time.sleep(0.4)
        else:
            raise RuntimeError(
                "Windows routes did not return to their preflight values"
            )


def host_process_snapshot(controller=0):
    query = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Read-BenchmarkProcess($Name) {
    Get-Process -Name $Name -ErrorAction SilentlyContinue | ForEach-Object {
        $process = $_
        $threadTimes = @(foreach ($thread in $process.Threads) {
            try {
                @{ id = $thread.Id;
                   cpuSeconds = $thread.TotalProcessorTime.TotalSeconds }
            }
            catch { }
        })
        $started = $null
        try { $started = $process.StartTime.ToUniversalTime().ToString('o') } catch { }
        @{ pid = $process.Id; cpuSeconds = $process.CPU;
           workingSetBytes = $process.WorkingSet64;
           privateCommitBytes = $process.PrivateMemorySize64;
           peakWorkingSetBytes = $process.PeakWorkingSet64;
           threads = $process.Threads.Count;
           threadTimes = $threadTimes; startedUtc = $started }
    }
}
$sessions = @(Read-BenchmarkProcess 'vole-windows-session-host')
$providers = @(Read-BenchmarkProcess 'vole-windows-vpn-host')
$owners = @()
if (__CONTROLLER_PORT__) {
    $params = @{ LocalAddress = '127.0.0.1'; LocalPort = __CONTROLLER_PORT__;
                 State = 'Listen'; ErrorAction = 'SilentlyContinue' }
    $owners = @(Get-NetTCPConnection @params |
        Select-Object -ExpandProperty OwningProcess | Sort-Object -Unique)
}
@{ sampleUtc = [DateTime]::UtcNow.ToString('o'); processes = $sessions;
   providerProcesses = $providers; controllerOwners = $owners } |
    ConvertTo-Json -Compress -Depth 6
""".replace("__CONTROLLER_PORT__", str(controller))
    try:
        return json.loads(
            subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
                timeout=8,
                encoding="utf-8",
            )
        )
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        return {"unavailable": str(error)}


class SessionContinuityError(RuntimeError):
    def __init__(self, classification, message):
        self.classification = classification
        super().__init__(message)


def session_identity(status, processes):
    if status.get("status") != "connected":
        raise SessionContinuityError(
            "changed", f"VPN status is {status.get('status')!r}"
        )
    token = status.get("snapshotToken")
    if not isinstance(token, str) or not token:
        raise SessionContinuityError(
            "unavailable", "missing connected VPN snapshot token"
        )

    def identity(rows, role):
        if (
            len(rows) != 1
            or type(rows[0].get("pid")) is not int
            or rows[0]["pid"] <= 0
            or not rows[0].get("startedUtc")
        ):
            raise SessionContinuityError(
                "unavailable", f"could not identify one {role} process"
            )
        return {"pid": rows[0]["pid"], "startedUtc": rows[0]["startedUtc"]}

    provider = identity(processes.get("providerProcesses", []), "Provider")
    session_host = identity(processes.get("processes", []), "Session Host")
    owners = processes.get("controllerOwners", [])
    if owners != [session_host["pid"]]:
        classification = "changed" if owners else "unavailable"
        raise SessionContinuityError(
            classification, "Controller listener is not owned by Session Host"
        )
    return {
        "provider": provider,
        "sessionHost": session_host,
        "controllerOwnerPid": owners[0],
        "snapshotSha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
    }


def session_checkpoint(
    args, evidence, continuity, point, field, processes, status=None
):
    diagnostic = {"point": point, "classification": "unavailable"}
    try:
        if status is None:
            bridge(
                args, evidence, field + "Vpn", "getVpnStatus", {"profileName": PROFILE}
            )
            status = evidence[field + "Vpn"]["data"]
        current = evidence[field] = session_identity(status, processes)
        expected = continuity.setdefault("identity", current)
        changed = [key for key in expected if expected[key] != current[key]]
        if changed:
            raise SessionContinuityError(
                "changed", f"VPN session changed ({', '.join(changed)})"
            )
        diagnostic["classification"] = "sameSession"
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        diagnostic["classification"] = getattr(error, "classification", "unavailable")
        diagnostic["error"] = str(error)
        evidence[field + "Error"] = diagnostic.copy()
        raise
    finally:
        if "checkpoints" in continuity:
            continuity["checkpoints"].append(diagnostic)


def vpn_log(role):
    return (
        Path(os.environ["LOCALAPPDATA"])
        / "Packages"
        / PACKAGE_FAMILY
        / (f"LocalState/logs/windows-vpn-{role}.log")
    )


def record_disconnect_counters(report, role, offset):
    field = f"{role}DisconnectCounters"
    try:
        with vpn_log(role).open("r", encoding="utf-8", errors="replace") as log:
            log.seek(offset)
            matches = PROVIDER_COUNTERS.findall(log.read().replace("\r", ""))
        report[field] = [
            {
                key: int(value)
                for item in row.removeprefix("disconnect: ").split()
                for key, value in [item.split("=")]
            }
            for row in matches
        ]
    except OSError as error:
        report[f"{field}Unavailable"] = str(error)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_package(lab_root, version):
    archive = lab_root / "packages" / f"{PACKAGE_NAME}_{version}_x64.msix"
    with zipfile.ZipFile(archive) as package:
        manifest = ET.fromstring(package.read("AppxManifest.xml"))
        identity = manifest.find("{*}Identity")
        if identity is None or (
            identity.get("Name"),
            identity.get("Version"),
            identity.get("ProcessorArchitecture"),
        ) != (PACKAGE_NAME, version, "x64"):
            raise RuntimeError(
                "the MSIX manifest does not match the requested package identity"
            )
        with package.open("vole.dll") as core:
            core_digest = hashlib.file_digest(core, "sha256").hexdigest()

    query = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$matches = @(Get-AppxPackage -Name 'Vole.UwpWslEnv.Dev')
if ($matches.Count -ne 1) { throw 'Expected one installed Vole benchmark package' }
$package = $matches[0]
@{
    name = $package.Name
    version = [string]$package.Version
    family = $package.PackageFamilyName
    fullName = $package.PackageFullName
    architecture = [string]$package.Architecture
    status = [string]$package.Status
    installLocation = $package.InstallLocation
} | ConvertTo-Json -Compress
"""
    installed = json.loads(
        subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query],
            timeout=15,
            encoding="utf-8",
        )
    )
    if (
        installed["name"],
        installed["version"],
        installed["family"],
        installed["architecture"].casefold(),
        installed["status"].casefold(),
    ) != (PACKAGE_NAME, version, PACKAGE_FAMILY, "x64", "ok"):
        raise RuntimeError(
            f"expected installed {PACKAGE_FAMILY} {version} x64 with status Ok, "
            f"found {installed.get('fullName')} status {installed.get('status')}"
        )
    installed_core = Path(installed["installLocation"]) / "vole.dll"
    try:
        installed["corePayloadSha256"] = file_digest(installed_core)
    except PermissionError as error:
        installed["corePayloadVerificationUnavailable"] = str(error)
    else:
        if installed["corePayloadSha256"] != core_digest:
            raise RuntimeError(
                "installed vole.dll digest does not match the requested MSIX"
            )
    return {
        "packageVersion": version,
        "packageSha256": file_digest(archive),
        "corePayloadSha256": core_digest,
        "installedPackage": installed,
    }
