"""UWP package lifecycle and native load-generator process ownership."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from . import windows_uwp_hysteria_hop as hy2_hop
from . import windows_uwp_lab as lab
from .inputs import sha256
from .mac_driver import _json
from .mac_full_plan import digest
from .mac_full_runtime import WindowsRouteObserver
from .windows_load_generator import windows_load_generator
from .windows_uwp_docker_net import ORIGIN_HOSTS, PEER

TUN_DNS = "198.18.0.1"


def package_args(root, version, dns, build):
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version):
        raise ValueError("supply the installed four-part package version")
    info = lab.verified_package(root, version)
    receipt = _json(root / "packages" / f"{lab.PACKAGE_NAME}_{version}_x64.msix.json")
    if (
        receipt.get("coreSHA256") != info["corePayloadSha256"]
        or receipt.get("packageSHA256") != info["packageSha256"]
        or receipt.get("coreCommit") != build["source"]["commit"]
        or receipt.get("target") != "x86_64-pc-windows-msvc"
        or receipt.get("features")
        != "ffi,windows-uwp,interop-test,interop-test-hy2-hop"
    ):
        raise ValueError("MSIX does not match the selected scoped Vole build")
    base = Path(os.environ["LOCALAPPDATA"])
    args = SimpleNamespace(
        alias=base / "Microsoft/WindowsApps/vole-uwp-benchmark.exe",
        local_state=base / "Packages" / lab.PACKAGE_FAMILY / "LocalState",
        primary_ip=ORIGIN_HOSTS[0],
        second_ip=ORIGIN_HOSTS[1],
        system_dns=str(ipaddress.IPv4Address(dns)),
        case="candidate",
        egress_adapter_id=None,
        lab_root=root,
    )
    return args, info


@contextmanager
def geodata(local, inputs):
    """Stage only missing files and preserve existing package-local data."""
    target = local / "vole/geodata"
    created = {}
    for path in (local, target.parent, target):
        if path.exists() and path.lstat().st_file_attributes & 0x400:
            raise ValueError("package-local GeoData may not traverse a reparse point")
        path.mkdir(exist_ok=True)
    try:
        for name in ("geosite.dat", "geoip.dat"):
            src, dest = inputs / "geodata" / name, target / name
            expected = sha256(src)
            if not dest.exists():
                with src.open("rb") as source, dest.open("xb") as output:
                    shutil.copyfileobj(source, output)
                created[dest] = expected
            if dest.lstat().st_file_attributes & 0x400 or sha256(dest) != expected:
                raise RuntimeError("package GeoData differs from the frozen input")
        yield
    finally:
        for dest, expected in created.items():
            if dest.lstat().st_file_attributes & 0x400 or sha256(dest) != expected:
                raise RuntimeError("package GeoData changed during the VPN session")
            dest.unlink()


def start_payload(args, document, manifest):
    config = document["config"]
    egress = {
        "adapterId": args.egress_adapter_id,
        "destinations": [*ORIGIN_HOSTS, *([PEER] if config.get("proxies") else [])],
        "captureOnlyDestinations": True,
    }
    if manifest.get("masqueNodeDnsWitness"):
        egress["tunCaptureAliases"] = ["198.19.254.4", "198.19.254.5"]
    result = {
        "profileName": lab.PROFILE,
        "configYaml": json.dumps(config, separators=(",", ":")),
        "httpConfigYaml": document["httpPluginYaml"],
        "httpContext": document["httpContext"],
        "networkSettings": {
            "ipv4Address": manifest["fixtureClientIPv4"],
            "dnsIpv4Address": TUN_DNS,
            "ipv6Address": "fd00::2",
            "dnsIpv6Address": "fd00::1",
        },
        "policy": {
            "alwaysOn": False,
            "allowLocalNetwork": False,
            "excludedCidrs": [],
            "testIpv4Egress": egress,
        },
    }
    if manifest.get("nativeHopAckWitness"):
        result["hy2HopWitness"] = hy2_hop.scope_for(manifest)
    return result


def interfaces(args, manifest, report):
    current = report["routesDuring"] = lab.windows_routes(args)
    original = report["routesBefore"]["targets"][0]["interfaceIndex"]
    indices = {entry["interfaceIndex"] for entry in current["targets"]}
    if (
        current["activeVpnCount"] != 1
        or current["splitDefaultCount"]
        or not current["configuredPhysicalDns"]
        or len(indices) != 1
        or original in indices
        or [r["address"] for r in current["targets"]] != list(ORIGIN_HOSTS)
        or not all(
            r["prefix"] == r["address"] + "/32"
            and r["source"] == manifest["fixtureClientIPv4"]
            for r in current["targets"]
        )
    ):
        raise RuntimeError(
            "test destinations did not select the dedicated VPN /32 routes"
        )
    return indices.pop(), original


def run_generator(executable, path, manifest, tunnel, physical):
    command = [
        str(executable),
        str(path),
        manifest["outputFile"],
        str(tunnel),
        str(physical),
        *ORIGIN_HOSTS,
        TUN_DNS,
        "--",
        *ORIGIN_HOSTS,
    ]
    started = time.monotonic()
    with subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    ) as process:
        try:
            process.communicate(timeout=100 if manifest["preflightOnly"] else 240)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            process.kill()
            process.communicate()
            raise
        return {
            "exit_code": process.returncode,
            "processID": process.pid,
            "joined": process.poll() is not None,
            "processGroupEmpty": process.poll() is not None,
            "outputReaderJoined": process.stderr.closed,
            "elapsed_seconds": time.monotonic() - started,
        }


def _snapshot(port, *, stopped):
    until = time.monotonic() + 22
    while True:
        snapshot = lab.host_process_snapshot(port)
        if all(
            key in snapshot
            for key in ("controllerOwners", "processes", "providerProcesses")
        ):
            controllers, sessions, providers = (
                snapshot[key]
                for key in ("controllerOwners", "processes", "providerProcesses")
            )
            if stopped and not (controllers or sessions or providers):
                return snapshot
            if not stopped and len(controllers) == len(sessions) == len(providers) == 1:
                return snapshot
        if time.monotonic() > until:
            raise RuntimeError("could not verify UWP process ownership")
        time.sleep(0.25)


def _measurements(before, after):
    memory = {"scope": "windows-uwp", "metric": "working_set", "available": True}
    cpu = {}
    for key, name in (("providerProcesses", "provider"), ("processes", "sessionHost")):
        first, last = before[key][0], after[key][0]
        memory[name] = {
            "pid": last["pid"],
            "currentBytes": last["workingSetBytes"],
            "peakBytes": last["peakWorkingSetBytes"],
            "privateCommitBytes": last["privateCommitBytes"],
        }
        cpu[name] = {"cpuSeconds": last["cpuSeconds"] - first["cpuSeconds"]}
    return memory, cpu


def run_session(args, root, manifest, record, caddy):
    port = manifest["controllerPort"]
    build = record["build"]["record"]
    launch = start_payload(args, _json(root / "inputs/core-config.json"), manifest)
    _snapshot(port, stopped=True)
    offsets = {
        key: lab.vpn_log(key).stat().st_size if lab.vpn_log(key).exists() else 0
        for key in ("session", "provider")
    }
    continuity = {"checkpoints": []}
    if caddy is not None:
        caddy.attempted_start = True
    try:
        lab.bridge(args, record, "providerStart", "startVpn", launch, request_dir=root)
        lab.require_status(args, record, "sessionAtStartVpn", "connected")
        before = record["hostResourcesBefore"] = _snapshot(port, stopped=False)
        lab.session_checkpoint(
            args,
            record,
            continuity,
            "start",
            "sessionAtStart",
            before,
            record["sessionAtStartVpn"]["data"],
        )
        tunnel, physical = interfaces(args, manifest, record)
        with (
            windows_load_generator(build["binaryPath"], build["binarySHA256"]) as exe,
            WindowsRouteObserver(manifest) as observer,
        ):
            record["driverProcess"] = run_generator(
                exe, root / "inputs/manifest.json", manifest, tunnel, physical
            )
        record["routing"] = observer.record
        record["generatorExitCode"] = record["driverProcess"]["exit_code"]
        driver = _json(manifest["outputFile"], limit=32 * 1024 * 1024)
        after = record["hostResourcesEnd"] = _snapshot(port, stopped=False)
        lab.session_checkpoint(args, record, continuity, "end", "sessionAtEnd", after)
        if interfaces(args, manifest, record) != (tunnel, physical):
            raise RuntimeError("UWP interface changed during measurement")
    finally:
        lab.stop_vpn(args, record)
        record["hostResourcesAfter"] = _snapshot(port, stopped=True)
        if caddy is not None:
            caddy.closing_after_join()
        for key, offset in offsets.items():
            lab.record_disconnect_counters(record, key, offset)
        record["isolation"]["restored"] = (
            record["routesBefore"]["targets"] == record["routesAfter"]["targets"]
        )
    success = (
        not record.get("stopInvokeError")
        and record["providerStop"]["exit"] == 0
        and record["providerAfter"]["data"]["status"] == "disconnected"
        and record["isolation"]["restored"]
    )
    lifecycle = {
        "normalStop": success,
        "coreExited": not record["hostResourcesAfter"]["processes"],
        "allOwnersJoined": not record["hostResourcesAfter"]["providerProcesses"]
        and not record["hostResourcesAfter"]["controllerOwners"],
        "noForcedKill": success,
        "noAbnormalExit": success and record["generatorExitCode"] == 0,
    }
    memory, cpu = _measurements(before, after)
    native = (
        driver["tunnelInterfaceIndex"] == tunnel
        and driver["physicalInterfaceIndex"] == physical
        and driver["runID"] == manifest["runID"]
        and driver["windowID"] == manifest["windowID"]
    )
    record["environment"] = {
        "platform": "Windows",
        "architecture": "x86_64",
        "hostIdentity": digest(platform.node()),
        "queueIdentity": {"mtu": 1400, "client": "WinRT"},
        "environmentIdentity": digest(
            {"os": platform.version(), "adapter": args.egress_adapter_id}
        ),
    }
    record["driver"] = driver | {"deviceLifecycle": lifecycle}
    record["windowsUwp"] = {
        "lifecycle": lifecycle,
        "memory": memory,
        "cpuReference": cpu,
        "identity": {
            "providerPID": record["sessionAtStart"]["provider"]["pid"],
            "sessionHostPID": record["sessionAtStart"]["sessionHost"]["pid"],
            "nativeTunVerified": native,
            "vpnSessionContinuous": record["sessionAtStart"] == record["sessionAtEnd"],
            "nativeExecutionVerified": native
            and driver["executionOK"]
            and record["generatorExitCode"] == 0,
        },
    }
