"""Run isolated macOS Packet Tunnel windows against owned Linux servers."""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import stat
import subprocess
import time
from contextlib import ExitStack, contextmanager, suppress
from itertools import groupby
from pathlib import Path

from . import mac_full_inputs, mac_full_runtime, macos_ne_proxy, ownership
from .containers import owned_network
from .inputs import redact, save, sha256, source_identity
from .mac_dns_relay import MacDNSRelay
from .mac_driver import MacDriverProcess, _json, verify_inputs
from .mac_full_campaign import _fatal_measurement_reasons, _main_measurement_complete
from .mac_full_collect import _origins as collect_origin_receipts
from .mac_full_peer import observe_macos_hop_ports, observe_peer_window
from .mac_full_plan import build_plan
from .mac_http_h2_source import h2_source
from .mac_native_hop import PATH_RECEIPT, verify_native_hop_business
from .mac_native_hop import PROFILES as HY2_HOP_WITNESS_PROFILES
from .macos_ne_host_build import (
    HY2_HOP_WITNESS_FEATURE,
    PROVIDER_ID,
    registered_provider,
)
from .macos_ne_isolation import NetworkIsolation, _route_lookup
from .paths import BENCHMARK_ROOT
from .port_budget import validate_profile_ports
from .pressure_catalog import catalogue
from .processes import OwnedProcess
from .server_vm import CONFIG_ENV, resolve_configuration

PROFILE_NAME = "Vole macOS NE Benchmark"
FIXTURE_CLIENT = "198.18.0.2"
FIXTURE_DNS = "198.18.0.1"
DARWIN_IP_BOUND_IF = 25
SERVER_ARTIFACTS = {"x86_64": ("linux-amd64", 62), "aarch64": ("linux-arm64", 183)}
HY2_HOP_MAX_ROWS = 4096
HY2_HOP_MAX_ROW_BYTES = 256


def _command(host, *args, timeout=45, input_data=None):
    result = subprocess.run(
        [str(host), *map(str, args)],
        stdin=subprocess.DEVNULL if input_data is None else None,
        input=input_data,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        detail = redact(result.stderr.decode(errors="replace").strip())[:512]
        raise RuntimeError(f"NE host {args[0]} failed: {detail}")
    response = json.loads(result.stdout)
    if not isinstance(response, dict):
        raise ValueError("NE host did not return an object")
    return response


def _build_record(record_path, core, *, generator):
    record = _json(record_path)
    source = source_identity(core)
    benchmark = source_identity(BENCHMARK_ROOT)
    compiled_core = record.get("source", {})
    if generator:
        # The separate generator uses only the Core lock and reviewed h2
        # source selection. Keep its actual build identity for Core A/B runs.
        same_core_inputs = (
            compiled_core.get("dirty") is False
            and source.get("lockfile_sha256") is not None
            and compiled_core.get("lockfile_sha256") == source["lockfile_sha256"]
            and record.get("h2Source") == h2_source(core)
        )
    else:
        same_core_inputs = compiled_core == source
    if (
        source.get("dirty") is not False
        or benchmark.get("dirty") is not False
        or not same_core_inputs
    ):
        raise ValueError("macOS build record requires the exact clean source trees")
    compiled = record.get("benchmarkSource", {})
    if compiled != benchmark:
        commit = compiled.get("commit", "")
        files = (
            (
                "fixtures/native_load_generator",
                "fixtures/mac_http",
                "fixtures/mac_full_reference/src/udp_io.rs",
                "src/container_benchmark/native_load_generator_build.py",
                "src/container_benchmark/mac_full_linux_reference.py",
                "src/container_benchmark/mac_http_h2_source.py",
            )
            if generator
            else ("fixtures/macos_ne", "src/container_benchmark/macos_ne_host_build.py")
        )
        if (
            compiled.get("dirty") is not False
            or compiled.get("path") != benchmark["path"]
            or not re.fullmatch(r"[0-9a-f]{40}", commit)
            or subprocess.run(
                [
                    "git",
                    "diff",
                    "--quiet",
                    "--no-ext-diff",
                    commit,
                    "HEAD",
                    "--",
                    *files,
                ],
                cwd=BENCHMARK_ROOT,
                timeout=15,
                check=False,
            ).returncode
            != 0
        ):
            raise ValueError("macOS fixture sources changed since its recorded build")
    binary = Path(record["binaryPath"]).resolve(strict=True)
    if sha256(binary) != record.get("binarySHA256"):
        raise ValueError("macOS executable differs from its build record")
    if generator and (
        record.get("profile") != "release"
        or record.get("builderJoinedBeforeLoad") is not True
    ):
        raise ValueError("formal Mac windows require the joined Release generator")
    if not generator and (
        record.get("unsigned") is not False
        or record.get("kind") != "macos-ne-test-app"
        or record.get("joined") is not True
        or record.get("httpDiagnostics") is not False
        or record.get("diagnosticSymbols") is not False
    ):
        raise ValueError("formal Mac windows require the joined Release NE build")
    return record, binary


def _origins(config):
    network = config["direct"]
    if network.get("kind") != "bind":
        raise ValueError("macOS DIRECT requires two VM origin bindings")
    rows = network["bind"]
    return {key: row["ipv4"] for key, row in zip(("hit", "miss"), rows, strict=True)}


def _server_artifacts(origin, peers, machine):
    origin = origin.resolve(strict=True)
    if not machine:
        return origin, peers
    platform, elf_machine = SERVER_ARTIFACTS[machine]
    if origin.is_dir():
        origin = (origin / platform / "mac-full-origin").resolve(strict=True)
    if peers is not None and (peers / platform).is_dir():
        peers = peers / platform
    receipts = {
        name + "-build.json" for name in macos_ne_proxy.NATIVE_EXECUTABLES.values()
    }
    for binary in (origin, *(peers.iterdir() if peers is not None else ())):
        if not binary.is_file():
            raise ValueError(f"{binary.name} is not a server executable or receipt")
        if binary != origin and binary.name in receipts:
            if binary.is_symlink() or not 0 < binary.stat().st_size <= 128 * 1024:
                raise ValueError(f"{binary.name} is not a bounded peer receipt")
            continue
        with binary.open("rb") as stream:
            header = stream.read(64)
        if (
            len(header) != 64
            or header[:7] != b"\x7fELF\x02\x01\x01"
            or int.from_bytes(header[16:18], "little") not in (2, 3)
            or int.from_bytes(header[18:20], "little") != elf_machine
        ):
            raise ValueError(f"{binary.name} must be a {platform} ELF executable")
    return origin, peers


def _warm_origin_control_paths(manifest, physical, sources):
    # Resolve both interface-scoped LAN neighbors before the NE captures the
    # same origin IPs. Darwin can otherwise select the gateway for a cold alias.
    interface_index = socket.if_nametoindex(physical)
    for origin in manifest["origins"]:
        address, port = origin["controlAddress"].rsplit(":", 1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.setsockopt(
                socket.IPPROTO_IP, DARWIN_IP_BOUND_IF, interface_index
            )
            connection.settimeout(3)
            connection.bind((sources[origin["cnBranch"]], 0))
            connection.connect((address, int(port)))


@contextmanager
def _origin_clock_forwards(root, manifest, vm_config, record):
    """Forward owned origin control endpoints over the verified SSH path."""
    origins = {row["cnBranch"]: row for row in manifest["origins"]}
    if set(origins) != {"hit", "miss"} or len(manifest["origins"]) != 2:
        raise ValueError("clock forwarding requires two owned origins")
    argv = [
        "ssh",
        "-T",
        "-N",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlPath=none",
        "-o",
        f"HostName={vm_config['management']['ipv4']}",
    ]
    loopbacks = {}
    with ExitStack() as reservations:
        for branch in ("hit", "miss"):
            address, port = origins[branch]["controlAddress"].rsplit(":", 1)
            if (
                address != manifest["businessOriginIPv4"][branch]
                or not 0 < int(port) <= 65535
            ):
                raise ValueError("clock forward does not match the owned origin")
            reservation = reservations.enter_context(
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            )
            reservation.bind(("127.0.0.1", 0))
            listen_at = f"127.0.0.1:{reservation.getsockname()[1]}"
            loopbacks[branch] = listen_at
            argv.extend(("-L", f"{listen_at}:{address}:{port}"))
    argv.append(vm_config["ssh"])
    record["path"] = (
        "vm-shared-lan-ssh" if vm_config.get("sharedInterface") else "vm-host-only-ssh"
    )
    with OwnedProcess(argv, root / "clock-forward.log", record) as owner:
        deadline = time.monotonic() + 8
        for branch, endpoint in loopbacks.items():
            while time.monotonic() < deadline:
                owner.ensure_alive()
                connection = http.client.HTTPConnection(endpoint, timeout=0.5)
                try:
                    connection.request(
                        "GET",
                        "/v1/clock",
                        headers={
                            "Authorization": "Bearer "
                            + origins[branch]["controlToken"],
                            "Connection": "close",
                        },
                    )
                    response = connection.getresponse()
                    if (
                        response.status != 200
                        or json.loads(response.read(4097)).get("run_id")
                        != manifest["runID"]
                    ):
                        raise ValueError(
                            "clock forward did not reach the expected origin"
                        )
                    break
                except OSError:
                    time.sleep(0.05)
                finally:
                    connection.close()
            else:
                raise TimeoutError("owned VM origin clock forward did not become ready")
        record["ready"] = True
        yield tuple(loopbacks.values())


def _execute_generator(
    root,
    binary,
    manifest,
    host,
    interface,
    physical,
    guard,
    baseline,
    record,
    clock_boundaries=(),
    shaper=None,
):
    addresses = tuple(manifest["businessOriginIPv4"].values())
    argv = [
        str(binary),
        str(root / "inputs/manifest.json"),
        str(root / "inputs/driver-result.json"),
        interface,
        physical,
        *addresses,
        FIXTURE_DNS,
        "--",
        *addresses,
    ]
    if clock_boundaries:
        shared_control = (
            record.get("clockControl", {}).get("path") == "vm-shared-lan-ssh"
        )
        flag = "--origin-controls" if shared_control else "--clock-boundaries"
        argv.extend((flag, *clock_boundaries))
    active_seconds = manifest.get("seconds", 60)
    deadline = time.monotonic() + 90 + active_seconds
    barrier_path = Path(manifest["measurementBarrierFile"])
    barrier = None
    phases = [("active", 0)]
    if weak := manifest.get("weakNetwork"):
        phases.extend(
            [
                ("weak", weak["cleanSeconds"]),
                ("recovery", weak["cleanSeconds"] + weak["weakSeconds"]),
            ]
        )
    phases.append(("drain", active_seconds))
    with MacDriverProcess(
        argv, root / "generator.log", record["driverProcess"]
    ) as owner:
        record["driverProcess"]["processID"] = owner.process.pid
        while owner.process.poll() is None:
            if time.monotonic() >= deadline:
                raise TimeoutError("owned macOS generator exceeded its deadline")
            record["isolation"]["during"] = guard.check_active(baseline, interface)
            record["isolation"]["checks"] += 1
            if barrier is None and barrier_path.is_file():
                barrier = _json(barrier_path, limit=4096)
                if (
                    barrier.get("runID") != manifest["runID"]
                    or barrier.get("windowID") != manifest["windowID"]
                ):
                    raise ValueError("generator measurement barrier changed identity")
                if shaper is not None:
                    shaper.schedule(barrier)
            if shaper is not None:
                shaper.check()
            if barrier is not None and phases:
                phase, offset = phases[0]
                if time.time_ns() >= barrier["activeStartUnixNS"] + offset * 10**9:
                    _command(host, "phase", phase, timeout=8)
                    phases.pop(0)
            with suppress(subprocess.TimeoutExpired):
                owner.process.wait(timeout=0.25 if weak else 1)
    result = _json(root / "inputs/driver-result.json", limit=8 * 1024**2)
    record["driver"] = result
    if owner.overflow.is_set() or record["driverProcess"].get("exit_code") != 0:
        raise RuntimeError("owned macOS generator did not finish normally")
    if (
        result.get("packetPath") != "macos-ne-utun"
        or result.get("runID") != manifest["runID"]
        or result.get("windowID") != manifest["windowID"]
        or result.get("tunnelInterface") != interface
        or result.get("physicalInterface") != physical
        or result.get("fixtureClientIPv4") != FIXTURE_CLIENT
        or result.get("nativeIO", {}).get("joined") is not True
    ):
        raise ValueError("generator receipt does not identify joined scoped sockets")
    return result


def _provider_inputs(
    host, root, manifest, physical, proxy=None, *, hy2_hop_witness=False
):
    encoded = {}
    for name, field in (("geoip.dat", "geoIPBase64"), ("geosite.dat", "geoSiteBase64")):
        source = root / "inputs/geodata" / name
        if not 0 < source.stat().st_size <= 64 * 1024**2:
            raise ValueError("frozen GeoData exceeds App Group staging bound")
        encoded[field] = base64.b64encode(source.read_bytes()).decode("ascii")
    spec = {
        "runID": manifest["runID"],
        "coreConfig": _json(manifest["coreConfigFile"]),
        "includedIPv4": [*manifest["businessOriginIPv4"].values(), FIXTURE_DNS],
        "physicalInterface": physical,
        "fixtureClientIPv4": FIXTURE_CLIENT,
        "fixtureDnsIPv4": FIXTURE_DNS,
    }
    if proxy is not None:
        spec.update(
            proxyEndpointIPv4=proxy["peerIPv4"],
            proxyEndpointPorts=proxy["peerPorts"],
        )
    if manifest.get("weakNetwork"):
        spec.update(weakNetwork=True, maxSessionSeconds=220)
    if hy2_hop_witness:
        if (
            proxy is None
            or manifest["profileID"] not in HY2_HOP_WITNESS_PROFILES
            or manifest.get("preflightOnly") is not False
            or manifest["mode"] not in ("js", "mixed")
            or manifest["acceptanceWindowID"]
            != manifest["profileID"] + "::" + manifest["mode"]
        ):
            raise ValueError(
                "Hysteria2 hop witness requires an exact formal hop window"
            )
        spec["hy2HopWitness"] = {
            "windowID": manifest["windowID"],
            "acceptanceWindowID": manifest["acceptanceWindowID"],
        }
    receipt = _command(host, "stage", input_data=json.dumps(spec | encoded).encode())
    window = Path(receipt["windowPath"])
    launch, final = Path(receipt["launchFile"]), Path(receipt["receiptFile"])
    if (
        not window.is_absolute()
        or window.parent.name != "VoleMacNEBenchmark"
        or not window.name.startswith(manifest["runID"] + "-")
        or launch != window / "launch.json"
        or final != window / "receipt.json"
    ):
        raise ValueError("App Group staging returned a different benchmark owner")
    return window, launch, final


def _export_hy2_hop_witness(root, manifest, proxy, final, epoch):
    if epoch is None:
        raise ValueError(
            "Hysteria2 hop witness requires the admitted provider identity"
        )
    extension = final["networkExtension"]
    lifecycle = final["coreLifecycle"]
    provider = dict(
        zip(
            ("pid", "processStartSeconds", "processStartMicroseconds"),
            epoch,
            strict=True,
        )
    )
    if (
        any(extension.get(key) != value for key, value in provider.items())
        or extension.get("joined") is not True
        or extension.get("disconnected") is not True
        or extension.get("freshWindow") is not True
        or extension.get("forcedTermination") is not False
        or extension.get("shutdown", {}).get("utunFlagsRestored") is not True
        or lifecycle.get("stopOK") is not True
        or lifecycle.get("destroyOK") is not True
    ):
        raise ValueError("Hysteria2 hop witness requires the joined window provider")
    expected = {
        "windowID": manifest["windowID"],
        "acceptanceWindowID": manifest["acceptanceWindowID"],
        "profileID": manifest["profileID"],
        "processingMode": manifest["mode"],
        "peerIPv4": proxy["peerIPv4"],
        "candidatePorts": proxy["peerPorts"],
    }
    witness = final.get("hy2HopWitness")
    if (
        not isinstance(witness, dict)
        or set(witness) != expected.keys() | {"receiptBase64"}
        or any(witness[key] != value for key, value in expected.items())
    ):
        raise ValueError("Hysteria2 hop witness does not match the owned run")
    encoded = witness["receiptBase64"]
    limit = HY2_HOP_MAX_ROWS * HY2_HOP_MAX_ROW_BYTES
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 4 * ((limit + 2) // 3):
        raise ValueError("Hysteria2 hop witness exceeds its transfer bound")
    data = base64.b64decode(encoded, validate=True)
    rows = data.splitlines(keepends=True)
    if (
        not 0 < len(data) <= limit
        or not 0 < len(rows) <= HY2_HOP_MAX_ROWS
        or any(
            not row.endswith(b"\n") or not 1 < len(row) <= HY2_HOP_MAX_ROW_BYTES
            for row in rows
        )
    ):
        raise ValueError("Invalid bounded Hysteria2 hop witness file")
    directory = os.open(
        root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    try:
        metadata = os.fstat(directory)
        if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise ValueError(
                "Hysteria2 hop witness export requires the private run root"
            )
        descriptor = os.open(
            PATH_RECEIPT,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
        try:
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        except BaseException:
            os.unlink(PATH_RECEIPT, dir_fd=directory)
            raise
    finally:
        os.close(directory)
    return expected | {
        "schemaVersion": 1,
        "runID": manifest["runID"],
        "clock": "CLOCK_MONOTONIC",
        "sourceFile": PATH_RECEIPT,
        "sha256": hashlib.sha256(data).hexdigest(),
        "observerJoined": True,
        "owned": True,
        "stopped": True,
        "provider": provider,
    }


def _wait_restored(guard, baseline, interface):
    # NE status reaches disconnected before Darwin finishes scoped route teardown.
    deadline = time.monotonic() + 15
    while True:
        try:
            return guard.check_restored(baseline, interface)
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def _run_tunnel(
    root,
    host,
    manifest,
    binary,
    physical,
    guard,
    baseline,
    record,
    epochs,
    proxy=None,
    clock_boundaries=(),
    *,
    hy2_hop_witness=False,
    shaper=None,
):
    window, launch_file, receipt_file = _provider_inputs(
        host, root, manifest, physical, proxy, hy2_hop_witness=hy2_hop_witness
    )
    record["providerScratch"] = str(window)
    interface = None
    epoch = None
    primary = None
    try:
        started = _command(host, "start", launch_file)
        interface = started["interfaceName"]
        if started.get("runID") != manifest["runID"]:
            raise ValueError("connected test NE run identity differs")
        if proxy is not None and (
            started.get("proxyEndpointIPv4") != proxy["peerIPv4"]
            or started.get("proxyEndpointPorts") != proxy["peerPorts"]
        ):
            raise ValueError("connected test NE did not attest the exact peer endpoint")
        epoch = tuple(
            started.get(key)
            for key in ("pid", "processStartSeconds", "processStartMicroseconds")
        )
        if (
            any(type(value) is not int for value in epoch)
            or epoch[0] <= 0
            or epoch[1] <= 0
            or not 0 <= epoch[2] < 1_000_000
            or epoch in epochs
            or started.get("freshWindow") is not True
        ):
            raise ValueError("test NE did not start a fresh provider process")
        epochs.add(epoch)
        record["isolation"]["during"] = guard.check_active(baseline, interface)
        record["isolation"]["checks"] += 1
        record["networkExecuted"] = True
        with mac_full_runtime.FullRouteObserver(manifest) as observer:
            record["routing"] = observer.record
            record["driver"] = _execute_generator(
                root,
                binary,
                manifest,
                host,
                interface,
                physical,
                guard,
                baseline,
                record,
                clock_boundaries,
                shaper,
            )
    except BaseException as error:
        primary = error
        raise
    finally:
        stop_error = None
        try:
            final = _command(host, "stop")
            if (
                final.get("receiptFile") != str(receipt_file)
                or final.get("runID") != manifest["runID"]
            ):
                raise ValueError("stopped test NE run identity differs")
            extension = final["networkExtension"]
            if epoch is not None and epoch != tuple(
                extension.get(key)
                for key in ("pid", "processStartSeconds", "processStartMicroseconds")
            ):
                raise ValueError("test NE process changed between start and stop")
            driver = record.get("driver") or {}
            driver.update(
                {
                    key: final[key]
                    for key in ("networkExtension", "tun", "coreLifecycle")
                }
            )
            record["driver"] = driver
            if hy2_hop_witness:
                try:
                    record["hy2HopClientWitness"] = _export_hy2_hop_witness(
                        root / "inputs", manifest, proxy, final, epoch
                    )
                except (OSError, ValueError, KeyError, TypeError) as error:
                    record["hy2HopClientWitness"] = {
                        "failureKind": type(error).__name__
                    }
        except (
            OSError,
            ValueError,
            RuntimeError,
            KeyError,
            subprocess.SubprocessError,
        ) as error:
            stop_error = error
            record["isolation"]["stopError"] = redact(str(error))[:256]
        try:
            record["isolation"]["after"] = _wait_restored(guard, baseline, interface)
            record["isolation"]["restored"] = True
            if stop_error is None:
                _command(host, "discard", launch_file)
                record.pop("providerScratch", None)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            record["isolation"]["restoreError"] = redact(str(error))[:256]
            if stop_error is None:
                stop_error = error
        if stop_error is not None:
            if primary is None:
                raise stop_error
            primary.add_note(f"test NE cleanup: {stop_error}")


def _http_premature_terminations(record):
    """Count incomplete protocol exchanges that terminated a Vole client flow."""
    client = (record.get("driver") or {}).get("client") or {}
    return sum(
        row["terminalErrorCount"]
        for row in client.get("httpFlows", ())
        if type(row.get("terminalErrorCount")) is int
        and row["terminalErrorCount"] > 0
        and (row.get("lastTerminalObservation") or {}).get("protocolComplete") is False
    )


def _container_guard(addresses, sources, peer, record):
    network = owned_network()
    subnet = ipaddress.IPv4Network(network["status"]["ipv4Subnet"])
    gateway = network["status"]["ipv4Gateway"]
    aliases = tuple(addresses.values())
    listeners = (peer["peerIPv4"],) if peer else ()
    endpoints = (*aliases, *listeners)
    interface = _route_lookup(aliases[0]).interface
    if (
        len(set(endpoints)) != len(endpoints)
        or gateway in endpoints
        or any(ipaddress.IPv4Address(address) not in subnet for address in endpoints)
        or set(sources.values()) != {gateway}
        or any(_route_lookup(address).interface != interface for address in endpoints)
    ):
        raise ValueError("Apple Container endpoints differ from the owned NAT bridge")
    record["serverTopology"] = {
        "backend": "apple-container",
        "network": network["id"],
        "interface": interface,
        "subnet": str(subnet),
        "originIPv4": addresses,
        "hostSourceIPv4": gateway,
        "peerIngressIPv4": listeners[0] if listeners else None,
    }
    return NetworkIsolation(
        captured_ipv4=(*aliases, FIXTURE_DNS),
        protected_ipv4=(gateway, *listeners),
        physical_scoped_ipv4=aliases,
        physical_interface=interface,
        container_bridge=True,
        local_ipv4=(FIXTURE_CLIENT,),
        profile_name=PROFILE_NAME,
        provider_bundle_id=PROVIDER_ID,
    )


def _weak_transport(root, manifest, origins, sources, peer):
    from .mac_weak_shaping import WeakNetem, WeakNetemTarget

    ports = manifest["originPorts"]
    excluded = (
        22,
        ports["control"],
        manifest["compound"]["dnsServerPort"],
        manifest["controllerPort"],
    )
    if peer is None:
        workload = manifest["fullWorkload"]
        destinations = workload["udpDestinationsPerAssociation"] or 0
        udp = range(manifest["udpBasePort"], manifest["udpBasePort"] + destinations)
        targets = [
            WeakNetemTarget(
                origin.branch,
                origin.guest,
                sources[origin.branch],
                origin.guest.ipv4,
                (ports["http1"], ports["tls_h1"], ports["tls_h2"]),
                udp,
                excluded_ports=excluded,
            )
            for origin in origins
        ]
    else:
        publication = peer["environment"]["containerPeerPorts"]
        endpoint = peer["peerIPv4"]
        client = mac_full_runtime.route_source(endpoint, peer["peerPorts"][0])
        targets = [
            WeakNetemTarget(
                "peer",
                peer["guest"],
                client,
                endpoint,
                publication["tcp"],
                publication["udp"],
                excluded_ports=excluded,
            )
        ]
    return WeakNetem(
        root, run_id=manifest["runID"], window_id=manifest["windowID"], targets=targets
    )


def run_window(
    root, args, profile, mode, *, preflight, group_id, ne_build, generator_build, guard
):
    root.mkdir(mode=0o700)
    platform_id = {
        "platform": platform.system(),
        "release": platform.release(),
        "architecture": platform.machine(),
    }
    record = {
        "schemaVersion": 1,
        "profileID": profile.name,
        "processingMode": mode,
        "preflightOnly": preflight,
        "networkExecuted": False,
        "executionStatus": "ERROR",
        "formalGatePassed": False,
        "candidatePorts": [],
        "origins": {},
        "peer": {"status": "NOT_APPLICABLE", "joined": True}
        if profile.name == "direct"
        else {},
        "driverProcess": {},
        "portPreflightBeforeResources": False,
        "inputVerification": {"before": False, "after": False},
        "isolation": {"checks": 0, "restored": False},
        "environment": platform_id
        | {
            "hostIdentity": mac_full_runtime.digest(platform.node()),
            "environmentIdentity": mac_full_runtime.digest(platform_id),
            "queueIdentity": {"mtu": 1500, "businessSockets": "interface-scoped"},
        },
        "build": {
            "verified": True,
            "diagnosticOnly": False,
            "recordSHA256": sha256(args.ne_build),
            "record": ne_build
            | {
                "h2Source": generator_build["h2Source"],
                "sharedSources": generator_build["sharedSources"],
                "fixtureSources": {
                    "src/" + name: digest
                    for name, digest in generator_build["sharedSources"].items()
                },
            },
        },
    }
    prepared = manifest = None
    weak_kernel = getattr(args, "weak_kernel", None)
    hy2_hop_witness = getattr(args, "hy2_hop_witness", False) and not preflight
    try:
        record["candidatePorts"] = list(validate_profile_ports(profile))
        record["portPreflightBeforeResources"] = True
        container_image = getattr(args, "apple_container_image", None)
        peer_executables = (
            macos_ne_proxy.required_executables(
                profile,
                args.peer_artifact_inventory,
                apple_container=container_image is not None,
            )
            if profile.name != "direct"
            else None
        )
        physical_interface = args.physical_interface
        if guard is not None:
            baseline = guard.preflight()
            record["isolation"]["before"] = baseline.receipt
        with ExitStack() as stack:
            origins = [
                stack.enter_context(
                    mac_full_runtime.Origin(
                        root,
                        container_image,
                        branch,
                        args.origin_record,
                        **({"apple_container": True} if container_image else {}),
                        **({"kernel_manifest": weak_kernel} if weak_kernel else {}),
                    )
                )
                for branch in ("hit", "miss")
            ]
            addresses = {origin.branch: origin.guest.ipv4 for origin in origins}
            if container_image is None and addresses != args.addresses:
                raise ValueError("VM bindings changed before entering the test NE")
            record["origins"] = {origin.branch: origin.record for origin in origins}
            sources = {
                branch: mac_full_runtime.route_source(address, 28201)
                for branch, address in addresses.items()
            }
            peer = None
            if profile.name != "direct":
                peer = stack.enter_context(
                    macos_ne_proxy.serving(
                        root,
                        profile,
                        tuple(origin.guest for origin in origins),
                        vm_config=None if container_image else args.vm_network,
                        container_image=container_image,
                        peer_artifacts=args.peer_artifacts,
                        peer_artifact_inventory=args.peer_artifact_inventory,
                        peer_executables=peer_executables,
                        assets=args.assets,
                        core_files_root=root / "peer-core-files",
                        record=record["peer"],
                        **({"kernel_manifest": weak_kernel} if weak_kernel else {}),
                    )
                )
                if record["peer"]["candidatePorts"] != record["candidatePorts"]:
                    raise ValueError("live peer port scope differs from preflight")
                record["proxyOriginSourceIPv4"] = peer["originSources"]
            if container_image:
                guard = _container_guard(addresses, sources, peer, record)
                physical_interface = guard.interface
                guard.preflight()
            with MacDNSRelay(
                root / "dns-relay",
                sources["hit"],
                addresses["hit"],
                24004,
                backend_interface=physical_interface,
            ) as relay:
                record["dnsRelay"] = relay.record
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as controller:
                    controller.bind(("127.0.0.1", 0))
                    controller_port = controller.getsockname()[1]
                prepared = mac_full_inputs.prepare(
                    root / "inputs",
                    args.source,
                    profile,
                    mode,
                    assets=args.assets,
                    revision=args.revision,
                    origin_ipv4=addresses,
                    expected_origin_source_ipv4=peer["originSources"]
                    if peer
                    else sources,
                    proxy_node=peer["node"] if peer else None,
                    proxy_endpoint_ipv4=peer["peerIPv4"] if peer else None,
                    dns_upstream=relay.address,
                    dns_socket_priority=6,
                    controller_port=controller_port,
                    preflight_only=preflight,
                    group_id=group_id,
                    native_hop_ack_witness=hy2_hop_witness,
                    weak_network=weak_kernel is not None,
                )
                record["preparation"] = prepared
                manifest = _json(root / "inputs/manifest.json")
                for origin in origins:
                    origin.start(prepared, manifest)
                    origin.observe("before")
                clock_boundaries = ()
                managed = "management" in args.vm_network
                if container_image or managed:
                    _warm_origin_control_paths(manifest, physical_interface, sources)
                if managed and (
                    not preflight or args.vm_network.get("sharedInterface")
                ):
                    clock_boundaries = stack.enter_context(
                        _origin_clock_forwards(
                            root,
                            manifest,
                            args.vm_network,
                            record.setdefault("clockControl", {}),
                        )
                    )
                relay.start(manifest["runID"], manifest["compound"]["dnsNonce"])
                verify_inputs(root / "inputs", prepared)
                record["inputVerification"]["before"] = True
                observed = observe_peer_window(peer, manifest, "before")
                if observed["verified"] is not True:
                    raise ValueError("proxy peer identity failed before the window")
                if hy2_hop_witness:
                    observe_macos_hop_ports(peer, profile, observed)
                shaper = None
                if weak_kernel is not None:
                    shaper = stack.enter_context(
                        _weak_transport(root, manifest, origins, sources, peer)
                    )
                    record["weakNetem"] = shaper.record
                baseline = guard.preflight()
                record["isolation"]["before"] = baseline.receipt
                try:
                    _run_tunnel(
                        root,
                        args.host,
                        manifest,
                        args.generator,
                        physical_interface,
                        guard,
                        baseline,
                        record,
                        args.provider_epochs,
                        peer,
                        clock_boundaries,
                        hy2_hop_witness=hy2_hop_witness,
                        shaper=shaper,
                    )
                finally:
                    observed = observe_peer_window(peer, manifest, "after")
                    if hy2_hop_witness:
                        observe_macos_hop_ports(peer, profile, observed)
            for origin in origins:
                origin.observe("after")
            if not preflight and args.reference_build is not None:
                verify_inputs(root / "inputs", prepared)
                record["inputVerification"]["after"] = True
                mac_full_runtime.attach_observations(
                    record, manifest, actual_sends=True
                )
                if _http_premature_terminations(record):
                    record["referenceStatus"] = "NOT_RUN_HTTP_PREMATURE_TERMINATION"
                else:
                    mac_full_runtime._maybe_reference(
                        root,
                        args.reference_image,
                        manifest,
                        prepared,
                        record,
                        peer,
                        args.reference_build,
                        ne_build["binarySHA256"],
                        origins=tuple(origin.guest for origin in origins),
                    )
        verify_inputs(root / "inputs", prepared)
        record["inputVerification"]["after"] = True
        record["executionStatus"] = "DIAGNOSTIC" if preflight else "MEASURED"
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        record["errorKind"] = type(error).__name__
        record["errorMessage"] = redact(str(error))[:512]
    finally:
        try:
            if manifest is not None and record.get("driver"):
                mac_full_runtime.attach_observations(
                    record, manifest, actual_sends=True
                )
                if hy2_hop_witness:
                    client = record["driver"].get("client") or {}
                    receipts, receipt_identity = collect_origin_receipts(
                        client, manifest
                    )
                    record["peer"]["hopBusiness"] = verify_native_hop_business(
                        root / "inputs",
                        record,
                        manifest,
                        prepared["acceptanceManifest"],
                        receipts,
                        receipt_identity,
                    )
                    client.pop("nativeHopAckWitness", None)
                if preflight and profile.name != "direct":
                    diagnostic = record["diagnosticCheck"]
                    diagnostic["checks"]["proxyPeerIdentityAndLifecycle"] = (
                        record["peer"].get("identityVerified") is True
                        and record["peer"].get("status") == "PASS"
                        and record["isolation"]["restored"] is True
                    )
                mac_full_runtime.finalize_window(
                    root, manifest, prepared, record, ne_build["binarySHA256"]
                )
        finally:
            save(root / "run-report.json", record)
    return record


def _window_ids(value):
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) for item in value)
    ):
        raise ValueError(
            "--window-selection requires a nonempty JSON array of window IDs"
        )
    identifiers = set(value)
    if len(identifiers) != len(value):
        raise ValueError("--window-selection contains duplicate window IDs")
    return identifiers


def _planned_proxy_queue(
    modes,
    execution_round,
    *,
    preflight_only,
    start_at=None,
    window_ids=None,
    weak_network=False,
):
    plan = build_plan(weak_network=weak_network)
    if execution_round is not None and not 1 <= execution_round <= len(plan["rounds"]):
        raise ValueError(f"--round must be between 1 and {len(plan['rounds'])}")
    selected = [
        (row["profileID"], row["processingMode"], row["groupID"], row["executionRound"])
        for row in plan["windows"]
        if (weak_network or row["profileID"] != "direct")
        and row["processingMode"] in modes
        and (execution_round is None or row["executionRound"] == execution_round)
    ]
    if window_ids is not None:
        available = {f"{profile}::{mode}" for profile, mode, _, _ in selected}
        if unknown := window_ids - available:
            raise ValueError(
                "--window-selection includes windows outside the selected plan: "
                + ", ".join(sorted(unknown))
            )
        selected = [row for row in selected if f"{row[0]}::{row[1]}" in window_ids]
    skipped = []
    if start_at is not None:
        for index, (profile, mode, _, _) in enumerate(selected):
            identifier = f"{profile}::{mode}"
            if identifier == start_at:
                selected = selected[index:]
                break
            skipped.append(identifier)
        else:
            raise ValueError(
                "--start-at requires a window in the selected rounds and modes"
            )
    queue = []
    for _, grouped in groupby(selected, key=lambda row: row[2]):
        windows = list(grouped)
        if not weak_network:
            queue.append((True, *windows[0]))
        if not preflight_only:
            queue.extend((False, *row) for row in windows)
    return queue, skipped


def _resume_passes(rows, queue):
    coordinates = {
        (preflight, profile + "::" + mode): (group, execution_round)
        for preflight, profile, mode, group, execution_round in queue
    }
    retained, seen = [], set()
    for row in rows:
        key = (row["preflight"], row["windowID"])
        if key in seen or coordinates.get(key) != (
            row["groupID"],
            row["executionRound"],
        ):
            raise ValueError("resume summary differs from the exact saved queue")
        seen.add(key)
        preflight_passed = (row.get("diagnosticCheck") or {}).get("passed") is True
        formal_passed = (
            row.get("measurementComplete") is True
            and row.get("formalGatePassed") is True
        )
        if row.get("isolationRestored") is True and (
            preflight_passed if row["preflight"] else formal_passed
        ):
            retained.append(row)
    return retained


def _window_summary(result, coordinate, label, *, weak_network=False):
    preflight, profile, mode, group, execution_round = coordinate
    assessment = result.get("acceptance", {})
    gates = assessment.get("gates", {})
    terminal_errors = (
        _http_premature_terminations(result)
        if not preflight and result["executionStatus"] == "MEASURED"
        else 0
    )
    return {
        "window": label,
        "windowID": profile + "::" + mode,
        "groupID": group,
        "executionRound": execution_round,
        "preflight": preflight,
        "executionStatus": result["executionStatus"],
        "formalGatePassed": result["formalGatePassed"],
        "measurementComplete": assessment.get("measurementComplete") is True
        if weak_network
        else _main_measurement_complete(result, assessment),
        "acceptanceStatus": assessment.get("status"),
        "diagnosticCheck": result.get("diagnosticCheck"),
        "metrics": assessment.get("metrics"),
        "httpPrematureTerminations": terminal_errors,
        "gates": {name: gate["status"] for name, gate in gates.items()},
        "peakPhysFootprintBytes": gates.get("memory", {}).get("peakBytes"),
        "referenceStatus": result.get("referenceStatus"),
        "proxyOriginSourceIPv4": result.get("proxyOriginSourceIPv4"),
        "isolationRestored": result["isolation"]["restored"],
        "error": result.get("errorMessage"),
        "invalidExecutionReasons": []
        if preflight or weak_network
        else _fatal_measurement_reasons(result, assessment),
    }


def _invalid_window(summary):
    return (
        not summary["isolationRestored"]
        or bool(summary["error"])
        or bool(summary["invalidExecutionReasons"])
        or (
            (summary["diagnosticCheck"] or {}).get("passed") is not True
            if summary["preflight"]
            else not summary["measurementComplete"]
        )
    )


def _run_queue(root, queue, summaries, execute, *, weak_conclusions=None):
    weak_network = weak_conclusions is not None
    completed = {(row["preflight"], row["windowID"]) for row in summaries}
    current_round = None
    for coordinate in queue:
        preflight, profile, mode, _, execution_round = coordinate
        if (
            weak_network
            and profile != "direct"
            and any(
                row["windowID"].startswith("direct::") and not row["formalGatePassed"]
                for row in summaries
            )
        ):
            return 1
        if (
            current_round is not None
            and execution_round != current_round
            and any(
                row["executionRound"] == current_round
                and not row["preflight"]
                and not row["formalGatePassed"]
                for row in summaries
            )
        ):
            return 1
        current_round = execution_round
        if (preflight, profile + "::" + mode) in completed:
            continue

        label = ("preflight-" if preflight else "formal-") + mode
        if profile != "direct":
            label = profile + "-" + label
        first_attempt = None
        for attempt_label in (label, label + "-http-retry"):
            result = execute(root / attempt_label, coordinate)
            summary = _window_summary(
                result, coordinate, attempt_label, weak_network=weak_network
            )
            invalid = _invalid_window(summary)
            if first_attempt is None:
                summaries.append(summary)
            else:
                summary["httpRetry"] = {
                    "firstAttempt": first_attempt,
                    "repeated": None
                    if invalid
                    else summary["httpPrematureTerminations"] > 0,
                }
                summaries[-1] = summary
            save(root / "summary.json", summaries)
            if weak_network:
                window = root / attempt_label
                public = window / "public-report.json"
                if public.is_file():
                    save(
                        weak_conclusions / (label + ".json"),
                        _json(public, limit=8 * 1024**2),
                    )
                save(weak_conclusions / "summary.json", summaries)
                if summary["formalGatePassed"]:
                    shutil.rmtree(window)
            print(json.dumps(summary), flush=True)
            if invalid or (summary.get("httpRetry") or {}).get("repeated") is True:
                return 1
            if (
                weak_network
                or first_attempt is not None
                or not summary["httpPrematureTerminations"]
            ):
                break
            first_attempt = summary
    return (
        0
        if all(row["formalGatePassed"] for row in summaries if not row["preflight"])
        else 1
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in (
        "source",
        "root",
        "host",
        "ne-build",
        "generator-build",
        "origin",
        "assets",
    ):
        parser.add_argument("--" + arg, required=True, type=Path)
    server = parser.add_mutually_exclusive_group(required=True)
    server.add_argument("--vm-config", type=Path)
    server.add_argument("--apple-container-image")
    parser.add_argument("--revision", required=True)
    parser.add_argument("--management-config", type=Path)
    parser.add_argument("--physical-interface")
    parser.add_argument("--mode", choices=("js", "mixed"))
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--hy2-hop-witness", action="store_true")
    parser.add_argument(
        "--weak-kernel",
        type=Path,
        help="select the Apple Container kernel for the macOS weak-network memory run",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--profile", default="direct")
    selection.add_argument("--first-round", action="store_true")
    selection.add_argument("--round", dest="execution_round", type=int)
    selection.add_argument("--all-rounds", action="store_true")
    window_selection = parser.add_mutually_exclusive_group()
    window_selection.add_argument("--start-at", metavar="PROFILE::MODE")
    window_selection.add_argument("--window-selection", type=Path, metavar="PATH")
    parser.add_argument("--resume-from", type=Path)
    parser.add_argument("--peer-artifacts", type=Path)
    parser.add_argument("--reference-build", type=Path)
    parser.add_argument("--reference-image")
    args = parser.parse_args(argv)
    weak_network = args.weak_kernel is not None
    if weak_network:
        if (
            not args.apple_container_image
            or args.preflight_only
            or args.hy2_hop_witness
            or args.reference_build
            or args.reference_image
        ):
            parser.error("weak memory runs require formal windows with Apple Container")
        args.weak_kernel = args.weak_kernel.resolve(strict=True)
    batch = args.first_round or args.execution_round is not None or args.all_rounds
    if args.resume_from is not None and not batch:
        parser.error("--resume-from requires --first-round, --round, or --all-rounds")
    if (args.start_at is not None or args.window_selection is not None) and not batch:
        parser.error("--start-at and --window-selection require a batch selection")
    profiles = catalogue()
    modes = (args.mode,) if args.mode else ("js", "mixed")
    skipped_prefix = []
    if batch:
        try:
            queue, skipped_prefix = _planned_proxy_queue(
                modes,
                1 if args.first_round else args.execution_round,
                preflight_only=args.preflight_only,
                start_at=args.start_at,
                window_ids=_window_ids(_json(args.window_selection))
                if args.window_selection is not None
                else None,
                weak_network=weak_network,
            )
        except ValueError as error:
            parser.error(str(error))
    else:
        if args.profile not in profiles:
            parser.error("unknown pressure profile")
        formal = [(args.profile, mode, None, None) for mode in modes]
        queue = [] if weak_network else [(True, *row) for row in formal]
        if not args.preflight_only:
            queue.extend((False, *row) for row in formal)
    if args.hy2_hop_witness and (
        not args.apple_container_image
        or not any(not row[0] for row in queue)
        or any(row[1] not in HY2_HOP_WITNESS_PROFILES for row in queue)
    ):
        parser.error(
            "--hy2-hop-witness requires formal Apple Container HY2 hop windows"
        )
    proxy = any(row[1] != "direct" for row in queue)
    if proxy and args.peer_artifacts is None:
        parser.error("proxy pressure requires the frozen official --peer-artifacts")
    if bool(args.reference_build) != bool(args.reference_image):
        parser.error(
            "a Linux reference requires both --reference-build and --reference-image"
        )
    if args.reference_build is not None:
        args.reference_build = _json(args.reference_build)
    if args.apple_container_image:
        if (
            platform.system() != "Darwin"
            or platform.machine() != "arm64"
            or not re.fullmatch(
                r"localhost/vole-benchmark/ubuntu:[0-9a-f]{64}",
                args.apple_container_image,
            )
        ):
            parser.error(
                "--apple-container-image requires a prepared ARM64 Apple image"
            )
        if args.management_config or args.physical_interface:
            parser.error("Apple Container discovers its bridge and uses local control")
    root = mac_full_runtime._run_root(args.root)
    args.host = args.host.resolve(strict=True)
    args.vm_network = resolve_configuration(args.vm_config) if args.vm_config else {}
    origin, args.peer_artifacts = _server_artifacts(
        args.origin,
        args.peer_artifacts if proxy else None,
        "aarch64"
        if args.apple_container_image
        else args.vm_network.get("serverMachine"),
    )
    args.origin_record = {"binaryPath": str(origin), "binarySHA256": sha256(origin)}
    args.peer_artifact_inventory = (
        macos_ne_proxy.artifact_inventory(args.peer_artifacts) if proxy else {}
    )
    args.addresses = _origins(args.vm_network) if args.vm_config else {}
    if args.apple_container_image:
        protected = dedicated_management = management_addresses = ()
    elif "management" in args.vm_network:
        if args.management_config is not None:
            parser.error("the VM config already defines the management interface")
        management_addresses = (args.vm_network["management"]["ipv4"],)
        protected = (args.vm_network["data"]["ipv4"],)
        dedicated_management = (
            () if args.vm_network.get("sharedInterface") else management_addresses
        )
    else:
        if args.management_config is None:
            parser.error("the VM config requires a separate --management-config")
        management_addresses = tuple(
            _origins(resolve_configuration(args.management_config)).values()
        )
        dedicated_management = ()
        protected = management_addresses
    aliases = tuple(args.addresses.values())
    reserved = (*protected, *dedicated_management)
    if args.vm_config and (len(set(aliases)) != 2 or set(aliases) & set(reserved)):
        raise ValueError("business origin aliases must differ from the VM DHCP leases")
    if proxy and args.vm_config:
        peer_ipv4 = macos_ne_proxy.peer_ipv4(args.vm_network)
        if peer_ipv4 in (*reserved, *aliases):
            raise ValueError("the peer listener needs its own physical route")
        protected = (*protected, peer_ipv4)
    if args.vm_config and args.physical_interface is None:
        args.physical_interface = _route_lookup(aliases[0]).interface
    ne_build, extension = _build_record(args.ne_build, args.source, generator=False)
    if args.hy2_hop_witness != (
        ne_build.get("hy2HopWitnessFeature") == HY2_HOP_WITNESS_FEATURE
    ):
        raise ValueError("the signed NE build and requested HY2 hop witness differ")
    if (
        Path(ne_build["hostPath"]) != args.host
        or sha256(args.host) != ne_build["hostSHA256"]
    ):
        raise ValueError("controller host differs from the signed benchmark build")
    generator_build, args.generator = _build_record(
        args.generator_build, args.source, generator=True
    )
    source = source_identity(args.source)
    benchmark = source_identity(BENCHMARK_ROOT)
    selection_record = {
        "source": source,
        "benchmark": benchmark,
        "neSHA256": ne_build["binarySHA256"],
        "generatorSHA256": generator_build["binarySHA256"],
        "originSHA256": args.origin_record["binarySHA256"],
        "vm": args.vm_network,
        **(
            {"appleContainerImage": args.apple_container_image}
            if args.apple_container_image
            else {}
        ),
        "managementIPv4": list(management_addresses),
        "physicalInterface": args.physical_interface,
        "geoRevision": args.revision,
        "geoSHA256": [
            sha256(args.assets / name) for name in ("geoip.dat", "geosite.dat")
        ],
        "peerArtifactsSHA256": args.peer_artifact_inventory,
        "referenceSHA256": (args.reference_build or {}).get("binarySHA256"),
        "referenceImage": args.reference_image,
        **(
            {"weakKernelManifestSHA256": sha256(args.weak_kernel)}
            if weak_network
            else {}
        ),
        **(
            {"hy2HopWitnessFeature": HY2_HOP_WITNESS_FEATURE}
            if args.hy2_hop_witness
            else {}
        ),
        "excluded": ["direct::js", "direct::mixed"]
        if batch and not weak_network
        else [],
        "startAt": args.start_at,
        "skippedPrefix": skipped_prefix,
        "windows": [
            {
                "preflight": preflight,
                "profileID": profile,
                "processingMode": mode,
                "groupID": group,
                "executionRound": execution_round,
            }
            for preflight, profile, mode, group, execution_round in queue
        ],
    }
    app = args.host.parents[2]
    if app.parent != Path("/Applications") or not extension.is_relative_to(app):
        raise ValueError(
            "test host and verified provider must be the installed App bundle"
        )
    subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", "--deep", str(app)], check=True
    )
    guard = None
    if args.vm_config:
        guard = NetworkIsolation(
            captured_ipv4=(*aliases, FIXTURE_DNS),
            protected_ipv4=protected,
            management_ipv4=dedicated_management,
            physical_scoped_ipv4=aliases,
            physical_interface=args.physical_interface,
            local_ipv4=(FIXTURE_CLIENT,),
            profile_name=PROFILE_NAME,
            provider_bundle_id=PROVIDER_ID,
        )
    args.provider_epochs = set()
    root.parent.mkdir(parents=True, exist_ok=True)
    with (BENCHMARK_ROOT / ".work/.macos-ne-direct.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if guard is not None:
            guard.preflight()
        registered_provider(extension.parents[2])
        root.mkdir(mode=0o700)
        (root / ".owned-session").write_text(str(os.getpid()))
        ownership.initialize(root)
        os.environ.update(
            {
                "BENCHMARK_SESSION_ACTIVE": "1",
                "BENCHMARK_WORK_DIR": str(root),
                "BENCHMARK_CACHE_FREEZE": "1",
            }
        )
        if args.vm_config:
            os.environ[CONFIG_ENV] = str(args.vm_config.resolve(strict=True))
        summaries = []
        if args.resume_from is not None:
            prior = args.resume_from.resolve(strict=True)
            if (
                prior == root
                or not prior.is_relative_to((BENCHMARK_ROOT / ".work").resolve())
                or _json(prior / "selection.json") != selection_record
            ):
                raise ValueError(
                    "resume requires the exact saved proxy queue and inputs"
                )
            summaries = _resume_passes(_json(prior / "summary.json"), queue)
        save(root / "selection.json", selection_record)
        save(root / "summary.json", summaries)

        def execute(path, coordinate):
            preflight, profile, mode, group, _ = coordinate
            if (
                source_identity(args.source) != source
                or source_identity(BENCHMARK_ROOT) != benchmark
            ):
                raise ValueError("the frozen benchmark source changed between windows")
            if (
                dedicated_management
                and resolve_configuration(args.vm_config) != args.vm_network
            ):
                raise ValueError("the VM DHCP bindings changed between windows")
            return run_window(
                path,
                args,
                profiles[profile],
                mode,
                preflight=preflight,
                group_id=group or 1,
                ne_build=ne_build,
                generator_build=generator_build,
                guard=guard,
            )

        weak_conclusions = None
        if weak_network:
            weak_conclusions = BENCHMARK_ROOT / "conclusions" / root.name
            weak_conclusions.mkdir(mode=0o700, parents=True, exist_ok=False)
        try:
            return _run_queue(
                root, queue, summaries, execute, weak_conclusions=weak_conclusions
            )
        finally:
            if errors := ownership.cleanup(root):
                raise RuntimeError(
                    "owned macOS benchmark cleanup failed: " + ", ".join(errors)
                )


if __name__ == "__main__":

    def stop(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    raise SystemExit(main())
