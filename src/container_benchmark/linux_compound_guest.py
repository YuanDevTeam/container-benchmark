"""Own a normal Linux Vole CLI and the strict compound client's real raw-IP TUN."""

from __future__ import annotations

import argparse
import http.client
import os
import re
import shutil
import sys
import time
from contextlib import ExitStack
from functools import partial
from pathlib import Path

from .inputs import sha256
from .interop.processes import OwnedProcess
from .linux_lan import FAKE_IP_RANGE, RouterLAN, tun_config
from .linux_matrix_tcp import start_client
from .mac_driver import _save_private
from .mac_full_linux_reference import (
    CLIENT_ADDRESS,
    CONTROLLER,
    LOAD_GENERATOR_ARTIFACT,
    MAX_JSON_BYTES,
    _controller_connections,
    _finish_group,
    _finish_native_directory,
    _json,
    _mapping,
    _native_json,
    _observe_routes,
    _prepare_native_directory,
    _private_address,
    _routing_checks,
)
from .mac_full_plan import LINUX_PATHS, OPENWRT_PACKET_PATH, WORKLOAD_VERSION
from .mac_native_hop import PATH_RECEIPT, PROFILES
from .native_process import NativeProcess

GUEST_ROOT = Path("/run/benchmark")
EXECUTION_DRIVER = "linux-vole"
INPUTS = {
    "manifestSHA256": "guest-manifest.json",
    "coreInputSHA256": "core-input.json",
    "voleSHA256": "artifacts/vole",
    "driverSHA256": LOAD_GENERATOR_ARTIFACT,
    "caCertSHA256": "ca/ca-cert.pem",
    "caKeySHA256": "ca/ca-key.pem",
    "geoSiteSHA256": "geodata/geosite.dat",
    "geoIPSHA256": "geodata/geoip.dat",
}
CLEANUP_REQUIREMENTS = (
    "clientGroupEmpty",
    "noForcedClientGroupCleanup",
    "coreGroupEmpty",
    "noForcedCoreGroupCleanup",
    "nativeIOJoined",
    "clientJoined",
    "clientExit0",
    "coreJoined",
    "coreSIGINT",
    "coreExit0",
    "noForcedSignals",
    "realTunCleaned",
    "nativePreparationCleaned",
)


def _guest_job(root):
    if sys.platform != "linux" or os.environ.get("BENCHMARK_ISOLATED") != "1":
        raise RuntimeError("Linux compound execution requires an owned guest")
    root = Path(root)
    if (
        not root.is_absolute()
        or root.resolve(strict=True) != root
        or root == GUEST_ROOT
        or not root.is_relative_to(GUEST_ROOT)
        or not root.is_dir()
    ):
        raise ValueError("Linux compound job escaped its owned mount")
    return root


def _verify_inputs(root, request):
    digests = {}
    for field, relative in INPUTS.items():
        expected = request.get(field)
        path = root / relative
        if (
            not isinstance(expected, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected) is None
            or not path.is_file()
            or path.resolve(strict=True) != path
            or not path.stat().st_size
            or sha256(path) != expected
        ):
            raise ValueError("Linux compound input identity differs for " + field)
        digests[field] = expected
    return digests


def _validate_manifest(root, manifest):
    cert = str(root / INPUTS["caCertSHA256"])
    if (
        manifest.get("executionDriver") != EXECUTION_DRIVER
        or manifest.get("path") not in LINUX_PATHS
        or (
            "nativeHopAckWitness" in manifest
            and not (
                manifest["nativeHopAckWitness"] is True
                and manifest.get("path") == OPENWRT_PACKET_PATH
                and manifest.get("profileID") in PROFILES
                and manifest.get("preflightOnly") is False
            )
        )
        or (manifest["path"] == OPENWRT_PACKET_PATH)
        != Path("/etc/vole-benchmark-router.json").is_file()
        or manifest.get("workloadVersion") != WORKLOAD_VERSION
        or manifest.get("fixtureClientIPv4") != CLIENT_ADDRESS
        or manifest.get("mode") not in ("js", "mixed")
        or manifest.get("mitmEnabled") is not True
        or type(manifest.get("preflightOnly")) is not bool
        or manifest.get("controllerPort") != int(CONTROLLER.rsplit(":", 1)[1])
        or manifest.get("caCertFile") != cert
        or manifest.get("caFile") != cert
        or any(
            key in manifest
            for key in (
                "referenceClient",
                "referenceMeasurementPolicy",
                "referenceForProcessingMode",
            )
        )
    ):
        raise ValueError("Linux Vole requires the strict compound manifest")


def _read_ca(path):
    if path.stat().st_size > 128 * 1024:
        raise ValueError("Linux compound CA dimensions exceed the fixture bound")
    return path.read_text(encoding="utf-8")


def _authorization(manifest, config):
    token = manifest.get("controllerToken")
    if (
        not isinstance(token, str)
        or re.fullmatch(r"[0-9a-f]{64}", token) is None
        or config.get("secret") != token
        or config.get("external-controller") != CONTROLLER
        or any(
            key in config
            for key in ("external-controller-tls", "external-controller-unix")
        )
    ):
        raise ValueError(
            "Linux compound Controller is outside the owned loopback scope"
        )
    return "Bearer " + token


def _stage_core(root, manifest, core_input):
    config, context = (
        _mapping(core_input.get("config")),
        _mapping(core_input.get("httpContext")),
    )
    plugin = core_input.get("httpPluginYaml")
    if (
        not isinstance(plugin, str)
        or not plugin.strip()
        or context.get("mitmEnabled") is not True
        or context.get("rewriteEnabled") is not True
        or set(context) != {"mitmEnabled", "rewriteEnabled", "ca"}
        or config.get("tun") != tun_config(manifest["profileID"])
        or _mapping(config.get("dns")).get("fake-ip-range") != FAKE_IP_RANGE
    ):
        raise ValueError(
            "Linux compound requires the exact plugin and Core-owned LAN TUN"
        )
    authorization = _authorization(manifest, config)
    ca = {
        "certificate": _read_ca(root / INPUTS["caCertSHA256"]),
        "privateKey": _read_ca(root / INPUTS["caKeySHA256"]),
    }
    if context.get("ca") != ca:
        raise ValueError("Linux compound CA differs from the prepared local context")

    work = root / "vole-inputs"
    work.mkdir(mode=0o700)
    data = work / "data"
    (data / "geodata").mkdir(mode=0o700, parents=True)
    for name in ("geosite.dat", "geoip.dat"):
        shutil.copyfile(root / "geodata" / name, data / "geodata" / name)
    config_path = work / "config.json"
    _save_private(config_path, config)
    ca_path = work / "ca.json"
    _save_private(ca_path, ca)
    plugin_path = work / "plugin.yaml"
    with open(plugin_path, "xb", opener=_private_file) as stream:
        stream.write(plugin.encode("utf-8"))
    nameservers = _mapping(config.get("dns")).get("nameserver")
    direct_dns = (
        isinstance(nameservers, list)
        and len(nameservers) == 1
        and isinstance(nameservers[0], str)
        and nameservers[0].endswith("#DIRECT")
    )
    return {
        "argv": [
            str(root / INPUTS["voleSHA256"]),
            "-d",
            str(data),
            "-f",
            str(config_path),
            "-http-mitm",
            "-http-rewrite",
            "-http-config",
            str(plugin_path),
            "-http-ca",
            str(ca_path),
        ],
        "authorization": authorization,
        "pluginSHA256": sha256(plugin_path),
        "directDNSConfigured": direct_dns,
    }


def _private_file(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def _management_bypass(manifest):
    business = {target["port"] for target in manifest["targets"]}
    udp_base = manifest["udpBasePort"]
    business.update(range(udp_base, udp_base + manifest["udpDestinations"]))
    management = set()
    for origin in manifest["origins"]:
        host, port_text = origin["controlAddress"].rsplit(":", 1)
        port = int(port_text)
        if (
            host != origin["ipv4"]
            or not 1024 <= port <= 65535
            or port in business
            or port == manifest["controllerPort"]
            or port == manifest["compound"]["dnsServerPort"]
        ):
            raise ValueError("Linux compound management bypass overlaps business")
        management.add((_private_address(host), port))
    if len(management) != 2:
        raise ValueError("two distinct origin control endpoints required")
    return [{"ipv4": address, "tcpPort": port} for address, port in sorted(management)]


def _controller_ready(process, fetch_connections):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.record.get("sampling_errors"):
            raise RuntimeError("Linux Vole exited or changed identity during readiness")
        try:
            fetch_connections()
        except (OSError, ValueError, http.client.HTTPException):
            time.sleep(0.02)
            continue
        return {"status": "PASS", "probe": "GET /connections", "businessTraffic": False}
    raise TimeoutError("Linux Vole Controller readiness deadline expired")


def _process_image(pid, expected):
    observed = (Path("/proc") / str(pid) / "exe").stat()
    if (observed.st_dev, observed.st_ino) == (expected.st_dev, expected.st_ino):
        return {
            "pid": pid,
            "executableDeviceInode": f"{observed.st_dev}:{observed.st_ino}",
        }
    return None


def _driver_identity(process, executable):
    expected = executable.stat()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and process.poll() is None:
        try:
            identity = _process_image(process.pid, expected)
        except FileNotFoundError:
            break
        if identity is not None:
            return identity
        time.sleep(0.01)
    raise RuntimeError("Linux workload PID did not execute the selected driver")


def _normal_runtime(report, manifest):
    driver = _mapping(report.get("driver"))
    expected_status = "PREFLIGHT_PASSED" if manifest["preflightOnly"] else "MEASURED"
    return (
        driver.get("status") == expected_status
        and report["execution"].get("inputsVerified") is True
        and report["execution"].get("routerTunVerified") is True
        and report["execution"].get("ready") is True
        and report.get("tun", {}).get("traffic_seen") is True
        and all(report["cleanup"].get(key) is True for key in CLEANUP_REQUIREMENTS)
    )


def run_guest(root):
    root = _guest_job(root)
    output = root / "linux-guest-report.json"
    if output.exists() or output.is_symlink():
        raise ValueError("Linux compound guest requires a fresh report path")
    manifest, tun, core, client, owner = {}, None, None, None, None
    cleanup = {}
    execution = {"client": "vole", "inputsVerified": False}
    schedule = {
        "activeControllerObserverStarted": False,
        "measurementBarrierFileWritten": False,
    }
    report = {
        "schemaVersion": 1,
        "status": "ERROR",
        "execution": execution,
        "controllerSchedule": schedule,
        "workload": {},
        "cleanup": cleanup,
        "client": {},
        "memory": {},
    }
    stage = "validate-inputs"
    try:
        request = _json(root / "linux-guest-request.json")
        report["runInputs"] = _verify_inputs(root, request)
        execution.update(
            coreSHA256=request["voleSHA256"], driverSHA256=request["driverSHA256"]
        )
        manifest = _json(root / INPUTS["manifestSHA256"])
        _validate_manifest(root, manifest)
        execution["packetPath"] = manifest["path"]
        report.update(
            runID=manifest["runID"],
            windowID=manifest["windowID"],
            processingMode=manifest["mode"],
        )
        core_input = _json(root / INPUTS["coreInputSHA256"])
        stage = "prepare-tun"
        owner = _prepare_native_directory(manifest)
        report["nativePreparation"] = owner
        tun = RouterLAN(manifest["path"], _management_bypass(manifest))
        stage = "stage-core"
        prepared = _stage_core(root, manifest, core_input)
        stage = "prepare-lan"
        with tun:
            report["managementBypass"] = tun.management
            execution.update(
                pluginSHA256=prepared["pluginSHA256"],
                directDNSConfigured=prepared["directDNSConfigured"],
            )
            fetch_connections = partial(
                _controller_connections, authorization=prepared["authorization"]
            )
            stage = "start-core"
            if manifest["path"] == OPENWRT_PACKET_PATH:
                report["systemMemory"] = {
                    "samples": 0,
                    "missing": 0,
                    "metric": "MemAvailable",
                }
            observer = root / PATH_RECEIPT
            env = os.environ.copy()
            env.pop("VOLE_HY2_HOP_OBSERVER", None)
            if manifest.get("nativeHopAckWitness"):
                if os.path.lexists(observer):
                    raise ValueError("a fresh Core path receipt is required")
                env["VOLE_HY2_HOP_OBSERVER"] = str(observer)
            core = NativeProcess(
                prepared["argv"],
                root / "vole-process",
                env=env,
                system_memory=report.get("systemMemory"),
            )
            report["memory"] = core.record
            try:
                stage = "core-readiness"
                report["controller"] = _controller_ready(core, fetch_connections)
                execution["coreProcess"] = _process_image(
                    core.child.pid, (root / INPUTS["voleSHA256"]).stat()
                )
                if not execution["coreProcess"]:
                    raise RuntimeError("Linux Vole did not execute the selected Core")
                execution["ready"] = True
                execution["routerTun"] = tun.ready(core.child.pid)
                execution["routerTunVerified"] = execution["routerTun"]["verified"]
                tun.final.update(
                    autoRoute=core_input["config"]["tun"]["auto-route"],
                    autoDetectInterface=core_input["config"]["tun"][
                        "auto-detect-interface"
                    ],
                )
                schedule["readinessFinishedMonotonicNS"] = time.monotonic_ns()
                schedule["readinessFinishedUnixNS"] = time.time_ns()
                executable = root / INPUTS["driverSHA256"]
                stage = "native-workload"
                client = OwnedProcess(
                    [
                        "ip",
                        "netns",
                        "exec",
                        tun.name,
                        str(executable),
                        str(root / INPUTS["manifestSHA256"]),
                        manifest["outputFile"],
                    ],
                    root / "linux-compound-client.log",
                    report["client"],
                    limit=2 * 1024 * 1024,
                )
                launch = time.monotonic_ns()
                schedule["clientLaunchMonotonicNS"] = launch
                schedule["clientLaunchUnixNS"] = time.time_ns()
                with client, ExitStack() as observers:
                    if manifest["preflightOnly"]:
                        start_client(observers, manifest, core_input, report)
                    report["client"]["pid"] = client.process.pid
                    execution["driverProcess"] = _driver_identity(
                        client.process, executable
                    )
                    report["routing"] = _observe_routes(
                        manifest,
                        client.process,
                        launch,
                        fetch_connections=fetch_connections,
                    )
                    barrier = report["routing"].get("preparationBarrier")
                    if barrier is not None:
                        schedule["measurementBarrierFileWritten"] = True
                        owner["files"]["prepared.json"] = barrier["fileIdentity"]
                        if not manifest["preflightOnly"]:
                            start_client(
                                observers, manifest, core_input, report, barrier
                            )
                    client.process.wait(timeout=180)
                stage = "read-native-evidence"
                workload, output_identity = _native_json(
                    Path(manifest["outputFile"]), maximum=MAX_JSON_BYTES
                )
                owner["files"]["driver.json"] = output_identity
                if (
                    workload.get("executionDriver") != EXECUTION_DRIVER
                    or workload.get("client") != "vole"
                    or workload.get("packetPath") != manifest["path"]
                    or workload.get("processingMode") != manifest["mode"]
                ):
                    raise ValueError(
                        "Linux compound output is from a different workload role"
                    )
                report.update(
                    workload=workload,
                    driver=workload.get("driver"),
                    nativeIO=workload.get("nativeIO"),
                )
                _verify_inputs(root, request)
                execution["inputsVerified"] = True
            finally:
                try:
                    tun.seal()
                finally:
                    report["memory"] = core.close()
            if (
                manifest.get("nativeHopAckWitness")
                and not observer.is_symlink()
                and observer.is_file()
                and 0 < observer.stat().st_size <= 1 << 20
            ):
                report["hy2HopPathSHA256"] = sha256(observer)
    except BaseException as error:
        report["errorKind"] = type(error).__name__
        report["errorMessage"] = str(error)[:512]
        report["errorStage"] = stage
    finally:
        _finish(root, report, manifest, tun, core, client, owner)
    return report


def _finish(root, report, manifest, tun, core, client, owner):
    cleanup = report["cleanup"]
    for name, process in (
        ("client", client.process if client else None),
        ("core", core.child if core else None),
    ):
        if process is not None:
            outcome = _finish_group(process.pid)
            cleanup[name + "GroupEmpty"] = outcome["empty"]
            cleanup["noForced" + name.capitalize() + "GroupCleanup"] = not outcome[
                "forced"
            ]
    if tun is not None:
        report["tun"] = tun.final
    client_record, memory = report["client"], report["memory"]
    driver, native = _mapping(report.get("driver")), _mapping(report.get("nativeIO"))
    cleanup.update(
        clientJoined=client_record.get("joined") is True,
        clientExit0=client_record.get("exit_code") == 0,
        coreJoined=memory.get("cleanup") is True,
        coreSIGINT=memory.get("sigint_requested") is True,
        coreExit0=memory.get("exit_code") == 0,
        noForcedSignals=memory.get("forced_signals") == [],
        realTunCleaned=report.get("tun", {}).get("cleanup") is True,
        nativeIOJoined=native.get("joined") is True,
    )
    if owner is not None:
        if (
            client is None
            or client.process is None
            or (cleanup["clientJoined"] and cleanup.get("clientGroupEmpty"))
        ) and (
            core is None or (cleanup["coreJoined"] and cleanup.get("coreGroupEmpty"))
        ):
            _finish_native_directory(manifest, owner)
        else:
            owner["cleanupErrorKind"] = "OwnersNotJoined"
    cleanup["nativePreparationCleaned"] = (
        owner is not None and owner.get("cleanup") is True
    )
    if isinstance(report.get("routing"), dict) and driver.get("status") in (
        "MEASURED",
        "PREFLIGHT_PASSED",
    ):
        report["routingChecks"] = _routing_checks(report, manifest)
    prepared_dns = _mapping(_mapping(driver.get("preparation")).get("pressureDNS"))
    report["dnsRouteObservation"] = {
        "throughCore": prepared_dns.get("prepared") is True
        and report.get("tun", {}).get("traffic_seen") is True
        and report["execution"].get("routerTunVerified") is True,
        "directConfigured": report["execution"].get("directDNSConfigured") is True,
    }
    if "errorKind" not in report and _normal_runtime(report, manifest):
        report["status"] = (
            "GUEST_PREFLIGHT_PASSED" if manifest["preflightOnly"] else "GUEST_MEASURED"
        )
    _save_private(root / "linux-guest-report.json", report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-job", type=Path, required=True)
    result = run_guest(parser.parse_args(argv).guest_job)
    return 0 if result["status"] in ("GUEST_PREFLIGHT_PASSED", "GUEST_MEASURED") else 2


if __name__ == "__main__":
    raise SystemExit(main())
