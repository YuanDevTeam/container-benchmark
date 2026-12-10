"""Run the common strict MITM/JS workload on a native Linux Vole CLI."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from . import (
    core_vole_adapter,
    mac_full_inputs,
    mac_full_runtime,
    macos_ne_proxy,
    ownership,
)
from .guest_architecture import architecture, rust_target
from .inputs import redact, save, sha256, source_identity
from .linux_builder import LinuxGuest, install_tools
from .mac_driver import _json as _bounded_json
from .mac_driver import _save_private, verify_inputs
from .mac_full_acceptance import assess_window
from .mac_full_collect import bind_window, collect, public_record
from .mac_full_linux_reference import (
    LOAD_GENERATOR_ARTIFACT,
    _json,
    _native_reference_paths,
    build_reference,
    shared_sources,
)
from .mac_full_peer import observe_peer_window
from .mac_full_plan import LINUX_PACKET_PATH, PROCESSING_MODES, build_plan, digest
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .peer_binary_cache import source_files
from .port_budget import validate_profile_ports
from .pressure_catalog import catalogue


def build_core(root, image, source):
    identity = source_identity(source)
    (root / "artifacts").mkdir(mode=0o700, parents=True)
    with LinuxGuest(
        root,
        image,
        sources={"vole": source},
        extra_mounts=core_vole_adapter.source_mounts(source),
        network="default",
        role="builder",
    ) as guest:
        install_tools(guest)
        build = core_vole_adapter.build(guest, root)
    if guest.record.get("joined") is not True or source_identity(source) != identity:
        raise ValueError("Linux Core build changed source or left its builder running")
    binary = root / "artifacts/vole"
    save(
        root / "build.json",
        {
            "schemaVersion": 1,
            "kind": "linux-compound-vole-cli",
            "target": rust_target(),
            "binaryPath": str(binary),
            "binarySHA256": sha256(binary),
            "source": identity,
            "image": image,
            "builderJoinedBeforeLoad": True,
            "builder": guest.record,
            "build": build,
        },
    )


def _artifact(record):
    binary = Path(record["binaryPath"]).resolve(strict=True)
    if record.get("builderJoinedBeforeLoad") is not True or sha256(
        binary
    ) != record.get("binarySHA256"):
        raise ValueError("an executable does not match its joined build record")
    return binary


def _stage_client(window, manifest, core_binary, driver_binary):
    job = window / "linux-client"
    job.mkdir(mode=0o700)
    mount = "/run/benchmark/linux-client"
    paths = {
        "coreInputSHA256": (window / "inputs/core-config.json", "core-input.json"),
        "voleSHA256": (core_binary, "artifacts/vole"),
        "driverSHA256": (driver_binary, LOAD_GENERATOR_ARTIFACT),
        "caCertSHA256": (window / "inputs/tls/mitm-ca.pem", "ca/ca-cert.pem"),
        "caKeySHA256": (window / "inputs/tls/mitm-ca.key", "ca/ca-key.pem"),
        "geoSiteSHA256": (window / "inputs/geodata/geosite.dat", "geodata/geosite.dat"),
        "geoIPSHA256": (window / "inputs/geodata/geoip.dat", "geodata/geoip.dat"),
    }
    receipt = {}
    for field, (source, name) in paths.items():
        target = job / name
        target.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o700 if name.startswith("artifacts/") else 0o600)
        receipt[field] = sha256(target)
        if receipt[field] != sha256(source):
            raise ValueError("owned Linux client input changed while staging")
    _, output, barrier = _native_reference_paths(manifest)
    guest_manifest = manifest | {
        "caFile": mount + "/ca/ca-cert.pem",
        "caCertFile": mount + "/ca/ca-cert.pem",
        "outputFile": str(output),
        "measurementBarrierFile": str(barrier),
    }
    path = job / "guest-manifest.json"
    _save_private(path, guest_manifest)
    _save_private(
        job / "linux-guest-request.json",
        {"manifestSHA256": sha256(path), **receipt},
    )
    return job, mount


def _dns_observation(record, manifest):
    guest = record["linuxGuest"]
    driver = guest.get("driver") or {}
    route = guest.get("dnsRouteObservation") or {}
    receipt = record.get("linuxDNSOrigin") or {}
    origin = record["origins"]["hit"]
    carrier = record["preparation"]["dnsCarrier"]
    cleanup = origin.get("serverCleanup") or {}
    sent = (driver.get("dns") or {}).get("sent")
    prepared = driver.get("preparation", {}).get("pressureDNS", {}).get("prepared")
    expected = sent if prepared is True and type(sent) is int else None
    conserved = expected is not None and all(
        type(receipt.get(name)) is int and receipt[name] == expected
        for name in (
            "pressureReceived",
            "pressureUnique",
            "pressureReplied",
        )
    )
    valid = (
        receipt.get("schemaVersion") == 1
        and receipt.get("kind") == "linux-owned-dns-origin-v1"
        and receipt.get("runID") == manifest["runID"]
        and receipt.get("nonce") == manifest["compound"]["dnsNonce"]
        and receipt.get("sourceIPv4") == carrier["sourceIPv4"]
        and receipt.get("listenIPv4") == carrier["frontAddress"][0]
        and receipt.get("listenPort") == manifest["compound"]["dnsServerPort"]
        and receipt.get("stoppedByOwner") is True
        and receipt.get("normalExit") is True
        and origin.get("joined") is True
        and cleanup.get("joined") is True
        and cleanup.get("status") == "STOPPED"
        and all(
            receipt.get(key) == 0
            for key in (
                "duplicatePressureQueries",
                "wrongSourceQueries",
                "invalidQueries",
                "socketErrors",
                "shortSends",
            )
        )
    )
    return {
        "throughCore": route.get("throughCore") is True,
        "directSelected": conserved
        and valid
        and route.get("directConfigured") is True
        and receipt.get("pressurePreflightReceived") == 1
        and receipt.get("pressurePreflightReplied") == 1,
        "pressureNamesOnly": conserved and valid,
        "expectedCarrierQueries": expected,
        "method": "real Linux TUN and nonce/source-verified CN origin receipt",
    }


def _finalize_window(root, args, record, prepared, manifest, core_sha):
    conclusion = args.conclusions / (root.name + ".json")
    clean = (
        record["linuxGuestJoined"]
        and set(record.get("origins", {})) == {"hit", "miss"}
        and all(owner.get("joined") is True for owner in record["origins"].values())
        and record["peer"].get("joined") is True
    )
    record["cleanup"] = {
        "conclusionPersisted": False,
        "exactResourcesClosed": clean,
        "privateMaterialsRemoved": False,
    }
    if manifest is None or "linuxGuest" not in record:
        _save_private(root / "run-report.json", record)
        save(conclusion, public_record(record))
        return
    record["runID"] = manifest["runID"]
    record["windowID"] = prepared["acceptanceManifest"]["windowID"]
    record["dnsRouteObservation"] = _dns_observation(record, manifest)
    bound = bind_window(
        prepared["acceptanceManifest"], prepared, record["build"], core_sha, record
    )
    record["acceptanceManifest"] = bound
    record["actualExecutionContext"] = bound["actualExecutionContext"]

    def assess():
        record["evidence"] = collect(bound, manifest, record)
        record["acceptance"] = assess_window(bound, record["evidence"])

    assess()
    save(conclusion, public_record(record))
    record["cleanup"]["conclusionPersisted"] = True
    if clean:
        for name in ("inputs", "linux-client", "peer-core-files", "proxy-owner"):
            path = root / name
            if path.is_symlink():
                raise ValueError("private Linux cleanup target changed into a symlink")
            if path.exists():
                shutil.rmtree(path)
        record["cleanup"]["privateMaterialsRemoved"] = True
    assess()
    save(conclusion, public_record(record))
    if record["executionStatus"] == "MEASURED" and record["acceptance"]["accepted"]:
        shutil.rmtree(root)
    else:
        _save_private(root / "run-report.json", record)


def run_window(root, args, profile, mode, *, core, driver, origin):
    root.mkdir(mode=0o700)
    ports = list(validate_profile_ports(profile))
    core_binary, driver_binary = _artifact(core), _artifact(driver)
    record = {
        "schemaVersion": 1,
        "profileID": profile.name,
        "processingMode": mode,
        "preflightOnly": False,
        "networkExecuted": False,
        "executionStatus": "ERROR",
        "candidatePorts": ports,
        "portPreflightBeforeResources": True,
        "linuxGeneratorSHA256": driver["binarySHA256"],
        "linuxGuestJoined": False,
        "inputVerification": {"before": False, "after": False},
        "peer": {"status": "NOT_APPLICABLE", "joined": True}
        if profile.name == "direct"
        else {},
        "build": {
            "verified": True,
            "diagnosticOnly": False,
            "recordSHA256": sha256(args.core_build),
            "record": core
            | {
                "joined": True,
                "httpDiagnostics": False,
                "diagnosticSymbols": False,
                "h2Source": driver["h2Source"],
                "sharedSources": driver["sharedSources"],
                "fixtureSources": {
                    "src/" + name: checksum
                    for name, checksum in driver["sharedSources"].items()
                },
            },
        },
    }
    prepared = manifest = None
    guest = None
    try:
        with ExitStack() as stack:
            origins = tuple(
                stack.enter_context(
                    mac_full_runtime.Origin(
                        root, args.image, branch, origin, apple_container=True
                    )
                )
                for branch in ("hit", "miss")
            )
            record["origins"] = {item.branch: item.record for item in origins}
            addresses = {item.branch: item.guest.ipv4 for item in origins}
            guest = stack.enter_context(
                LinuxGuest(root, args.image, role="full-vole-compound")
            )
            install_tools(guest, toolchain=False)
            expected = dict.fromkeys(addresses, guest.ipv4)
            peer = None
            if profile.name != "direct":
                executables = macos_ne_proxy.required_executables(
                    profile, args.peer_inventory, apple_container=True
                )
                peer = stack.enter_context(
                    macos_ne_proxy.serving(
                        root,
                        profile,
                        tuple(item.guest for item in origins),
                        vm_config=None,
                        container_image=args.image,
                        peer_artifacts=args.peer_artifacts,
                        peer_artifact_inventory=args.peer_inventory,
                        peer_executables=executables,
                        assets=args.assets,
                        core_files_root=root / "peer-core-files",
                        record=record["peer"],
                    )
                )
                expected = peer["originSources"]
            prepared = mac_full_inputs.prepare(
                root / "inputs",
                args.source,
                profile,
                mode,
                assets=args.assets,
                revision=args.revision,
                origin_ipv4=addresses,
                expected_origin_source_ipv4=expected,
                proxy_node=peer["node"] if peer else None,
                proxy_endpoint_ipv4=peer["peerIPv4"] if peer else None,
                dns_upstream=(addresses["hit"], mac_full_inputs.DEFAULT_PORTS["dns"]),
                packet_path=LINUX_PACKET_PATH,
                linux_dns_source_ipv4=guest.ipv4,
            )
            record["preparation"] = prepared
            manifest = _json(root / "inputs/manifest.json")
            for item in origins:
                item.start(prepared, manifest)
                item.observe("before")
            job, mount = _stage_client(root, manifest, core_binary, driver_binary)
            verify_inputs(root / "inputs", prepared)
            record["inputVerification"]["before"] = True
            if observe_peer_window(peer, manifest, "before")["verified"] is not True:
                raise ValueError(
                    "proxy owner identity changed before Linux measurement"
                )
            record["networkExecuted"] = True
            try:
                guest.python(
                    "--guest-job",
                    mount,
                    root / "guest-run.log",
                    module="container_benchmark.linux_compound_guest",
                    timeout=220,
                )
            except subprocess.CalledProcessError as error:
                record["linuxGuestExitCode"] = error.returncode
            finally:
                report_path = job / "linux-guest-report.json"
                if report_path.is_file():
                    record["linuxGuest"] = _json(report_path)
                observe_peer_window(peer, manifest, "after")
            for item in origins:
                item.observe("after")
        receipt_path = root / "dns-origin-result.json"
        if receipt_path.is_file():
            record["linuxDNSOrigin"] = _bounded_json(receipt_path, limit=16384)
        verify_inputs(root / "inputs", prepared)
        if record["linuxGuest"]["execution"].get("pluginSHA256") != prepared.get(
            "httpPluginSHA256"
        ):
            raise ValueError("Linux Core did not receive the frozen shared plugin")
        record["inputVerification"]["after"] = True
        if record["linuxGuest"].get("status") == "GUEST_MEASURED":
            record["executionStatus"] = "MEASURED"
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
        if guest is not None:
            record["linuxGuestJoined"] = guest.record.get("joined") is True
            record["environment"] = {
                "architecture": "x86_64" if architecture() == "amd64" else "arm64",
                "hostIdentity": digest(platform.node()),
                "queueIdentity": {
                    "client": "kernel-sockets",
                    "mtu": 1500,
                    "txqueuelen": 4096,
                },
                "environmentIdentity": digest(
                    {"image": args.image, "kernel": guest.record.get("kernel_release")}
                ),
                "linuxGuest": guest.record,
            }
        _finalize_window(root, args, record, prepared, manifest, core["binarySHA256"])
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--build", choices=("core", "driver", "origin", "all"))
    parser.add_argument("--mode", choices=PROCESSING_MODES)
    parser.add_argument("--profile", default="direct")
    parser.add_argument("--source", metavar="vole=PATH")
    parser.add_argument("--image")
    parser.add_argument("--revision")
    for flag in (
        "root",
        "assets",
        "core-build",
        "driver-build",
        "origin-build",
        "peer-artifacts",
    ):
        parser.add_argument("--" + flag, type=Path)
    args = parser.parse_args(argv)
    if args.list:
        print(json.dumps(build_plan(packet_path=LINUX_PACKET_PATH), indent=2))
        return 0
    if (
        not args.source
        or not args.source.startswith("vole=")
        or not args.root
        or not args.image
    ):
        parser.error("execution requires --source vole=PATH, --root and --image")
    args.source = Path(args.source.removeprefix("vole=")).resolve(strict=True)
    root = mac_full_runtime._run_root(args.root)
    source = source_identity(args.source)
    benchmark = source_identity(BENCHMARK_ROOT)
    if source["dirty"] or benchmark["dirty"]:
        raise ValueError("formal Linux compound runs require frozen clean sources")
    root.mkdir(mode=0o700, parents=True)
    (root / ".owned-session").write_text(str(os.getpid()))
    ownership.initialize(root)
    os.environ.update(
        BENCHMARK_SESSION_ACTIVE="1",
        BENCHMARK_WORK_DIR=str(root),
        BENCHMARK_CACHE_FREEZE="1",
    )
    try:
        if args.build:
            if args.build in ("core", "all"):
                build_core(root / "core", args.image, args.source)
            if args.build in ("driver", "all"):
                build_reference(
                    root / "driver",
                    args.image,
                    source=args.source,
                    driver_feature="linux-vole",
                )
            if args.build in ("origin", "all"):
                mac_full_runtime.build_origin(root / "origin", args.image)
            return 0
        if not all(
            (
                args.assets,
                args.revision,
                args.core_build,
                args.driver_build,
                args.origin_build,
            )
        ):
            parser.error(
                "measurement requires fixed GeoData and three joined build records"
            )
        args.assets = args.assets.resolve(strict=True)
        core, driver, origin = map(
            _json, (args.core_build, args.driver_build, args.origin_build)
        )
        if (
            core.get("kind") != "linux-compound-vole-cli"
            or core.get("source") != source
            or core.get("image") != args.image
            or driver.get("source") != source
            or driver.get("executionDriver") != "linux-vole"
            or shared_sources(FIXTURE_ROOT / "mac_http/src")
            != driver.get("sharedSources")
            or source_files(FIXTURE_ROOT / "mac_full_reference")
            != driver.get("fixtureSources")
            or source_files(FIXTURE_ROOT / "mac_full_origin") != origin.get("sources")
        ):
            raise ValueError(
                "Linux Core, driver and origin require their exact frozen sources"
            )
        _artifact(origin)
        profiles = catalogue()
        if args.profile not in profiles or (
            args.profile != "direct" and args.peer_artifacts is None
        ):
            parser.error(
                "choose a known profile with isolated peer artifacts when needed"
            )
        args.peer_inventory = (
            macos_ne_proxy.artifact_inventory(args.peer_artifacts)
            if args.peer_artifacts
            else {}
        )
        args.conclusions = BENCHMARK_ROOT / "conclusions" / root.name
        args.conclusions.mkdir(mode=0o700, parents=True, exist_ok=False)
        summary = []
        for mode in (args.mode,) if args.mode else PROCESSING_MODES:
            if (
                source_identity(args.source) != source
                or source_identity(BENCHMARK_ROOT) != benchmark
            ):
                raise ValueError(
                    "frozen Linux compound sources changed between windows"
                )
            record = run_window(
                root / mode,
                args,
                profiles[args.profile],
                mode,
                core=core,
                driver=driver,
                origin=origin,
            )
            summary.append(
                {
                    "processingMode": mode,
                    "executionStatus": record["executionStatus"],
                    "acceptance": record.get("acceptance"),
                }
            )
            save(root / "summary.json", summary)
        return (
            0
            if all(
                row["executionStatus"] == "MEASURED"
                and row["acceptance"]
                and row["acceptance"].get("accepted") is True
                for row in summary
            )
            else 1
        )
    finally:
        if ownership.cleanup(root):
            raise RuntimeError("Linux compound owned cleanup incomplete")


if __name__ == "__main__":

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    sys.exit(main())
