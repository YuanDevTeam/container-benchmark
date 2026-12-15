"""Shared real-device input binding, route witnesses and owner receipts."""

from __future__ import annotations

import argparse
import hashlib
import platform as host_platform
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from . import mac_full_runtime, macos_ne_proxy
from .inputs import sha256, source_identity
from .mac_driver import _json, verify_inputs
from .mac_full_collect import _device_dns_origin
from .mac_full_peer import observe_native_hop_ports, observe_peer_window
from .mac_full_plan import ANDROID_PACKET_PATH, build_plan, digest
from .native_load_generator_build import COMMON, shared_sources
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .peer_binary_cache import source_files
from .port_budget import validate_profile_ports
from .pressure_catalog import catalogue


def core_source(value):
    name, sep, path = value.partition("=")
    if not sep or name != "vole" or not path:
        raise ValueError("pass --source vole=PATH to select the Core checkout")
    return Path(path).resolve(strict=True)


def selected_group(packet_path, profile):
    groups = build_plan(packet_path=packet_path)["groups"]
    return next(row for row in groups if profile.name in row["profileIDs"])


def device_record(source, profile, mode, build_path, preflight_only):
    ports = list(validate_profile_ports(profile))
    build = _verified_device_build(
        build_path, source_identity(source), source_identity(BENCHMARK_ROOT)
    )
    return {
        "schemaVersion": 1,
        "profileID": profile.name,
        "processingMode": mode,
        "preflightOnly": preflight_only,
        "portPreflightBeforeResources": True,
        "candidatePorts": ports,
        "executionStatus": "PREPARING",
        "build": {
            "record": build
            | {
                "joined": build["builderJoinedBeforeLoad"],
                "httpDiagnostics": False,
                "diagnosticSymbols": False,
            },
            "recordSHA256": sha256(Path(build_path)),
            "verified": True,
            "diagnosticOnly": False,
        },
        "origins": {},
        "peer": {"status": "NOT_APPLICABLE", "joined": True}
        if profile.name == "direct"
        else {},
        "isolation": {"restored": False},
        "inputVerification": {"before": False, "after": False},
    }


def boundary(root, profile, peer, manifest, origins, record, phase):
    verify_inputs(Path(root) / "inputs", record["preparation"])
    record["inputVerification"][phase] = True
    for origin in origins.values():
        origin.observe(phase)
    if peer is not None:
        kind = "android" if manifest["path"] == ANDROID_PACKET_PATH else "windows"
        identity = observe_peer_window(peer, manifest, phase, kind=kind)
        if phase == "before" and identity["verified"] is not True:
            raise RuntimeError("client cannot begin without an attested peer")
        if phase == "after":
            record["peer"]["identityVerified"] = identity.get("verified")
        observe_native_hop_ports(peer, profile, identity)


def attach_device(root, manifest, record):
    """Seal the actual DNS owner and device session after the containers join."""
    driver = record["driver"]
    client = driver.get("client") or {}
    android = manifest["path"] == ANDROID_PACKET_PATH
    device = record["android" if android else "windowsUwp"]
    receipt = _json(Path(root) / "dns-origin-result.json", limit=16384)
    device["dns"] = receipt
    reference_dns = Path(root) / "dns-reference-result.json"
    if "referenceReservation" in record and reference_dns.is_file():
        record["linuxReferenceDNSOrigin"] = _json(reference_dns, limit=16384)
    dns = client.get("dns") or {}
    sent = 0 if record["preflightOnly"] else dns.get("sent")
    observed = _device_dns_origin(receipt, record["preparation"], manifest, sent)
    route = record["routing"]
    barrier = route.get("measurementBarrier")
    if barrier is None and Path(manifest["measurementBarrierFile"]).is_file():
        barrier = _json(manifest["measurementBarrierFile"], limit=4096)
        route["measurementBarrier"] = barrier
    last = route.get("lastQueryFinishedUnixNS")
    route["stoppedBeforeActive"] = bool(
        barrier
        and barrier.get("runID") == manifest["runID"]
        and barrier.get("windowID") == manifest["windowID"]
        and type(last) is int
        and last < barrier["activeStartUnixNS"] - barrier["uncertaintyNS"]
        and route.get("joined") is True
    )
    tunnel = device["identity"].get("nativeTunVerified") is True
    record["dnsRouteObservation"] = {
        "directSelected": observed,
        "pressureNamesOnly": observed,
        "throughCore": tunnel
        and (client.get("preparation") or {}).get("pressureDNS", {}).get("prepared")
        is True,
        "method": "VPN DNS capture and nonce/source-bound container receipt",
    }
    if record["preflightOnly"]:
        rows = [r for r in client.get("httpFlows", []) if r.get("requests", 0) > 0]
        expected = {
            (family, direction, branch)
            for family in ("http-plain", "https-h1", "https-h2")
            for direction in ("up", "down")
            for branch in ("hit", "miss")
        }
        checks = {
            "allHTTPCells": len(rows) == len(expected)
            and {(r["family"], r["direction"], r["cnBranch"]) for r in rows} == expected
            and all(
                row.get(key) is True
                for row in rows
                for key in (
                    "payloadValid",
                    "sourceValid",
                    "stageValid",
                    "originalURLSelectionVerified",
                )
            ),
            "nativePreflight": client.get("status") == "PREFLIGHT_PASSED" and tunnel,
            "routing": route.get("witnessesComplete") is True
            and route.get("joined") is True,
            "inputVerification": record["inputVerification"]
            == {"before": True, "after": True},
            "dnsDirect": observed is True
            and record["dnsRouteObservation"]["throughCore"],
            "sessionJoined": mac_full_runtime._extension_stopped(driver)
            and driver.get("executionOK") is True
            and device["lifecycle"]["normalStop"],
            "peer": record["peer"].get("status") in ("PASS", "NOT_APPLICABLE"),
        }
        record["diagnosticCheck"] = {"checks": checks}


def device_summary(record):
    return {
        "windowID": record["windowID"],
        "executionStatus": record["executionStatus"],
        "formalGatePassed": record["formalGatePassed"],
        "diagnosticCheck": record.get("diagnosticCheck"),
        "memory": record.get("evidence", {}).get("memory"),
        "performance": record.get("acceptance", {}).get("performance"),
    }


def reserve_reference(stack, root, image, kernel, *, ipvlan=()):
    """Reserve a distinct DNS source, without launching a second workload."""
    from contextlib import ExitStack

    from .linux_builder import LinuxGuest
    from .linux_reference_pair import Reservation
    from .mac_full_linux_reference import new_reference_ids, reference_dns_nonce

    owners = stack.enter_context(ExitStack())
    guest = owners.enter_context(
        LinuxGuest(
            root,
            image,
            role="full-reference",
            kernel_manifest=kernel,
            **({"ipvlan_addresses": ipvlan} if ipvlan else {}),
        )
    )
    ids = new_reference_ids()
    receipt = {
        "run_id": ids[0],
        "nonce": reference_dns_nonce(*ids),
        "source_ipv4": guest.ipv4,
        "result_path": "/run/benchmark/dns-reference-result.json",
    }
    return Reservation(guest, owners, ids), receipt


def compare(root, image, record, manifest, origins, peer, reservation, build, core_sha):
    """Let the shared policy select the comparator only after a failed measurement."""
    if reservation is None:
        return
    record["referenceReservation"] = reservation.guest.record
    try:
        mac_full_runtime._maybe_reference(
            root,
            image,
            manifest,
            record["preparation"],
            record,
            peer,
            _json(build),
            core_sha,
            origins=tuple(owner.guest for owner in origins.values()),
            reservation=reservation,
        )
    finally:
        reservation.stack.close()
    if reservation.guest.record.get("joined") is not True:
        raise RuntimeError("Linux reference owner failed to join")


def _clean_sources(source_path):
    source = source_identity(Path(source_path).resolve(strict=True))
    benchmark = source_identity(BENCHMARK_ROOT)
    if source.get("dirty") is not False or benchmark.get("dirty") is not False:
        raise ValueError("formal runs require clean, frozen Core and benchmark sources")
    return source, benchmark


def _verified_device_build(build_path, source, benchmark, *, kind=None):
    build = _json(build_path)
    if (
        build.get("source") != source
        or build.get("benchmarkSource") != benchmark
        or build.get("profile") != "release"
        or build.get("builderJoinedBeforeLoad") is not True
        or build.get("sharedSources") != shared_sources(COMMON)
        or (kind is not None and build.get("kind") != kind)
        or sha256(Path(build["binaryPath"]).resolve(strict=True))
        != build.get("binarySHA256")
        or not all(
            (build.get("fixtureSources") or {}).get("src/" + name) == checksum
            for name, checksum in build["sharedSources"].items()
        )
    ):
        raise ValueError("device build does not match the selected source or generator")
    return build


def _verified_binary_record(record_path):
    record = _json(record_path)
    binary = Path(record["binaryPath"]).resolve(strict=True)
    if record.get("builderJoinedBeforeLoad") is not True or sha256(
        binary
    ) != record.get("binarySHA256"):
        raise ValueError("an executable does not match its joined build record")
    return record, sha256(record_path)


def _verified_origin_build(record_path):
    record, record_sha = _verified_binary_record(record_path)
    if source_files(FIXTURE_ROOT / "mac_full_origin") != record.get("sources"):
        raise ValueError("origin fixture sources changed since the build")
    return record, record_sha


def geo_digests(directory):
    root = Path(directory).resolve(strict=True)
    hashes = {}
    for name in ("geoip.dat", "geosite.dat"):
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            raise ValueError("complete non-lite geosite.dat and geoip.dat are required")
        hashes[name] = sha256(path)
    return hashes


def _verified_publisher(entry):
    if entry is None:
        return None
    binary = Path(entry["binary"]).resolve(strict=True)
    if sha256(binary) != entry.get("binarySHA256"):
        raise ValueError("Android publisher executable differs from its build record")
    return entry["binarySHA256"]


def _verified_windows_package(lab_root, version, source):
    from . import windows_uwp_lab as lab

    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version):
        raise ValueError("supply the installed four-part package version")
    packages = Path(lab_root).resolve(strict=True) / "packages"
    archive = (packages / f"{lab.PACKAGE_NAME}_{version}_x64.msix").resolve(strict=True)
    receipt_path = (packages / f"{lab.PACKAGE_NAME}_{version}_x64.msix.json").resolve(
        strict=True
    )
    with zipfile.ZipFile(archive) as package:
        manifest = ET.fromstring(package.read("AppxManifest.xml"))
        identity = manifest.find("{*}Identity")
        if identity is None or (
            identity.get("Name"),
            identity.get("Version"),
            identity.get("ProcessorArchitecture"),
        ) != (lab.PACKAGE_NAME, version, "x64"):
            raise ValueError(
                "the MSIX manifest does not match the requested package identity"
            )
        with package.open("vole.dll") as core:
            core_sha = hashlib.file_digest(core, "sha256").hexdigest()
    package_sha = sha256(archive)
    receipt = _json(receipt_path)
    if (
        receipt.get("coreSHA256") != core_sha
        or receipt.get("packageSHA256") != package_sha
        or receipt.get("coreCommit") != source["commit"]
        or receipt.get("target") != "x86_64-pc-windows-msvc"
        or receipt.get("features")
        != "ffi,windows-uwp,interop-test,interop-test-hy2-hop"
    ):
        raise ValueError("MSIX does not match the selected scoped Vole build")
    if host_platform.system() == "Windows":
        installed = lab.verified_package(Path(lab_root).resolve(strict=True), version)
        if (
            installed["packageSha256"] != package_sha
            or installed["corePayloadSha256"] != core_sha
        ):
            raise ValueError("installed Windows package differs from the MSIX receipt")
    return core_sha, package_sha, sha256(receipt_path)


def _device_bind_fn(frozen, source, benchmark, core_sha, peer_inventory):
    profiles = catalogue()

    def bind(window):
        profile = profiles[window["profileID"]]
        if profile.name == "direct":
            peers = {}
        else:
            if peer_inventory is None:
                raise ValueError("proxy profiles require --peer-artifacts")
            peers = macos_ne_proxy.required_executables(profile, peer_inventory)
        return {
            "inputs": digest(frozen | {"peers": peers}),
            "coreCommit": source["commit"],
            "coreSHA256": core_sha,
            "benchmarkCommit": benchmark["commit"],
        }

    return bind


def _parse_device_options(parser, options):
    parsed, unknown = parser.parse_known_args(options)
    if unknown:
        raise ValueError("unknown device options: " + " ".join(unknown))
    return parsed


def _macos_binding(options, *, weak, preflight_only=False):
    from . import macos_ne_direct
    from .macos_ne_host_build import HY2_HOP_WITNESS_FEATURE

    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    for flag in (
        "source",
        "host",
        "ne-build",
        "generator-build",
        "origin",
        "assets",
    ):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--apple-container-image", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--hy2-hop-witness", action="store_true")
    parser.add_argument("--weak-kernel", type=Path)
    parser.add_argument("--peer-artifacts", type=Path)
    parser.add_argument("--reference-build", type=Path)
    parser.add_argument("--reference-image")
    parsed = _parse_device_options(parser, options)
    if weak != (parsed.weak_kernel is not None):
        raise ValueError("macOS weak measurements require --weak and --weak-kernel")
    if weak and (
        preflight_only
        or parsed.hy2_hop_witness
        or parsed.reference_build
        or parsed.reference_image
    ):
        raise ValueError("weak memory runs require formal windows with Apple Container")
    if bool(parsed.reference_build) != bool(parsed.reference_image):
        raise ValueError(
            "a Linux reference requires both --reference-build and --reference-image"
        )
    source, benchmark = _clean_sources(parsed.source)
    ne_build, _ = macos_ne_direct._build_record(
        parsed.ne_build, parsed.source, generator=False
    )
    if parsed.hy2_hop_witness != (
        ne_build.get("hy2HopWitnessFeature") == HY2_HOP_WITNESS_FEATURE
    ):
        raise ValueError("the signed NE build and requested HY2 hop witness differ")
    host = parsed.host.resolve(strict=True)
    if Path(ne_build["hostPath"]) != host or sha256(host) != ne_build["hostSHA256"]:
        raise ValueError("controller host differs from the signed benchmark build")
    generator_build, _ = macos_ne_direct._build_record(
        parsed.generator_build, parsed.source, generator=True
    )
    origin, peers_dir = macos_ne_direct._server_artifacts(
        parsed.origin, parsed.peer_artifacts, "aarch64"
    )
    peer_inventory = (
        macos_ne_proxy.artifact_inventory(peers_dir) if peers_dir is not None else None
    )
    reference_sha = reference_record_sha = None
    if parsed.reference_build is not None:
        reference, reference_record_sha = _verified_binary_record(
            parsed.reference_build
        )
        reference_sha = reference["binarySHA256"]
    frozen = {
        "neRecordSHA256": sha256(parsed.ne_build),
        "hostSHA256": ne_build["hostSHA256"],
        "generatorSHA256": generator_build["binarySHA256"],
        "generatorRecordSHA256": sha256(parsed.generator_build),
        "originSHA256": sha256(origin),
        "appleContainerImage": parsed.apple_container_image,
        "revision": parsed.revision,
        "geo": geo_digests(parsed.assets),
        "referenceSHA256": reference_sha,
        "referenceRecordSHA256": reference_record_sha,
        "referenceImage": parsed.reference_image,
        "weakKernelSHA256": sha256(parsed.weak_kernel.resolve(strict=True))
        if weak
        else None,
        "hy2HopWitness": parsed.hy2_hop_witness,
    }
    return _device_bind_fn(
        frozen, source, benchmark, ne_build["binarySHA256"], peer_inventory
    )


def _android_binding(options):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--source", required=True, type=core_source)
    for flag in ("image", "revision", "serial", "lan", "phone"):
        parser.add_argument("--" + flag, required=True)
    for flag in ("app-build", "origin-build", "geodata"):
        parser.add_argument("--" + flag, required=True, type=Path)
    for flag in ("peer-artifacts", "kernel-manifest", "linux-reference-build"):
        parser.add_argument("--" + flag, type=Path)
    parsed = _parse_device_options(parser, options)
    source, benchmark = _clean_sources(parsed.source)
    app_build = _verified_device_build(
        parsed.app_build, source, benchmark, kind="android-matrix"
    )
    core_sha = app_build.get("coreSHA256")
    if not isinstance(core_sha, str) or not core_sha:
        raise ValueError("Android build record is missing coreSHA256")
    origin_build, origin_record_sha = _verified_origin_build(parsed.origin_build)
    reference_sha = reference_record_sha = None
    if parsed.linux_reference_build is not None:
        reference, reference_record_sha = _verified_binary_record(
            parsed.linux_reference_build
        )
        reference_sha = reference["binarySHA256"]
    peer_inventory = (
        macos_ne_proxy.artifact_inventory(parsed.peer_artifacts)
        if parsed.peer_artifacts is not None
        else None
    )
    frozen = {
        "appSHA256": app_build["binarySHA256"],
        "appRecordSHA256": sha256(parsed.app_build),
        "generatorSHA256": app_build.get("generatorSHA256"),
        "udpPublisherSHA256": _verified_publisher(app_build.get("udpPublisher")),
        "realmPublisherSHA256": _verified_publisher(app_build.get("realmPublisher")),
        "originSHA256": origin_build["binarySHA256"],
        "originRecordSHA256": origin_record_sha,
        "image": parsed.image,
        "revision": parsed.revision,
        "serial": parsed.serial,
        "lan": parsed.lan,
        "phone": parsed.phone,
        "geo": geo_digests(parsed.geodata),
        "kernelManifestSHA256": sha256(parsed.kernel_manifest.resolve(strict=True))
        if parsed.kernel_manifest is not None
        else None,
        "referenceSHA256": reference_sha,
        "referenceRecordSHA256": reference_record_sha,
    }
    return _device_bind_fn(frozen, source, benchmark, core_sha, peer_inventory)


def _windows_binding(options):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--source", required=True, type=core_source)
    for flag in ("image", "revision", "package-version", "system-dns"):
        parser.add_argument("--" + flag, required=True)
    for flag in ("origin-build", "generator-build", "geodata", "lab-root"):
        parser.add_argument("--" + flag, required=True, type=Path)
    for flag in ("peer-artifacts", "kernel-manifest", "linux-reference-build"):
        parser.add_argument("--" + flag, type=Path)
    parsed = _parse_device_options(parser, options)
    source, benchmark = _clean_sources(parsed.source)
    generator_build = _verified_device_build(
        parsed.generator_build,
        source,
        benchmark,
        kind="windows-uwp-native-generator",
    )
    core_sha, package_sha, receipt_sha = _verified_windows_package(
        parsed.lab_root, parsed.package_version, source
    )
    origin_build, origin_record_sha = _verified_origin_build(parsed.origin_build)
    reference_sha = reference_record_sha = None
    if parsed.linux_reference_build is not None:
        reference, reference_record_sha = _verified_binary_record(
            parsed.linux_reference_build
        )
        reference_sha = reference["binarySHA256"]
    peer_inventory = (
        macos_ne_proxy.artifact_inventory(parsed.peer_artifacts)
        if parsed.peer_artifacts is not None
        else None
    )
    frozen = {
        "packageVersion": parsed.package_version,
        "packageSHA256": package_sha,
        "packageReceiptSHA256": receipt_sha,
        "generatorSHA256": generator_build["binarySHA256"],
        "generatorRecordSHA256": sha256(parsed.generator_build),
        "originSHA256": origin_build["binarySHA256"],
        "originRecordSHA256": origin_record_sha,
        "image": parsed.image,
        "revision": parsed.revision,
        "systemDNS": parsed.system_dns,
        "geo": geo_digests(parsed.geodata),
        "kernelManifestSHA256": sha256(parsed.kernel_manifest.resolve(strict=True))
        if parsed.kernel_manifest is not None
        else None,
        "referenceSHA256": reference_sha,
        "referenceRecordSHA256": reference_record_sha,
    }
    return _device_bind_fn(frozen, source, benchmark, core_sha, peer_inventory)


def device_binding(platform_name, options, *, weak=False, preflight_only=False):
    """Verify actual device inputs and return a per-window content binding."""
    if platform_name == "macos":
        return _macos_binding(options, weak=weak, preflight_only=preflight_only)
    if platform_name == "android":
        return _android_binding(options)
    if platform_name == "windows-uwp":
        return _windows_binding(options)
    raise ValueError(f"unsupported device platform: {platform_name}")
