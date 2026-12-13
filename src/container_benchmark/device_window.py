"""Shared real-device input binding, route witnesses and owner receipts."""

from __future__ import annotations

from pathlib import Path

from . import mac_full_runtime
from .inputs import sha256, source_identity
from .mac_driver import _json, verify_inputs
from .mac_full_collect import _device_dns_origin
from .mac_full_peer import observe_native_hop_ports, observe_peer_window
from .mac_full_plan import ANDROID_PACKET_PATH, build_plan
from .native_load_generator_build import COMMON, shared_sources
from .paths import BENCHMARK_ROOT
from .port_budget import validate_profile_ports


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
    build = _json(build_path)
    if (
        build["source"] != source_identity(source)
        or build["benchmarkSource"] != source_identity(BENCHMARK_ROOT)
        or build["profile"] != "release"
        or build["builderJoinedBeforeLoad"] is not True
        or build["sharedSources"] != shared_sources(COMMON)
        or sha256(Path(build["binaryPath"])) != build["binarySHA256"]
        or not all(
            build["fixtureSources"].get("src/" + name) == checksum
            for name, checksum in build["sharedSources"].items()
        )
    ):
        raise ValueError("device build does not match the selected source or generator")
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
