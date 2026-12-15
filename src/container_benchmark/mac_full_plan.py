"""Resource-free manifests for the Mac 1 Gbps MITM/JS pressure workload.

This workload deliberately has its own version.  A manifest is a plan, never
evidence that a peer, packet path, scheduler or processing mode has worked.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from fractions import Fraction

from .memory_policy import MEMORY_LIMIT_BYTES as MEMORY_LIMIT_BYTES

SCHEMA_VERSION = 1
WORKLOAD_VERSION = "mac-compound-http-https-udp-1000-mitm-js-ne-v1"
WEAK_WORKLOAD_VERSION = "apple-ne-weak-mitm-js-v1"
WEAK_ACCEPTANCE_SCOPE = "macOS Network Extension weak-network memory"
WEAK_NETWORK = {
    "cleanSeconds": 20,
    "weakSeconds": 60,
    "recoverySeconds": 30,
    "holdMilliseconds": 2000,
    "readBytesPerSecond": 32768,
    "repeatSeconds": 10,
}
PACKET_PATH = "macos-ne-utun"
ACCEPTANCE_SCOPE = "macOS Network Extension with real utun"
LINUX_PACKET_PATH = "linux-real-tun"
OPENWRT_PACKET_PATH = "openwrt-25-lan-tun"
LINUX_PATHS = (LINUX_PACKET_PATH, OPENWRT_PACKET_PATH)
LINUX_ACCEPTANCE_SCOPE = "linux-cli-lan-tun-mitm-js-v2"
ANDROID_PACKET_PATH = "android-vpnservice-real-tun"
ANDROID_ACCEPTANCE_SCOPE = (
    "Android physical VpnService with a protected Ethernet underlay"
)
WINDOWS_PACKET_PATH = "windows-uwp"
WINDOWS_ACCEPTANCE_SCOPE = "Windows UWP VPN with native WinRT packet callbacks"
ACCEPTANCE_SCOPES = {
    PACKET_PATH: ACCEPTANCE_SCOPE,
    LINUX_PACKET_PATH: LINUX_ACCEPTANCE_SCOPE,
    OPENWRT_PACKET_PATH: "OpenWrt 25 LAN gateway with a Core-owned raw-IP TUN",
    WINDOWS_PACKET_PATH: WINDOWS_ACCEPTANCE_SCOPE,
    ANDROID_PACKET_PATH: ANDROID_ACCEPTANCE_SCOPE,
}
PROCESSING_MODES = ("js", "mixed")
ACTUAL_SEND_ACCOUNTING = "actual-sent-v2"
HTTP_FAMILIES = ("http-plain", "https-h1", "https-h2")
ACTIVE_SECONDS = 60
DRAIN_SECONDS = 10
RATE_MBPS = 1000
HTTP_BODY_BYTES = 65536
UDP_PAYLOAD_BYTES = 1200
GROUPS_PER_ROUND = 5
MAX_PRODUCTION_CANDIDATES = 20
BUILD_IDENTITY_FIELDS = (
    "coreSourceSHA256",
    "coreBinarySHA256",
    "benchmarkSHA256",
    "inputsSHA256",
)
COMPARISON_CONTEXT_FIELDS = (
    "hostIdentity",
    "architecture",
    "tunKind",
    "generatorSHA256",
    "protocolDefinitionSHA256",
    "peerIdentity",
    "candidatePorts",
    "hopSelection",
    "originsIdentity",
    "quotas",
    "dnsIdentity",
    "geodataIdentity",
    "addressFamily",
    "queueIdentity",
    "environmentIdentity",
)


def digest(value: object) -> str:
    """Hash canonical public metadata; callers must keep secrets out of it."""
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def window_id(profile_id: str, processing_mode: str) -> str:
    if not isinstance(profile_id, str) or not profile_id or "::" in profile_id:
        raise ValueError("profile ID must be a nonempty unambiguous string")
    if processing_mode not in PROCESSING_MODES:
        raise ValueError("Mac full pressure requires js or mixed processing")
    return f"{profile_id}::{processing_mode}"


def uses_actual_sends(manifest: dict) -> bool:
    return manifest.get("policy", {}).get("senderAccounting") == ACTUAL_SEND_ACCOUNTING


def planned_udp_packets(workload: dict) -> int:
    if not workload["udpApplicable"]:
        return 0
    interval = workload["pacing"]["udpIntervalNS"]
    return 2 * (
        workload["activeSeconds"]
        * 10**9
        * interval["denominator"]
        // (2 * interval["numerator"])
    )


def _ratio(value: Fraction | int) -> dict:
    value = Fraction(value)
    return {"numerator": value.numerator, "denominator": value.denominator}


def _ceil(value: Fraction) -> int:
    return -(-value.numerator // value.denominator)


def workload(
    udp_capable: bool, udp_destinations: int = 64, *, weak_network=False
) -> dict:
    """Keep equal family bandwidth even when TCP-only flow counts differ."""
    if (
        type(udp_capable) is not bool
        or type(udp_destinations) is not int
        or udp_destinations not in (1, 64)
    ):
        raise ValueError("explicit UDP capability and original 1/64 targets required")
    family_ids = HTTP_FAMILIES + (("udp",) if udp_capable else ())
    flows = (16, 16, 16, 16) if udp_capable else (24, 20, 20)
    rate, active, dns_qps = (100, 110, 100) if weak_network else (RATE_MBPS, 60, 1000)
    family_rate = Fraction(rate, len(family_ids))
    families = []
    for family, count in zip(family_ids, flows, strict=True):
        families.append(
            {
                "family": family,
                "flows": count,
                "rateMbps": _ratio(family_rate),
                "cells": [
                    {
                        "direction": direction,
                        "cnBranch": branch,
                        "flows": count // 4,
                        "rateMbps": _ratio(family_rate / 4),
                    }
                    for direction in ("up", "down")
                    for branch in ("hit", "miss")
                ],
            }
        )
    http_rate = family_rate * 3
    interval = Fraction(HTTP_BODY_BYTES * 8 * 1000, http_rate)
    return {
        "rateMbps": rate,
        "activeSeconds": active,
        "drainSeconds": DRAIN_SECONDS,
        "flows": 64,
        "httpBodyBytes": HTTP_BODY_BYTES,
        "udpPayloadBytes": UDP_PAYLOAD_BYTES,
        "udpApplicable": udp_capable,
        "udpDestinationsPerAssociation": udp_destinations if udp_capable else None,
        "families": families,
        "dns": {"qps": dns_qps, "uniqueQueries": active * dns_qps, "route": "DIRECT"},
        "pacing": {
            "subdivisions": 16,
            "clock": "exact-rational-independent-admission",
            "httpAggregateIntervalNS": _ratio(interval),
            "httpPlannedAttempts": _ceil(Fraction(active * 10**9, interval)),
            "udpIntervalNS": _ratio(UDP_PAYLOAD_BYTES * 8 * 1000 / family_rate)
            if udp_capable
            else None,
            "httpBusyBackpressureAllowed": True,
            "ownerModel": "business-pacer-plus-independent-dns-runtime",
            "ownerScheduling": "ordinary-qos",
        },
    }


def manifest_for_profile(
    profile,
    processing_mode: str,
    *,
    group_id=1,
    execution_round=None,
    packet_path=PACKET_PATH,
    weak_network=False,
) -> dict:
    from .pressure_planning import protocol_family

    identifier = window_id(profile.name, processing_mode)
    if type(group_id) is not int or group_id < 1:
        raise ValueError("group ID must be positive")
    if execution_round is None:
        execution_round = (group_id - 1) // GROUPS_PER_ROUND + 1
    if type(execution_round) is not int or execution_round < 1:
        raise ValueError("execution round must be positive")
    if packet_path not in ACCEPTANCE_SCOPES or (
        weak_network and packet_path != PACKET_PATH
    ):
        raise ValueError("full workload requires a supported real TUN path")
    case = deepcopy(profile.case or {})
    udp_capable = "udp" in profile.modes
    vision = case.get("vision") is True
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": "PLANNED_NOT_MEASURED",
        "workloadVersion": WEAK_WORKLOAD_VERSION if weak_network else WORKLOAD_VERSION,
        "windowID": identifier,
        "profileID": profile.name,
        "protocolFamily": protocol_family(profile),
        "processingMode": processing_mode,
        "groupID": group_id,
        "executionRound": execution_round,
        "packetPath": packet_path,
        "acceptanceScope": WEAK_ACCEPTANCE_SCOPE
        if weak_network
        else ACCEPTANCE_SCOPES[packet_path],
        "processing": {
            "mitm": True,
            "js": True,
            "nativeRules": processing_mode == "mixed",
            "selectionURL": "U0",
            "order": ["native", "js"] if processing_mode == "mixed" else ["js"],
            "finalBytesCountedOnce": True,
        },
        "profile": {
            "backend": profile.backend,
            "case": case,
            "originalModes": list(profile.modes),
            "udpDestinations": profile.udp_destinations,
            "note": profile.note,
        },
        "workload": workload(
            udp_capable, profile.udp_destinations, weak_network=weak_network
        ),
        **({"weakNetwork": deepcopy(WEAK_NETWORK)} if weak_network else {}),
        "coverage": {
            "visionUpstreamTLS13Required": vision,
            "visionDirectModeInferred": False,
            "nativeMPTCP": "DARWIN_FALLBACK_REQUIRES_WITNESS"
            if packet_path == PACKET_PATH
            else "WINDOWS_CAPABILITY_REQUIRES_WITNESS"
            if packet_path == WINDOWS_PACKET_PATH
            else "ANDROID_NEGOTIATION_REQUIRES_WITNESS"
            if packet_path == ANDROID_PACKET_PATH
            else "LINUX_NEGOTIATION_REQUIRES_WITNESS",
            "nativeTCPBrutal": "UNAVAILABLE_ON_DARWIN"
            if packet_path == PACKET_PATH
            else "UNAVAILABLE_ON_WINDOWS"
            if packet_path == WINDOWS_PACKET_PATH
            else "ANDROID_SOCKET_REQUIRES_WITNESS"
            if packet_path == ANDROID_PACKET_PATH
            else "LINUX_SOCKET_REQUIRES_WITNESS",
            "remoteMPTCPOrBrutal": "SCENARIO_SPECIFIC_EVIDENCE_REQUIRED",
            "hysteriaQUICBrutal": "RETAIN_PROFILE_BEHAVIOR",
            "hop": "ACTUAL_CANDIDATE_AND_TRAFFIC_EVIDENCE_REQUIRED",
        },
        "policy": {
            "senderAccounting": ACTUAL_SEND_ACCOUNTING,
            **(
                {}
                if weak_network
                else {"minimumEffectiveMbps": 800, "maximumWeightedUDPLoss": 0.01}
            ),
            **(
                {"networkExtensionPhysFootprintMaximumBytes": MEMORY_LIMIT_BYTES}
                if packet_path == PACKET_PATH
                else {}
            ),
            "maximumCandidatePorts": 50,
            "maximumProductionCandidatesPerWindow": MAX_PRODUCTION_CANDIDATES,
        },
        "identity": {},
        "comparisonContext": {},
    }


def build_plan(profiles=None, *, packet_path=PACKET_PATH, weak_network=False) -> dict:
    """Expand the current shared catalogue; importing this module does no work."""
    from .matrix_schedule import schedule
    from .pressure_catalog import catalogue
    from .pressure_planning import profile_batches, protocol_family

    selected = list(catalogue().values())
    requested = None if profiles is None else [profile.name for profile in profiles]
    if requested is not None and (
        not requested or len(set(requested)) != len(requested)
    ):
        raise ValueError("plan requires a nonempty unique profile selection")
    groups, manifests = [], []
    for group_id, profiles_in_group in enumerate(
        profile_batches(selected, isolated_at_end=False), 1
    ):
        group_windows = [
            manifest_for_profile(
                profile,
                mode,
                group_id=group_id,
                packet_path=packet_path,
                weak_network=weak_network,
            )
            for profile in profiles_in_group
            for mode in PROCESSING_MODES
        ]
        manifests.extend(group_windows)
        groups.append(
            {
                "groupID": group_id,
                "executionRound": (group_id - 1) // GROUPS_PER_ROUND + 1,
                "protocolFamily": protocol_family(profiles_in_group[0]),
                "profileIDs": [profile.name for profile in profiles_in_group],
                "windowIDs": [row["windowID"] for row in group_windows],
            }
        )
    groups, manifests, rounds = schedule(groups, manifests, packet_path, requested)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": "PLAN_ONLY_NOT_EXECUTED",
        "workloadVersion": WEAK_WORKLOAD_VERSION if weak_network else WORKLOAD_VERSION,
        "scheduleVersion": "matrix-v1",
        "counts": {
            "profilesIncludingDirect": len(manifests) // 2,
            "proxyProfiles": sum(r["profileID"] != "direct" for r in manifests) // 2,
            "udpCapableIncludingDirect": sum(
                r["workload"]["udpApplicable"] for r in manifests
            )
            // 2,
            "tcpOnly": sum(not r["workload"]["udpApplicable"] for r in manifests) // 2,
            "physicalPrimaryWindows": len(manifests),
            "groups": len(groups),
            "executionRounds": len(rounds),
            "visionCoverageAliases": sum(
                row["coverage"]["visionUpstreamTLS13Required"] for row in manifests
            ),
        },
        "groups": groups,
        "rounds": rounds,
        "windows": manifests,
    }


def bind_manifest(manifest: dict, *, identity: dict, comparison_context: dict) -> dict:
    """Bind frozen public inputs without reading files or preparing resources."""
    validate_manifest(manifest)
    if set(identity) != set(BUILD_IDENTITY_FIELDS) or not all(
        is_sha256(identity[key]) for key in BUILD_IDENTITY_FIELDS
    ):
        raise ValueError(
            "four exact frozen source/build/benchmark/input hashes required"
        )
    if (
        not valid_comparison_context(comparison_context)
        or comparison_context["tunKind"] != manifest["packetPath"]
    ):
        raise ValueError(
            "complete comparison context for the declared real TUN required"
        )
    result = deepcopy(manifest)
    result["identity"] = deepcopy(identity)
    result["comparisonContext"] = deepcopy(comparison_context)
    return result


def valid_comparison_context(context: object) -> bool:
    if not isinstance(context, dict) or not all(
        field in context and context[field] is not None
        for field in COMPARISON_CONTEXT_FIELDS
    ):
        return False
    if context["architecture"] not in ("arm64", "x86_64"):
        return False
    if (
        context["addressFamily"] != 4
        or not isinstance(context["tunKind"], str)
        or context["tunKind"] not in ACCEPTANCE_SCOPES
    ):
        return False
    return all(context[field] != "" for field in COMPARISON_CONTEXT_FIELDS)


def validate_manifest(manifest: dict) -> None:
    if manifest.get("schemaVersion") != SCHEMA_VERSION:
        raise ValueError("unsupported Mac full manifest schema")
    version = manifest.get("workloadVersion")
    weak = version == WEAK_WORKLOAD_VERSION
    if version not in (WORKLOAD_VERSION, WEAK_WORKLOAD_VERSION):
        raise ValueError("different workload cannot inherit Mac full qualification")
    if (weak and manifest.get("weakNetwork") != WEAK_NETWORK) or (
        not weak and "weakNetwork" in manifest
    ):
        raise ValueError(
            "weak network requires the frozen timing and slow-read profile"
        )
    policy = manifest.get("policy", {})
    if not isinstance(policy, dict) or not uses_actual_sends(manifest):
        raise ValueError("unsupported Mac full sender accounting policy")
    if manifest.get("windowID") != window_id(
        manifest.get("profileID"), manifest.get("processingMode")
    ):
        raise ValueError("window identity does not match profile and processing mode")
    profile = manifest.get("profile", {})
    expected = workload(
        "udp" in profile.get("originalModes", []),
        profile.get("udpDestinations"),
        weak_network=weak,
    )
    if manifest.get("workload") != expected:
        raise ValueError("workload differs from the exact versioned family quotas")
    packet_path = manifest.get("packetPath")
    if (
        not isinstance(packet_path, str)
        or packet_path not in ACCEPTANCE_SCOPES
        or (weak and packet_path != PACKET_PATH)
        or manifest.get("acceptanceScope")
        != (WEAK_ACCEPTANCE_SCOPE if weak else ACCEPTANCE_SCOPES[packet_path])
    ):
        raise ValueError("full workload requires its declared real TUN path")
    mode = manifest["processingMode"]
    if manifest.get("processing") != {
        "mitm": True,
        "js": True,
        "nativeRules": mode == "mixed",
        "selectionURL": "U0",
        "order": ["native", "js"] if mode == "mixed" else ["js"],
        "finalBytesCountedOnce": True,
    }:
        raise ValueError("processing contract differs from the selected mode")


def scope_digest(manifest: dict) -> str:
    """Candidate-independent, processing-specific optimization/reference scope."""
    validate_manifest(manifest)
    return digest(
        {
            key: manifest[key]
            for key in (
                "workloadVersion",
                "windowID",
                "profile",
                "processing",
                "workload",
                "packetPath",
                "comparisonContext",
            )
        }
        | {"inputsSHA256": manifest.get("identity", {}).get("inputsSHA256")}
        | {"senderAccounting": manifest["policy"]["senderAccounting"]}
    )
