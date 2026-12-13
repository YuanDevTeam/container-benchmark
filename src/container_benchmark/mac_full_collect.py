"""Collect public compound evidence from actual, independent owners only.

This module performs no I/O. Preparation describes intent; absent runtime
observations remain None, and neither process exit nor a status label grants a
content, processing, memory, timing or cleanup gate.
"""

from __future__ import annotations

import hashlib
import re
from copy import deepcopy

from .mac_full_plan import (
    ACTIVE_SECONDS,
    ANDROID_PACKET_PATH,
    BUILD_IDENTITY_FIELDS,
    COMPARISON_CONTEXT_FIELDS,
    DRAIN_SECONDS,
    HTTP_FAMILIES,
    LINUX_PACKET_PATH,
    LINUX_PATHS,
    OPENWRT_PACKET_PATH,
    PACKET_PATH,
    UDP_PAYLOAD_BYTES,
    WINDOWS_PACKET_PATH,
    digest,
    is_sha256,
    valid_comparison_context,
    validate_manifest,
)
from .mac_memory import evaluate as evaluate_memory

_CLOCK_EDGES = (
    ("start", "activeStartNS", "start_mono_ns"),
    ("activeEnd", "activeEndNS", "active_end_mono_ns"),
    ("drainEnd", "drainEndNS", "seal_mono_ns"),
)
# One subdivision of the frozen 16-slots-per-second offer schedule.
_CLOCK_EDGE_MARGIN_NS = 1_000_000_000 // 16


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    return value if isinstance(value, list) else []


def _count(value):
    return type(value) is int and value >= 0


def _flag(value):
    return value if type(value) is bool else None


def _all(values):
    values = list(values)
    return (
        False
        if False in values
        else True
        if values and all(v is True for v in values)
        else None
    )


def _eq(observed, expected):
    return (
        None
        if observed is None
        else type(observed) is type(expected) and observed == expected
    )


def native_tun_verified(tun, extension_pid):
    tun = _mapping(tun)
    if not tun:
        return None
    interface = tun.get("interfaceName")
    counts = [tun.get(key) for key in ("ingressPackets", "egressPackets")]
    return _all(
        [
            _eq(tun.get("kind"), PACKET_PATH),
            isinstance(interface, str)
            and re.fullmatch(r"utun[0-9]+", interface) is not None,
            _count(extension_pid) and extension_pid > 0,
            _eq(tun.get("extensionPID"), extension_pid),
            all(_count(value) and value > 0 for value in counts),
        ]
    )


def _linux_tun_verified(tun, execution, pid):
    if not tun:
        return None
    flags = _mapping(tun.get("fd_before")).get("iff_flags_actual")
    counters = _mapping(tun.get("packet_deltas"))
    if execution.get("packetPath") == OPENWRT_PACKET_PATH:
        router = _mapping(execution.get("routerTun"))
        flags = tun.get("tunFlags")
        fds, counts = tun.get("tunFDs"), tun.get("fwForwardPackets")
        owner = [
            _eq(tun.get("kind"), OPENWRT_PACKET_PATH),
            _flag(execution.get("routerTunVerified")),
            _flag(router.get("verified")),
            _flag(tun.get("verification")),
            _eq(tun.get("routerPID"), pid),
            _eq(router.get("pid"), pid),
            _eq(router.get("fds"), fds),
            isinstance(fds, list)
            and bool(fds)
            and all(_count(fd) and fd > 2 for fd in fds),
            isinstance(counts, list)
            and len(counts) == 4
            and all(_positive_count(v) for v in counts),
        ]
    else:
        borrowed = _mapping(execution.get("borrowedTunFD"))
        fd = borrowed.get("fd")
        owner = [
            _eq(tun.get("kind"), LINUX_PACKET_PATH),
            _flag(execution.get("borrowedTunFDVerified")),
            _flag(borrowed.get("verified")),
            _eq(borrowed.get("pid"), pid),
            _count(fd) and fd > 2 if fd is not None else None,
        ]
    return _all(
        [
            *owner,
            _flag(tun.get("host_tun_preserved")),
            _flag(tun.get("routes_preserved")),
            _flag(tun.get("traffic_seen")),
            # IFF_TUN | IFF_NO_PI with neither TAP nor a multi-queue fd.
            flags & 0x110F == 0x1001 if _count(flags) else None,
            *[
                _count(counters[key]) and counters[key] > 0 if key in counters else None
                for key in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
            ],
        ]
    )


def _linux_memory(process):
    hwm = process.get("proc_vm_hwm_peak_bytes")
    sampled = process.get("sampled_current_max_bytes")
    peak_kind, peak = (
        ("kernel_lifetime", hwm)
        if _count(hwm) and hwm > 0
        else ("sampled_max", sampled)
    )
    available = process.get("memory_available") is True and _count(peak) and peak > 0
    return {
        "available": available,
        "metric": "rss",
        "unit": "bytes",
        "peakKind": peak_kind if available else None,
        "peakBytes": peak if available else None,
        "currentBytes": _mapping(process.get("last_sample")).get("rss")
        if available
        else None,
        "scope": "linux-core-process",
        "pid": process.get("pid"),
        "rssSampledMaxBytes": sampled,
        "observationWindow": process.get("observation_window"),
    }


def _positive_count(value):
    return _count(value) and value > 0 if value is not None else None


def _windows_generator_tun(driver, observed):
    tun, physical = (
        driver.get(key) for key in ("tunnelInterfaceIndex", "physicalInterfaceIndex")
    )
    return _all(
        [
            _eq(driver.get("packetPath"), WINDOWS_PACKET_PATH),
            _flag(observed.get("nativeTunVerified")),
            _positive_count(tun),
            _positive_count(physical),
            tun != physical if tun is not None and physical is not None else None,
        ]
    )


def _windows_origin_joined(origin, driver_manifest, branch):
    lifecycle = _mapping(origin.get("nativeOwnerLifecycle"))
    expected_ipv4 = _mapping(driver_manifest.get("businessOriginIPv4")).get(branch)
    return _all(
        [
            _flag(origin.get("started")),
            _flag(origin.get("joined")),
            _eq(origin.get("ipv4"), expected_ipv4),
            is_sha256(origin["binarySHA256"])
            if isinstance(origin.get("binarySHA256"), str)
            else None,
            _flag(_mapping(origin.get("container")).get("joined")),
            _joined_cleanup(origin.get("serverCleanup"), allow_truncated_logs=True),
            _eq(lifecycle.get("schema_version"), 1),
            _eq(lifecycle.get("run_id"), driver_manifest.get("runID")),
            _flag(lifecycle.get("joined")),
            _flag(lifecycle.get("normal_signal_exit")),
            _flag(lifecycle.get("no_host_network_mutation")),
        ]
    )


def _device_dns_origin(receipt, prepared, manifest, sent):
    carrier = _mapping(prepared.get("dnsCarrier"))
    android = manifest.get("path") == ANDROID_PACKET_PATH
    upstream = carrier.get("backendAddress" if android else "frontAddress")
    address = upstream[0] if isinstance(upstream, list) and len(upstream) == 2 else None
    return _all(
        [
            _eq(
                carrier.get("kind"),
                "android-owned-dns-origin-v1" if android else "wsl-owned-dns-origin-v1",
            ),
            _eq(receipt.get("schemaVersion"), 1),
            # The unchanged shared fixture identifies its own accounting format.
            _eq(receipt.get("kind"), "linux-owned-dns-origin-v1"),
            _eq(receipt.get("runID"), manifest.get("runID")),
            _eq(
                receipt.get("nonce"), _mapping(manifest.get("compound")).get("dnsNonce")
            ),
            _eq(receipt.get("sourceIPv4"), carrier.get("sourceIPv4")),
            _eq(receipt.get("listenIPv4"), address),
            _eq(
                receipt.get("listenPort"),
                _mapping(manifest.get("compound")).get("dnsServerPort"),
            ),
            _flag(receipt.get("stoppedByOwner")),
            _flag(receipt.get("normalExit")),
            _eq(receipt.get("pressurePreflightReceived"), 1),
            _eq(receipt.get("pressurePreflightReplied"), 1),
            _count(sent) if sent is not None else None,
            *[
                _eq(receipt.get(key), sent)
                for key in ("pressureReceived", "pressureUnique", "pressureReplied")
            ],
            _zero(
                receipt,
                "duplicatePressureQueries",
                "wrongSourceQueries",
                "invalidQueries",
                "socketErrors",
                "shortSends",
            ),
        ]
    )


def _http_admission(row):
    if row.get("httpAdmissionPolicy") != "complete-body-boundary-v2":
        return None
    fields = (
        "attemptedRequests",
        "requests",
        "boundaryNotAdmittedRequests",
        "failedBeforeAdmissionRequests",
        "submittedBodyBytes",
        "sentBodyBytes",
        "boundaryNotAdmittedBodyBytes",
        "failedBeforeAdmissionBodyBytes",
        "attemptFailures",
        "errorCount",
    )
    if (
        not all(_count(row.get(key)) for key in fields)
        or "lastBoundaryNotAdmitted" not in row
    ):
        return None
    (
        attempted,
        admitted,
        boundary,
        failed,
        submitted,
        sent,
        partial,
        failed_body,
        failures,
        errors,
    ) = (row[key] for key in fields)
    if (
        attempted != admitted + boundary + failed
        or submitted != sent + partial + failed_body
        or failures != errors
        or failures < failed
        or failures != 0
        or failed != 0
        or failed_body > failed * 65536
        or boundary > 1
    ):
        return False
    last = row["lastBoundaryNotAdmitted"]
    if boundary == 0:
        return partial == 0 and last is None
    last = _mapping(last)
    started, finished, sequence = (
        last.get(key) for key in ("startedOffsetNS", "finishedOffsetNS", "sequence")
    )
    phase = last.get("activeBoundaryPhase")
    phase_valid = (
        _all(
            [
                partial == 0,
                _eq(last.get("headerCommitted"), False),
                _eq(last.get("uploadActiveBoundary"), False),
            ]
        )
        if phase in ("connect", "head")
        else _all(
            [
                _eq(row.get("direction"), "up"),
                _eq(last.get("headerCommitted"), True),
                _eq(last.get("uploadActiveBoundary"), True),
            ]
        )
        if phase == "body"
        else False
    )
    return _all(
        [
            row.get("direction") in ("up", "down"),
            phase_valid,
            partial < 65536,
            _eq(last.get("sentBodyBytes"), partial),
            _count(sequence) and sequence < 262144,
            _count(started) and started < 60_000_000_000,
            _count(finished) and 60_000_000_000 <= finished <= 70_000_000_000,
            *[
                _eq(last.get(key), expected)
                for key, expected in (
                    ("bodySubmissionComplete", False),
                    ("protocolComplete", False),
                    ("complete", False),
                    ("finalValid", False),
                )
            ],
            *[
                key in last and last[key] is None
                for key in ("responseStatus", "originReceipt")
            ],
            isinstance(last.get("error"), str) and bool(last["error"]),
            _zero(
                last,
                "rawReceivedBytes",
                "verifiedFinalActiveBytes",
                "deliveredBodyBytes",
            ),
        ]
    )


def _build_eligibility(value):
    """Keep instrumentation distinct from a source-verified production build."""
    wrapper = _mapping(value)
    record = _mapping(wrapper.get("record"))
    result = {
        "verified": _flag(wrapper.get("verified")),
        "diagnosticOnly": _flag(wrapper.get("diagnosticOnly")),
        "httpDiagnostics": _flag(record.get("httpDiagnostics")),
        "diagnosticSymbols": _flag(record.get("diagnosticSymbols")),
        "joined": _flag(record.get("joined")),
    }
    diagnostics = [
        result[key]
        for key in ("diagnosticOnly", "httpDiagnostics", "diagnosticSymbols")
    ]
    if any(value is True for value in diagnostics) or any(
        result[key] is False for key in ("verified", "joined")
    ):
        production = False
    elif (
        result["verified"] is True
        and result["joined"] is True
        and all(value is False for value in diagnostics)
    ):
        production = True
    else:
        production = None
    return result | {"productionBuild": production}


def _sum(rows, key):
    values = [row.get(key) for row in rows]
    return sum(values) if values and all(_count(value) for value in values) else None


def _zero(row, *keys):
    return _all(_eq(row.get(key), 0) for key in keys)


def _public(value):
    """Defensive export for public metadata, never a private input serializer."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            # Native GeoData witnesses use integer address-family keys (4/6).
            # Canonical JSON object keys keep in-memory and loaded inputs equal.
            key = str(key)
            normalized = key.lower().replace("_", "")
            private = any(
                word in normalized
                for word in ("password", "privatekey", "controltoken")
            ) or normalized in (
                "token",
                "secret",
                "authorization",
                "cabundle",
                "certificatepem",
            )
            if private and not normalized.endswith("sha256"):
                continue
            result[key] = _public(item)
        return result
    if isinstance(value, (list, tuple)):
        return [_public(item) for item in value]
    if value is None or type(value) in (str, int, float, bool):
        if isinstance(value, str) and "PRIVATE KEY-----" in value:
            return "<private-material-excluded>"
        return value
    return None


def _without_missing(value):
    if isinstance(value, dict):
        return {
            key: _without_missing(item)
            for key, item in value.items()
            if item is not None
        }
    if isinstance(value, list):
        return [_without_missing(item) for item in value]
    return value


def _dependency_identity(value):
    """Keep dependency behavior/artifacts while removing execution locations."""
    if not isinstance(value, dict):
        return None
    result = {}
    for key, item in value.items():
        normalized = key.lower().replace("_", "").replace("-", "")
        if any(
            word in normalized
            for word in (
                "path",
                "cache",
                "timestamp",
                "elapsed",
                "duration",
                "checkedat",
                "fetchedat",
                "createdat",
            )
        ):
            continue
        if isinstance(item, dict):
            nested = _dependency_identity(item)
            if nested:
                result[key] = nested
        elif isinstance(item, list) and all(isinstance(row, dict) for row in item):
            nested = [_dependency_identity(row) for row in item]
            if any(nested):
                result[key] = nested
        elif "sha256" in normalized or normalized in (
            "sha",
            "commit",
            "revision",
            "tag",
            "tagname",
            "version",
            "runtimeversion",
            "repository",
            "repo",
            "url",
            "source",
            "peer",
            "backend",
            "official",
            "officialreleasebinary",
            "target",
            "architecture",
            "buildflags",
            "toolchain",
            "rustc",
            "compiler",
            "asset",
            "name",
        ):
            if isinstance(item, str) and item.startswith("/"):
                continue
            result[key] = _public(item)
        elif normalized in ("cargocommand", "buildcommand") and isinstance(item, list):
            result[key] = [
                "<owned-path>"
                if isinstance(argument, str) and argument.startswith("/")
                else re.sub(r"(?<==)/[^\s]+", "<owned-path>", argument)
                if isinstance(argument, str)
                else argument
                for argument in item
            ]
    return result or None


def public_record(record):
    """Export a fixed report surface; raw runtime inputs/logs never escape."""
    return _public(
        {
            key: deepcopy(record[key])
            for key in (
                "schemaVersion",
                "workloadVersion",
                "runID",
                "windowID",
                "profileID",
                "processingMode",
                "executionStatus",
                "preflightOnly",
                "diagnosticCheck",
                "acceptance",
                "evidence",
                "acceptanceManifest",
                "referenceStatus",
                "errorKind",
                "actualExecutionContext",
            )
            if key in record
        }
    )


def semantic_inputs(planmanifest, prepared, build_record):
    """Stable public workload identity; private material hashes stay per-run.

    Ports and complete GeoData identities remain fixed. Driver UUIDs, endpoint
    addresses, control tokens and ephemeral TLS material are intentionally not
    claimed identical across distinct executions. Actual material hashes are
    separately bound in actualExecutionContext.
    """
    build = _mapping(build_record.get("record", build_record))
    return {
        "schemaVersion": 1,
        "meaning": "public-semantic-workload-inputs-v1",
        "workloadVersion": planmanifest["workloadVersion"],
        "profileID": planmanifest["profileID"],
        "profile": _public(planmanifest["profile"]),
        "profileSHA256": digest(planmanifest["profile"]),
        "processing": deepcopy(planmanifest["processing"]),
        "processingMode": planmanifest["processingMode"],
        **(
            {"httpPluginSHA256": prepared["httpPluginSHA256"]}
            if prepared.get("httpPluginSHA256") is not None
            else {}
        ),
        "workload": deepcopy(planmanifest["workload"]),
        "geoData": _public(prepared.get("geoData")),
        "ports": deepcopy(prepared.get("ports")),
        "proxyPorts": deepcopy(prepared.get("proxyPorts")),
        "dnsBackend": _public(prepared.get("dnsBackend")),
        **(
            {"udpSourceBasePort": prepared["udpSourceBasePort"]}
            if "udpSourceBasePort" in prepared
            else {}
        ),
        "fixtureSources": deepcopy(build.get("fixtureSources")),
        "rewriteOracle": {
            "selectionURL": "U0",
            "path": "/v1/data/{driverWindowID}/{flow}/{sequence}",
            "original": "a*65536",
            "native": "b*65536",
            "final": "c*65536",
            "pureJS": "a-to-c/js-v1",
            "mixed": "a-to-b-to-c/native-v1>js-v1",
            "requestPhase": "POST",
            "responsePhase": "GET",
        },
    }


def bind_window(planmanifest, prepared, build_record, core_binary_sha256, run_record):
    """Return a fresh bound public manifest, preserving exact per-run hashes."""
    validate_manifest(planmanifest)
    if not is_sha256(core_binary_sha256):
        raise ValueError("actual client Core SHA256 is required")
    prepared, run_record = _mapping(prepared), _mapping(run_record)
    build = _mapping(build_record.get("record", build_record))
    semantic = semantic_inputs(planmanifest, prepared, build_record)
    result = deepcopy(planmanifest)
    identity = {
        "coreSourceSHA256": digest(prepared["source"])
        if prepared.get("source")
        else None,
        "coreBinarySHA256": core_binary_sha256,
        "benchmarkSHA256": digest(prepared["benchmarkSource"])
        if prepared.get("benchmarkSource")
        else None,
        "inputsSHA256": digest(semantic),
    }
    result["identity"] = identity
    environment = _mapping(run_record.get("environment"))
    supplied = _mapping(run_record.get("comparisonContext"))
    driver = _mapping(
        run_record.get(
            "linuxGuest" if planmanifest["packetPath"] in LINUX_PATHS else "driver"
        )
    )
    tun = _mapping(driver.get("tun"))
    windows = planmanifest["packetPath"] == WINDOWS_PACKET_PATH
    target = build.get("target")
    architecture = environment.get("architecture")
    if architecture is None and isinstance(target, str):
        architecture = (
            "arm64"
            if target.startswith(
                ("aarch64-apple-", "aarch64-unknown-linux-", "aarch64-pc-windows-")
            )
            else "x86_64"
            if target.startswith(
                ("x86_64-apple-", "x86_64-unknown-linux-", "x86_64-pc-windows-")
            )
            else None
        )
    peer = _mapping(run_record.get("peer"))
    peer_environment = _mapping(peer.get("environment"))
    origins = _mapping(run_record.get("origins"))
    origin_hashes = {
        branch: _mapping(origins.get(branch)).get("binarySHA256")
        for branch in ("hit", "miss")
    }
    candidates = sorted(set(_rows(run_record.get("candidatePorts"))))
    fixture_sources = _mapping(build.get("fixtureSources"))
    context = {
        "hostIdentity": environment.get("hostIdentity"),
        "architecture": architecture,
        "tunKind": (
            WINDOWS_PACKET_PATH
            if _windows_generator_tun(
                driver, _mapping(_mapping(run_record.get("windowsUwp")).get("identity"))
            )
            is True
            else None
        )
        if windows
        else tun.get("kind"),
        "generatorSHA256": digest(fixture_sources) if fixture_sources else None,
        "protocolDefinitionSHA256": digest(planmanifest["profile"]),
        "peerIdentity": _dependency_identity(peer_environment.get("server"))
        if peer_environment.get("server")
        else {"backend": "direct"}
        if planmanifest["profileID"] == "direct"
        else None,
        "candidatePorts": candidates if "candidatePorts" in run_record else None,
        "hopSelection": _public(prepared.get("proxyPorts")),
        "originsIdentity": origin_hashes
        if all(is_sha256(value) for value in origin_hashes.values())
        else None,
        "quotas": deepcopy(planmanifest["workload"]),
        "dnsIdentity": {
            "backend": _public(prepared.get("dnsBackend")),
            "pressureClientSHA256": fixture_sources.get("src/compound_dns.rs"),
            "businessClientSHA256": fixture_sources.get("src/full_client/dns.rs"),
            "queries": planmanifest["workload"]["dns"]["uniqueQueries"],
            "qps": planmanifest["workload"]["dns"]["qps"],
            "timeoutNS": 2_000_000_000,
            "answerIPv4": "192.0.2.254",
            "names": "unique per-window nonce and sequence; no business target reuse",
        },
        "geodataIdentity": _public(prepared.get("geoData")),
        "addressFamily": 4,
        "queueIdentity": environment.get("queueIdentity"),
        "environmentIdentity": environment.get("environmentIdentity"),
    }
    context.update(
        {
            key: _public(value)
            for key, value in supplied.items()
            if key in COMPARISON_CONTEXT_FIELDS and key != "tunKind"
        }
    )
    result["comparisonContext"] = context
    result["inputIdentityMeaning"] = (
        "semanticInputSHA256; actual frozen private material identity is per execution"
    )
    result["semanticInputSHA256"] = identity["inputsSHA256"]
    result["semanticInputs"] = deepcopy(semantic)
    result["bindingStatus"] = (
        "COMPLETE"
        if all(is_sha256(identity.get(key)) for key in BUILD_IDENTITY_FIELDS)
        and context["tunKind"] == planmanifest["packetPath"]
        and valid_comparison_context(context)
        else "INCOMPLETE"
    )
    result["actualExecutionContext"] = {
        "runID": prepared.get("runID"),
        "windowIdentity": deepcopy(prepared.get("windowIdentity")),
        "actualFrozenInputsSHA256": prepared.get("inputsSHA256"),
        "privateManifestSHA256": prepared.get("manifestSHA256"),
        "originManifestSHA256": prepared.get("originManifestSHA256"),
        "actualMaterialSHA256": _public(_mapping(prepared.get("tls"))),
        **(
            {
                "nativeWSLOrigins": {
                    branch: {
                        key: _mapping(origins.get(branch)).get(key)
                        for key in ("ipv4", "binarySHA256", "sealedReceiptSHA256")
                    }
                    for branch in ("hit", "miss")
                }
            }
            if windows
            else {
                "originVMs": {
                    branch: {
                        key: _mapping(
                            _mapping(origins.get(branch)).get("container")
                        ).get(key)
                        for key in ("name", "ipv4", "image")
                    }
                    for branch in ("hit", "miss")
                }
            }
        ),
        "peerIPv4": peer.get("peerIPv4"),
        "actualDNSCarrier": _public(prepared.get("dnsCarrier")),
        "peerServerEvidence": _public(peer_environment.get("server")),
        "candidatePorts": candidates,
        "buildRecordSHA256": _mapping(run_record.get("build")).get("recordSHA256"),
        "buildEligibility": _build_eligibility(run_record.get("build")),
    }
    return result


def _origin_udp_source_errors(origins, driver_manifest):
    """Attribute only known UDP source failures to their exact frozen window.

    This is a positive failure classifier, never a receipt-validity shortcut:
    HTTP/content/receiver errors and an arbitrary valid=False do not set it.
    """
    token = driver_manifest.get("token")
    token_hash = (
        hashlib.sha256(bytes.fromhex(token)).hexdigest()
        if isinstance(token, str) and is_sha256(token)
        else None
    )
    declared_runs = {
        row.get("cnBranch"): row.get("serverRunID", driver_manifest.get("runID"))
        for row in _rows(driver_manifest.get("origins"))
        if isinstance(row, dict)
    }
    known = {
        "udp_down_write_crossed_active_end",
        "udp_down_write_error",
        "udp_schedule_missed",
    }
    result = {}
    for branch, receipt in origins.items():
        bound = (
            _eq(
                receipt.get("run_id"),
                declared_runs.get(branch, driver_manifest.get("runID")),
            ),
            _eq(receipt.get("window_id"), driver_manifest.get("windowID")),
            _eq(receipt.get("token_sha256"), token_hash),
            _eq(receipt.get("mode"), driver_manifest.get("mode")),
            _eq(receipt.get("allowed_branch"), branch),
        )
        if not all(value is True for value in bound):
            continue
        labels = {
            value
            for value in _rows(receipt.get("errors"))
            if isinstance(value, str) and value in known
        }
        if labels:
            result[branch] = sorted(labels)
    return result


def _actual_origin_receipt_valid(receipt, source_errors, expected_down):
    valid = _flag(receipt.get("valid"))
    if valid is not False:
        return valid
    errors = receipt.get("errors")
    boundary = "udp_down_write_crossed_active_end"
    if (
        not expected_down
        or receipt.get("sealed") is not True
        or receipt.get("preflight_only") is not False
        or _eq(receipt.get("in_flight"), 0) is not True
        or not isinstance(errors, list)
        or not all(isinstance(error, str) for error in errors)
        or not source_errors
        or set(errors) != set(source_errors)
    ):
        return False
    crossed = boundary in errors
    active_end = receipt.get("active_end_mono_ns")
    seal = receipt.get("seal_mono_ns")
    if crossed and (
        receipt.get("state") != "sealed"
        or not _count(active_end)
        or not _count(seal)
        or active_end >= seal
    ):
        return False
    rows = [
        row
        for row in _rows(receipt.get("flows"))
        if isinstance(row, dict)
        and row.get("family") == "udp"
        and row.get("direction") == "down"
        and row.get("branch") == receipt.get("allowed_branch")
    ]
    ids = [row.get("flow") for row in rows]
    if len(ids) != len(expected_down) or any(not _count(value) for value in ids):
        return False
    if set(ids) != expected_down:
        return False
    confirmed = set()
    for row in rows:
        planned, sent, missed, failed = (
            row.get(key)
            for key in (
                "udp_planned",
                "udp_sent",
                "udp_missed_schedule",
                "udp_write_errors",
            )
        )
        if not (
            all(_count(value) for value in (planned, sent, missed, failed))
            and planned > 0
            and planned == sent + missed + failed
        ):
            return False
        if missed:
            confirmed.add("udp_schedule_missed")
        if failed:
            confirmed.add("udp_down_write_error")
        if crossed:
            last = row.get("last_io_mono_ns")
            boundary_bytes = row.get("boundary_uncertain_tx_bytes")
            if (
                sent > 0
                and row.get("tx_bytes") == sent * UDP_PAYLOAD_BYTES
                and _count(last)
                and active_end <= last < seal
                and _count(boundary_bytes)
                and UDP_PAYLOAD_BYTES <= boundary_bytes <= sent * UDP_PAYLOAD_BYTES
                and boundary_bytes % UDP_PAYLOAD_BYTES == 0
            ):
                confirmed.add(boundary)
    return set(errors) == confirmed


def _pacing_window_valid(pacing):
    queues = [
        row.get("queueFull")
        for row in _rows(pacing.get("flows"))
        if isinstance(row, dict)
    ]
    # A full slot queue belongs to producer accounting. A closed channel
    # remains an owner failure and appears only in the aggregate.
    return (
        pacing.get("joined") is True
        and pacing.get("errors") == []
        and len(queues) == 64
        and all(_count(value) for value in queues)
        and _eq(pacing.get("channelErrors"), sum(queues)) is True
    )


def _udp_sender_receipts_valid(sender_rows, expected_up):
    senders = _rows(sender_rows)
    return (
        bool(expected_up)
        and len(senders) == len(expected_up)
        and all(
            isinstance(row, dict)
            and _count(row.get("flow"))
            and row.get("joined") is True
            and _count(row.get("sentPackets"))
            for row in senders
        )
        and {row["flow"] for row in senders} == expected_up
    )


def _observe_actual_dns(evidence, dns):
    planned, sent, skipped, send_errors = (
        dns.get(key) for key in ("scheduled", "sent", "skipped", "send_errors")
    )
    unsent = (
        planned - sent if _count(planned) and _count(sent) and sent <= planned else None
    )
    received_errors = [
        dns.get(key)
        for key in (
            "timed_out",
            "server_failures",
            "refused",
            "invalid_responses",
            "duplicates",
        )
    ]
    evidence.update(
        unsent=unsent,
        sendErrors=send_errors if _count(send_errors) else None,
        skipped=skipped if _count(skipped) else None,
        errors=sum(received_errors)
        if all(_count(value) for value in received_errors)
        else None,
        actualSentAccounting=(
            _eq(planned, 60000) is True
            and _eq(evidence.get("unique"), sent) is True
            and unsent is not None
            and _count(skipped)
            and _count(send_errors)
            and unsent == skipped + send_errors
            and is_sha256(dns.get("seenSHA256"))
        ),
    )


def _origins(client, driver_manifest):
    result, checks = {}, []
    expected_id = driver_manifest.get("windowID")
    token = driver_manifest.get("token")
    token_hash = (
        hashlib.sha256(bytes.fromhex(token)).hexdigest()
        if isinstance(token, str) and is_sha256(token)
        else None
    )
    for outer in _rows(client.get("originReceipts")):
        outer = _mapping(outer)
        branch = outer.get("cnBranch")
        receipt = _mapping(_mapping(outer.get("receipt")).get("receipt"))
        if branch not in ("hit", "miss") or branch in result:
            checks.append(False)
            continue
        result[branch] = receipt
        checks.extend(
            (
                _eq(receipt.get("window_id"), expected_id),
                _eq(receipt.get("token_sha256"), token_hash),
                _eq(receipt.get("mode"), driver_manifest.get("mode")),
                _eq(receipt.get("allowed_branch"), branch),
                _eq(receipt.get("in_flight"), 0),
            )
        )
    shape = set(result) == {"hit", "miss"} if "originReceipts" in client else None
    return result, _all([shape, *checks])


def _common_clock_offset(clock):
    if (
        _eq(clock.get("setupSampleCount"), 7) is not True
        or clock.get("setupComplete") is not True
        or _eq(clock.get("afterWindowSampleCount"), 7) is not True
        or clock.get("afterWindowComplete") is not True
        or _eq(clock.get("sampleCount"), 14) is not True
    ):
        return None
    setup_lower, setup_upper, tail_lower, tail_upper = (
        clock.get(key)
        for key in (
            "offsetLowerNS",
            "offsetUpperNS",
            "afterOffsetLowerNS",
            "afterOffsetUpperNS",
        )
    )
    if not all(
        type(value) is int
        for value in (setup_lower, setup_upper, tail_lower, tail_upper)
    ):
        return None
    lower, upper = max(setup_lower, tail_lower), min(setup_upper, tail_upper)
    return (lower, upper) if lower <= upper else None


def _clock_edge(observation, scheduled, boundary, common_offset):
    observation = _mapping(observation)
    if (
        _eq(observation.get("scheduledNS"), scheduled) is not True
        or _eq(observation.get("originMonoNS"), boundary) is not True
    ):
        return None
    min_edge = scheduled - _CLOCK_EDGE_MARGIN_NS
    max_edge = scheduled + _CLOCK_EDGE_MARGIN_NS
    lower, upper = None, None
    near_offsets = []
    previous_after, previous_send = 0, 0
    for sample in _rows(observation.get("samples")):
        sample = _mapping(sample)
        before, after, receive, send = (
            sample.get(key)
            for key in (
                "localBeforeNS",
                "localAfterNS",
                "remoteReceiveMonoNS",
                "remoteSendMonoNS",
            )
        )
        if (
            not all(_count(value) for value in (before, after, receive, send))
            or not (
                previous_after <= before <= after and previous_send <= receive <= send
            )
            or send - receive > after - before
        ):
            return None
        previous_after, previous_send = after, send
        # Causality bounds the origin event without a constant clock offset.
        if send <= boundary:
            lower = before if lower is None else max(lower, before)
        if receive >= boundary:
            upper = after if upper is None else min(upper, after)
        if min_edge <= before <= after <= max_edge:
            near_offsets.append((send - after, receive - before))
    method = "causal"
    if lower is None or upper is None:
        if (
            (lower is None and upper is None)
            or common_offset is None
            or not near_offsets
        ):
            return None
        # Supply the missing side only with a common offset corroborated at this edge.
        offsets = [common_offset, *near_offsets]
        offset_lower = max(start for start, _ in offsets)
        offset_upper = min(end for _, end in offsets)
        mapped_lower, mapped_upper = boundary - offset_upper, boundary - offset_lower
        lower = mapped_lower if lower is None else max(lower, mapped_lower)
        upper = mapped_upper if upper is None else min(upper, mapped_upper)
        method = "common-offset"
    if not min_edge <= lower <= upper <= max_edge:
        return None
    return {
        "scheduledNS": scheduled,
        "originMonoNS": boundary,
        "lowerNS": lower,
        "upperNS": upper,
        "method": method,
    }


def _clock_window_boundaries(client, origins):
    window = _mapping(client.get("clockWindow"))
    start, active_end, drain_end = (window.get(key) for _, key, _ in _CLOCK_EDGES)
    if not all(_count(value) for value in (start, active_end, drain_end)) or (
        active_end - start != ACTIVE_SECONDS * 10**9
        or drain_end - active_end != DRAIN_SECONDS * 10**9
    ):
        return None
    starts = [_mapping(row) for row in _rows(client.get("originStart"))]
    if len(starts) != 2:
        return None
    started = {
        row.get("cnBranch"): _mapping(row.get("start"))
        for row in starts
        if row.get("cnBranch") in ("hit", "miss")
    }
    if set(started) != {"hit", "miss"}:
        return None
    proof = {}
    max_error = 0
    for origin in origins:
        origin = _mapping(origin)
        branch = origin.get("cnBranch")
        if branch not in ("hit", "miss") or branch in proof:
            return None
        receipt = _mapping(_mapping(origin.get("receipt")).get("receipt"))
        receipt_start, receipt_end, receipt_drain = (
            receipt.get(key) for _, _, key in _CLOCK_EDGES
        )
        sealed_at = receipt.get("sealed_at_mono_ns")
        if (
            receipt.get("sealed") is not True
            or not all(
                _count(value)
                for value in (receipt_start, receipt_end, receipt_drain, sealed_at)
            )
            or receipt_end - receipt_start != ACTIVE_SECONDS * 10**9
            or receipt_drain - receipt_end != DRAIN_SECONDS * 10**9
            or sealed_at < receipt_drain
        ):
            return None
        observed = _mapping(origin.get("clockBoundaries"))
        common_offset = _common_clock_offset(_mapping(origin.get("clock")))
        edges = {}
        for edge, local_key, origin_key in _CLOCK_EDGES:
            boundary = receipt[origin_key]
            if _eq(started[branch].get(origin_key), boundary) is not True:
                return None
            bound = _clock_edge(
                observed.get(edge), window[local_key], boundary, common_offset
            )
            if bound is None:
                return None
            edges[edge] = bound
            max_error = max(
                max_error,
                abs(bound["lowerNS"] - bound["scheduledNS"]),
                abs(bound["upperNS"] - bound["scheduledNS"]),
            )
        proof[branch] = edges
    return {"origins": proof, "maxErrorNS": max_error}


def _clock(client):
    origins = _rows(client.get("originReceipts"))
    has_clock_window = "clockWindow" in client
    checks = []
    requires_clock_window = False
    for row in origins:
        origin = _mapping(row)
        clock = _mapping(origin.get("clock"))
        requires_clock_window |= (
            "clockBoundaries" in origin
            or clock.get("afterOffsetLowerNS") is not None
            or clock.get("afterOffsetUpperNS") is not None
        )
        lower, upper = clock.get("offsetLowerNS"), clock.get("offsetUpperNS")
        bounded = lower <= upper if type(lower) is int and type(upper) is int else None
        checks.extend(
            (
                _flag(clock.get("available")),
                _eq(clock.get("setupSampleCount"), 7),
                _flag(clock.get("setupComplete")),
                bounded,
                _count(clock.get("uncertaintyNS"))
                if "uncertaintyNS" in clock
                else None,
            )
        )
        if not has_clock_window:
            samples = clock.get("sampleCount")
            checks.extend(
                (
                    samples == 14 if _count(samples) else None,
                    _eq(clock.get("afterWindowSampleCount"), 7),
                    _flag(clock.get("afterWindowComplete")),
                )
            )
    complete = _all(
        [len(origins) == 2 if "originReceipts" in client else None, *checks]
    )
    if not has_clock_window:
        return (False if requires_clock_window else complete), None
    if complete is not True:
        return False, None
    boundaries = _clock_window_boundaries(client, origins)
    return boundaries is not None, boundaries


def _joined_cleanup(cleanup, *, allow_truncated_logs=False):
    cleanup = _mapping(cleanup)
    processes = _rows(cleanup.get("processes"))
    checks = [_eq(cleanup.get("status"), "STOPPED")]
    for process in processes:
        checks.extend(
            (
                _flag(process.get("joined")),
                process.get("exit_code") in (0, -2, -15)
                if type(process.get("exit_code")) is int
                else None,
                _eq(process.get("output_overflow"), False),
                not any(
                    key in process
                    for key in ("unexpected_exit", "output_capture_error")
                ),
            )
        )
        if not allow_truncated_logs:
            checks.append(_eq(process.get("log_truncated"), False))
    return _all(checks) if processes else None


def _windows_peer_cleanup(peer):
    environment = _mapping(peer.get("environment"))
    cleanup = _mapping(environment.get("server_cleanup"))
    if peer.get("container"):
        return _all(
            [
                _flag(_mapping(peer.get("container")).get("joined")),
                _joined_cleanup(cleanup, allow_truncated_logs=True),
            ]
        )
    processes = _rows(cleanup.get("processes"))
    snapshots = _mapping(peer.get("snapshots"))
    before = _rows(_mapping(snapshots.get("before")).get("processes"))
    after = _rows(_mapping(snapshots.get("after")).get("processes"))
    if not processes or not before or not after:
        return None
    return _all(
        [
            _eq(cleanup.get("status"), "STOPPED"),
            _flag(cleanup.get("joined")),
            len(processes) == len(before) == len(after) and before == after,
            *[
                _all(
                    [
                        _flag(process.get("joined")),
                        _eq(process.get("exited_before_close"), False),
                        _eq(process.get("forced_signals"), []),
                        process.get("exit_code") in (0, -2, -15)
                        if type(process.get("exit_code")) is int
                        else None,
                    ]
                )
                for process in processes
            ],
        ]
    )


def _owner_receipt(receipt, role):
    receipt = _mapping(receipt)
    if not receipt:
        return None
    return _all(
        [
            _eq(receipt.get("schemaVersion"), 1),
            _eq(receipt.get("kind"), "qos"),
            _eq(receipt.get("ownerRole"), role),
            _flag(receipt.get("healthy")),
            _flag(receipt.get("cleanupReturned")),
            _eq(receipt.get("nativePolicyRequested"), False),
            _eq(receipt.get("selfPortAcquired"), False),
        ]
    )


def _cpu(usage, wall):
    usage = _mapping(usage)
    user, system = usage.get("userCPUMicros"), usage.get("systemCPUMicros")
    total = (user + system) / 1_000_000 if _count(user) and _count(system) else None
    return {
        "userCPUSeconds": user / 1_000_000 if _count(user) else None,
        "systemCPUSeconds": system / 1_000_000 if _count(system) else None,
        "totalCPUSeconds": total,
        "actualWallSeconds": wall,
        "averagePercentOfOneCPU": 100 * total / wall
        if total is not None and type(wall) in (int, float) and wall > 0
        else None,
        "referenceOnly": True,
        "normalization": "actual owner duration only; never the configured 60 seconds",
    }


def _hop_identity(packet_path):
    from . import mac_native_hop as hop

    if packet_path == OPENWRT_PACKET_PATH:
        return hop.ROUTER_SOURCE, hop.ROUTER_COUNTER_BASIS
    if packet_path == WINDOWS_PACKET_PATH:
        from .windows_uwp_hysteria_hop import COUNTER_BASIS, SOURCE

        return SOURCE, COUNTER_BASIS
    return hop.SOURCE, hop.PEER_COUNTER_BASIS


def hop_business_evidence(peer, driver_manifest, public_manifest):
    """Use the actual joined application's window proof, keeping UNKNOWN intact."""
    from .mac_native_hop import CORE_FEATURE, PROFILES

    business = _mapping(peer.get("hopBusiness"))
    if not business or (
        business.get("status") == "UNKNOWN"
        and business.get("businessAcrossHops") is None
    ):
        return None
    source = business.get("source")
    path = public_manifest.get("packetPath")
    native_source, native_basis = _hop_identity(path)
    if (
        driver_manifest.get("nativeHopAckWitness") is True
        or (
            path in (WINDOWS_PACKET_PATH, OPENWRT_PACKET_PATH)
            and public_manifest.get("profileID") in PROFILES
        )
    ) and source != native_source:
        return None
    if source == native_source:
        profile = public_manifest.get("profileID")
        candidates = {str(port) for port in PROFILES.get(profile, ())}
        proofs = _rows(business.get("generationProofs"))
        qualified = []
        for proof in proofs:
            proof = _mapping(proof)
            by_port = _mapping(proof.get("acceptedSamplesByPort"))
            keys = {str(port) for port in by_port}
            qualified.append(
                _count(proof.get("generation"))
                and proof["generation"] > 0
                and 2 <= len(keys) == len(by_port)
                and keys <= candidates
                and all(_count(count) and count > 0 for count in by_port.values())
            )
        source_verified = all(
            (
                bool(candidates),
                driver_manifest.get("nativeHopAckWitness") is True,
                business.get("profileID")
                == profile
                == driver_manifest.get("profileID"),
                business.get("processingMode")
                == public_manifest.get("processingMode")
                == driver_manifest.get("mode"),
                business.get("coreFeature") == CORE_FEATURE,
                business.get("peerCounterBasis") == native_basis,
                bool(qualified) and all(qualified),
            )
        )
    else:
        source_verified = _eq(source, "owned-server-application-port-accounting-v1")
    return _all(
        [
            source_verified,
            _eq(business.get("runID"), driver_manifest.get("runID")),
            _eq(business.get("windowID"), driver_manifest.get("windowID")),
            _eq(business.get("acceptanceWindowID"), public_manifest.get("windowID")),
            _flag(business.get("observerJoined")),
            _eq(business.get("status"), "PASS"),
            _flag(business.get("businessAcrossHops")),
        ]
    )


def collect(public_manifest, driver_manifest, run_record):
    """Return independent evidence without opening files or trusting PASS text."""
    validate_manifest(public_manifest)
    driver_manifest, run_record = _mapping(driver_manifest), _mapping(run_record)
    prepared = _mapping(run_record.get("preparation"))
    linux = public_manifest["packetPath"] in LINUX_PATHS
    windows = public_manifest["packetPath"] == WINDOWS_PACKET_PATH
    android = public_manifest["packetPath"] == ANDROID_PACKET_PATH
    device = _mapping(run_record.get("windowsUwp" if windows else "android"))
    if linux:
        from .mac_full_linux_reference import _routing_checks

        driver = _mapping(run_record.get("linuxGuest"))
        client = _mapping(driver.get("driver"))
    else:
        driver = _mapping(run_record.get("driver"))
        client = _mapping(driver.get("client"))
    native = _mapping(client.get("evidence"))
    evidence = {
        key: _public(deepcopy(native.get(key, {})))
        for key in ("input", "tls", "dns", "originAccounting")
    }
    origins, receipt_identity = _origins(client, driver_manifest)
    udp_applies = public_manifest["workload"]["udpApplicable"]
    source_errors = {}
    if udp_applies:
        source_errors = _origin_udp_source_errors(origins, driver_manifest)
        evidence["input"]["originUDPSourceErrors"] = source_errors
        if source_errors:
            # Full successful send counts cannot rescue an original source
            # write that returned at/after active_end. Never manufacture True.
            evidence["input"]["udpSupplyValid"] = False
    clocks, clock_boundaries = _clock(client)
    if clock_boundaries is not None:
        evidence["clockBoundaries"] = clock_boundaries
    rows = [_mapping(row) for row in _rows(client.get("httpFlows"))]
    expected_flows = [_mapping(row) for row in _rows(driver_manifest.get("fullFlows"))]
    origin_flows = {}
    origin_shape = True if set(origins) == {"hit", "miss"} else None
    for branch, receipt in origins.items():
        for row in _rows(receipt.get("flows")):
            if (
                type(row.get("flow")) is not int
                or (branch, row["flow"]) in origin_flows
            ):
                origin_shape = False
            else:
                origin_flows[branch, row["flow"]] = row
    cells = []
    conservation = []
    native_cells = {
        (row.get("family"), row.get("direction"), row.get("cnBranch")): row
        for row in _rows(native.get("httpCells"))
    }
    for family in HTTP_FAMILIES:
        for direction in ("up", "down"):
            for branch in ("hit", "miss"):
                selected = [
                    row
                    for row in rows
                    if (row.get("family"), row.get("direction"), row.get("cnBranch"))
                    == (family, direction, branch)
                ]
                declared = [
                    row
                    for row in expected_flows
                    if (row.get("family"), row.get("direction"), row.get("cnBranch"))
                    == (family, direction, branch)
                ]
                remote = [
                    origin_flows.get((branch, row.get("flow")), {}) for row in selected
                ]
                shape = (
                    len(selected) == len(declared)
                    and len({row.get("flow") for row in selected}) == len(declared)
                    and {row.get("flow") for row in selected}
                    == {row.get("flow") for row in declared}
                    if declared
                    else None
                )
                matched = _all(
                    [
                        shape,
                        *[
                            _all(
                                [
                                    _http_admission(row),
                                    _eq(other.get("branch"), branch),
                                    _eq(other.get("family"), family),
                                    _eq(other.get("direction"), direction),
                                    _eq(
                                        other.get("seen_sha256"), row.get("seenSHA256")
                                    ),
                                    _eq(
                                        other.get("complete_sha256"),
                                        row.get("completeSHA256"),
                                    ),
                                    _eq(other.get("accepted"), row.get("requests")),
                                    _eq(other.get("completed"), row.get("completed")),
                                    _zero(
                                        other,
                                        "incomplete",
                                        "duplicates",
                                        "source_mismatches",
                                        "invalid_bodies",
                                        "invalid_stages",
                                        "in_flight",
                                    ),
                                ]
                            )
                            for row, other in zip(selected, remote, strict=True)
                        ],
                    ]
                )
                conservation.append(matched)
                cell = _public(
                    deepcopy(native_cells.get((family, direction, branch), {}))
                )
                cell.update(
                    family=family,
                    direction=direction,
                    cnBranch=branch,
                    available=_all(
                        [shape, matched, _eq(client.get("formalWindow"), True)]
                    ),
                    sentBytes=_sum(selected, "sentBodyBytes")
                    if direction == "up"
                    else _sum(remote, "tx_bytes"),
                    deliveredByDeadlineBytes=_sum(selected, "deliveredBytes"),
                    activeReceivedBytes=_sum(selected, "rawActiveReceivedBytes"),
                    verifiedFinalActiveBytes=_sum(selected, "verifiedFinalActiveBytes"),
                    rawActiveReceivedBytes=_sum(selected, "rawActiveReceivedBytes"),
                    fallbackActiveBytes=_sum(selected, "fallbackActiveBytes"),
                    nativeOnlyActiveBytes=_sum(selected, "nativeOnlyActiveBytes"),
                    payloadValid=_all(
                        _flag(row.get("payloadValid")) for row in selected
                    ),
                    sourceValid=_all(_flag(row.get("sourceValid")) for row in selected),
                    originClientSequenceReceiptsMatch=matched,
                )
                cell["completeByDeadline"] = _all(
                    [matched, _eq(cell["sentBytes"], cell["deliveredByDeadlineBytes"])]
                )
                stage = _all(_flag(row.get("stageValid")) for row in selected)
                for key in (
                    "jsSucceeded",
                    "rewriteVerified",
                    "nativeSucceeded",
                    "nativeBeforeJS",
                    "jsObservedNativeResult",
                    "nativeRulesInactive",
                ):
                    if key in cell:
                        cell[key] = _all([_flag(cell[key]), stage])
                cells.append(cell)
    evidence["httpCells"] = cells if "httpFlows" in client else None
    evidence["udpCells"] = (
        _public(deepcopy(_rows(native.get("udpCells"))))
        if "udpReceiver" in client
        else None
    )
    # Native code joins the independent UDP receive owners. Refuse fabricated
    # availability when either origin or the actual packet receiver is absent.
    for row in _rows(evidence["udpCells"]):
        row["available"] = _all(
            [
                _flag(row.get("available")),
                origin_shape,
                _flag(_mapping(client.get("udpReceiver")).get("joined")),
            ]
        )
    evidence["originAccounting"].update(
        available=origin_shape,
        sealed=_all(_flag(receipt.get("sealed")) for receipt in origins.values()),
        receiptsValid=_all(
            [
                receipt_identity,
                *[
                    _actual_origin_receipt_valid(
                        receipt,
                        source_errors.get(branch),
                        {
                            row.get("flow")
                            for row in expected_flows
                            if row.get("family") == "udp"
                            and row.get("direction") == "down"
                            and row.get("cnBranch") == branch
                            and _count(row.get("flow"))
                        },
                    )
                    for branch, receipt in origins.items()
                ],
            ]
        ),
        countersConserved=_all(conservation),
        clockMappingValid=clocks,
        independentlyObserved=_all(
            [
                origin_shape,
                _all(_flag(receipt.get("sealed")) for receipt in origins.values()),
            ]
        ),
    )
    pacing, dns = _mapping(client.get("pacing")), _mapping(client.get("dns"))
    business_owner = _owner_receipt(pacing.get("threadScheduling"), "business")
    dns_owner = _owner_receipt(
        _mapping(dns.get("pacingTimer")).get("threadScheduling"), "dns"
    )
    dns_runtime = _mapping(dns.get("runtimeOwner"))
    runtime_valid = _all(
        [
            _eq(dns_runtime.get("kind"), "dedicated"),
            *[
                _flag(dns_runtime.get(key))
                for key in (
                    "threadCreated",
                    "runtimeCreated",
                    "resultReceived",
                    "nativeThreadJoined",
                    "runtimeDropped",
                    "healthy",
                )
            ],
        ]
    )
    evidence["pacingOwners"] = {
        "available": bool(pacing or dns),
        "businessOwner": business_owner,
        "dnsOwner": dns_owner,
        "dedicatedDNSRuntime": runtime_valid,
        "businessBatchLimit": pacing.get("batchLimit"),
        "scheduling": "qos",
    }
    evidence["input"]["ownerReceiptsValid"] = _all(
        [
            business_owner,
            dns_owner,
            runtime_valid,
            _eq(pacing.get("batchLimit"), 16),
            _eq(_mapping(pacing.get("pacingTimer")).get("backend"), "ordinary"),
            _flag(_mapping(pacing.get("pacingTimer")).get("healthy")),
            _eq(_mapping(dns.get("pacingTimer")).get("backend"), "ordinary"),
            _flag(_mapping(dns.get("pacingTimer")).get("healthy")),
        ]
    )
    evidence["input"]["clockMappingValid"] = clocks
    evidence["input"]["available"] = _all(
        [
            _flag(evidence["input"].get("available")),
            _eq(client.get("preflightOnly"), False),
            _eq(client.get("formalWindow"), True),
        ]
    )
    if udp_applies:
        expected_up = {
            row.get("flow")
            for row in expected_flows
            if row.get("family") == "udp"
            and row.get("direction") == "up"
            and _count(row.get("flow"))
        }
        evidence["input"]["udpSenderReceiptsValid"] = _udp_sender_receipts_valid(
            client.get("udpSendFlows"), expected_up
        )
    if pacing:
        evidence["input"]["pacingWindowValid"] = _pacing_window_valid(pacing)
    if dns:
        _observe_actual_dns(evidence["dns"], dns)
    relay = _mapping(run_record.get("dnsRelay"))
    direct_route = _mapping(run_record.get("dnsRouteObservation"))
    device_dns = _mapping(device.get("dns"))
    device_dns_verified = (
        _device_dns_origin(device_dns, prepared, driver_manifest, dns.get("sent"))
        if windows or android
        else True
    )
    evidence["dns"]["directRouteVerified"] = _all(
        [
            _flag(direct_route.get("throughCore")),
            _flag(direct_route.get("directSelected")),
            _flag(direct_route.get("pressureNamesOnly")),
            _flag(relay.get("joined")) if relay else True,
            _flag(relay.get("healthy")) if relay else True,
            device_dns_verified,
        ]
    )
    if windows:
        evidence["dns"]["wslOriginReceiptsVerified"] = device_dns_verified
    if android:
        evidence["dns"]["androidOriginReceiptsVerified"] = device_dns_verified
    routing = _mapping(driver.get("routing") if linux else run_record.get("routing"))
    targets = _rows(driver_manifest.get("targets"))
    port_rules = _mapping(driver_manifest.get("portRoutingWitnesses"))
    branch_origins = {
        row.get("cnBranch"): row for row in _rows(driver_manifest.get("origins"))
    }
    witnessed = set()
    udp_definitions = {
        row.get("flow"): row for row in expected_flows if row.get("family") == "udp"
    }
    for row in _rows(routing.get("connections")):
        target = next(
            (target for target in targets if target.get("name") == row.get("target")),
            None,
        )
        name = row.get("target")
        if target is not None:
            branch = target.get("cnBranch")
        elif isinstance(name, str) and name.startswith("udp-") and name[4:].isdigit():
            flow_id = int(name[4:])
            declared = udp_definitions.get(flow_id)
            if not declared:
                continue
            branch = declared.get("cnBranch")
            base, destinations = (
                branch_origins.get(branch, {}).get(
                    "udpBasePort", driver_manifest.get("udpBasePort")
                ),
                declared.get("associationDestinations"),
            )
            destination = row.get("destinationPort")
            if isinstance(destination, str) and destination.isdigit():
                destination = int(destination)
            if (
                type(base) is not int
                or type(destinations) is not int
                or type(destination) is not int
                or not base <= destination < base + destinations
                or str(row.get("sourcePort"))
                != str(driver_manifest.get("udpSourceBasePort", 54000) + flow_id)
                or (
                    row.get("destinationIP")
                    != branch_origins.get(branch, {}).get("ipv4")
                    if port_rules
                    else row.get("host")
                    != _mapping(driver_manifest.get("businessHostnames")).get(branch)
                )
            ):
                continue
        else:
            continue
        rule, chains = str(row.get("rule", "")).lower(), _rows(row.get("chains"))
        expected_rule = (
            rule == "geosite" and str(row.get("rulePayload", "")).lower() == "cn"
            if branch == "hit"
            else rule in ("ipcidr", "ip-cidr")
        )
        if port_rules:
            expected = _mapping(port_rules.get("http" if target else "udp")).get(branch)
            expected_rule = bool(expected) and (
                rule == expected["rule"].lower()
                and row.get("rulePayload") == expected["rulePayload"]
                and (not target or row.get("sniffHost") == target.get("host"))
            )
        if (
            expected_rule
            and ("CN" if branch == "hit" else "OTHER") in chains
            and driver_manifest.get("proxyNodeName", "DIRECT") in chains
        ):
            witnessed.add(name)
    required = {row.get("name") for row in targets} | {
        "udp-" + str(identifier) for identifier in udp_definitions
    }
    required_shape = (
        set(_rows(routing.get("requiredWitnesses"))) == required
        if "requiredWitnesses" in routing
        else None
    )
    observed_shape = (
        set(_rows(routing.get("actualWitnesses"))) == required
        if "actualWitnesses" in routing
        else None
    )
    barrier = _mapping(routing.get("measurementBarrier"))
    last_query, active_start, uncertainty = (
        routing.get("lastQueryFinishedUnixNS"),
        barrier.get("activeStartUnixNS"),
        barrier.get("uncertaintyNS"),
    )
    idle = _all(
        [
            _flag(routing.get("joined")),
            _eq(barrier.get("runID"), driver_manifest.get("runID")),
            _eq(barrier.get("windowID"), driver_manifest.get("windowID")),
            last_query < active_start - uncertainty
            if type(last_query) is int
            and type(active_start) is int
            and _count(uncertainty)
            else None,
        ]
    )
    geo = _mapping(prepared.get("geoData"))
    evidence["cnRouting"] = {
        "available": _flag(routing.get("started")),
        "fullNonLite": _eq(
            geo.get("selection"), "complete supplied non-lite DAT files; no filtering"
        ),
        "bothBranchWitnesses": {
            row.get("cnBranch") for row in targets if row.get("name") in witnessed
        }
        == {"hit", "miss"}
        if targets and routing
        else None,
        "actualRouting": _all(
            [
                required_shape,
                observed_shape,
                _flag(routing.get("witnessesComplete")),
                witnessed == required if required else None,
                idle,
            ]
        ),
        "frozenSnapshot": _flag(
            _mapping(run_record.get("inputVerification")).get("after")
        ),
        "witnessedTargets": sorted(witnessed),
    }
    evidence["controller"] = {
        "joined": _flag(routing.get("joined")),
        "idleThroughoutActive": idle,
        "requiredWitnesses": sorted(required) if required else None,
        "actualWitnesses": sorted(witnessed),
        "lastQueryFinishedUnixNS": last_query,
        "activeStartUnixNS": active_start,
        "uncertaintyNS": uncertainty,
    }
    if linux and routing:
        checks = _routing_checks(driver, driver_manifest)
        evidence["cnRouting"]["bothBranchWitnesses"] = checks["actualCNAndOtherRouting"]
        evidence["cnRouting"]["actualRouting"] = _all(checks.values())
        evidence["cnRouting"]["witnessedTargets"] = routing.get("actualWitnesses")
        evidence["controller"].update(
            idleThroughoutActive=checks["controllerIdleBeforeActive"],
            requiredWitnesses=routing.get("requiredWitnesses"),
            actualWitnesses=routing.get("actualWitnesses"),
            activeStartUnixNS=client.get("activeStartUnixNS"),
            uncertaintyNS=client.get("activeStartUncertaintyNS"),
            lastQueryFinishedUnixNS=max(
                (
                    value
                    for query in _rows(routing.get("queries"))
                    if _count(value := _mapping(query).get("finishedUnixNS"))
                ),
                default=None,
            ),
        )
    peer = _mapping(run_record.get("peer"))
    snapshots = _mapping(peer.get("snapshots"))
    direct = public_manifest["profileID"] == "direct"
    peer_joined = _flag(peer.get("joined"))
    if not direct:
        peer_joined = _all(
            [
                peer_joined,
                _windows_peer_cleanup(peer)
                if windows
                else _joined_cleanup(
                    _mapping(peer.get("environment")).get("server_cleanup"),
                    allow_truncated_logs=True,
                ),
            ]
        )
    peer_ready = (
        _all([_eq(peer.get("status"), "NOT_APPLICABLE"), peer_joined])
        if direct
        else _eq(_mapping(snapshots.get("before")).get("status"), "PASS")
    )
    peer_healthy = (
        peer_ready
        if direct
        else _all(
            [
                peer_ready,
                _eq(_mapping(snapshots.get("after")).get("status"), "PASS"),
                _flag(_mapping(peer.get("cgroupOOM")).get("unchanged")),
            ]
        )
    )
    origin_records = _mapping(run_record.get("origins"))
    origin_binary_identity = _all(
        is_sha256(_mapping(origin_records.get(branch)).get("binarySHA256"))
        if _mapping(origin_records.get(branch)).get("binarySHA256") is not None
        else None
        for branch in ("hit", "miss")
    )
    if windows:
        origin_binary_identity = _all(
            [
                origin_binary_identity,
                *[
                    _eq(
                        _mapping(origin_records.get(branch)).get("ipv4"),
                        _mapping(driver_manifest.get("businessOriginIPv4")).get(branch),
                    )
                    for branch in ("hit", "miss")
                ],
            ]
        )
    evidence["peerHealth"] = {
        "available": bool(peer),
        "ready": peer_ready,
        "healthy": peer_healthy,
        "ownedTarget": _all(
            [
                _flag(_mapping(origin_records.get(branch)).get("started"))
                for branch in ("hit", "miss")
            ]
        ),
        "identityVerified": _all([peer_ready, origin_binary_identity])
        if direct
        else _flag(peer.get("identityVerified")),
    }
    hop = _mapping(peer.get("hopWitness"))
    variant = _mapping(public_manifest["profile"].get("case")).get("variant", "")
    hopping = isinstance(variant, str) and variant.startswith("hop")
    actual_ports = hop.get("observedPorts", hop.get("ports"))
    hop_counts = _mapping(hop.get("destination_port_packets"))
    if (
        actual_ports is None
        and hop_counts
        and all(
            str(port).isdigit() and _count(count) for port, count in hop_counts.items()
        )
    ):
        actual_ports = sorted(
            int(port) for port, count in hop_counts.items() if count > 0
        )
    if hopping and public_manifest["packetPath"] == OPENWRT_PACKET_PATH:
        # The terminal peer totals may include a subsequent Mihomo comparison.
        actual_ports = _mapping(peer.get("hopBusiness")).get("actualTrafficPorts")
    evidence["ports"] = {
        "available": "candidatePorts" in run_record,
        "candidatePorts": deepcopy(run_record.get("candidatePorts")),
        "preflightBeforeResources": _flag(
            run_record.get("portPreflightBeforeResources")
        ),
        "hopping": hopping,
        "actualTrafficPorts": deepcopy(actual_ports),
        "selectionFrozen": _flag(
            _mapping(run_record.get("inputVerification")).get("after")
        ),
        "businessAcrossHops": hop_business_evidence(
            peer, driver_manifest, public_manifest
        )
        if hopping
        else None,
    }
    if hopping and driver_manifest.get("nativeHopAckWitness") is True:
        source, _ = _hop_identity(public_manifest["packetPath"])
        proof = _mapping(peer.get("hopBusiness"))
        if proof.get("source") == source:
            evidence["ports"]["nativeHopWitness"] = _public(deepcopy(proof))
    extension = _mapping(driver.get("networkExtension"))
    memory = evaluate_memory(extension, qualified=False)
    available = (
        memory.get("evidenceAvailable") if extension.get("memory") is not None else None
    )
    evidence["memory"] = {
        "available": available,
        "metric": "physical_footprint" if available is True else None,
        "peakKind": "kernel_lifetime" if available is True else None,
        "source": "mach-kernel" if available is True else None,
        "scope": memory.get("scope") if available is True else None,
        "extensionPID": extension.get("pid"),
        "peakBytes": memory.get("peakBytes"),
        "currentBytes": memory.get("currentBytes"),
        "coverage": memory.get("coverage"),
        "rssReferenceBytes": memory["resident"].get("peakBytes"),
        "validationChecks": memory.get("checks"),
    }
    lifecycle = _mapping(driver.get("coreLifecycle"))
    process = _mapping(run_record.get("driverProcess"))
    tun = _mapping(driver.get("tun"))
    origin_joins = _all(
        _windows_origin_joined(
            _mapping(origin_records.get(branch)), driver_manifest, branch
        )
        if windows
        else _all(
            [
                _flag(_mapping(origin_records.get(branch)).get("joined")),
                _flag(
                    _mapping(_mapping(origin_records.get(branch)).get("container")).get(
                        "joined"
                    )
                ),
                _joined_cleanup(
                    _mapping(origin_records.get(branch)).get("serverCleanup"),
                    allow_truncated_logs=True,
                ),
            ]
        )
        for branch in ("hit", "miss")
    )
    normal_extension = _all(
        [
            _flag(extension.get("joined")),
            _flag(extension.get("disconnected")),
            _eq(extension.get("forcedTermination"), False),
        ]
    )
    group = _mapping(process.get("processGroupCleanup"))
    connection_drivers = _all(
        _all(
            [
                _flag(_mapping(row.get("driver")).get("joined")),
                _flag(_mapping(row.get("driver")).get("normalClose")),
            ]
        )
        for row in rows
    )
    evidence["lifecycle"] = {
        "available": bool(driver or process),
        "normalStop": _all(
            [
                _flag(lifecycle.get("stopOK")),
                _flag(_mapping(extension.get("shutdown")).get("cleanupStopOK")),
            ]
        ),
        "coreDestroyed": _all(
            [
                _flag(lifecycle.get("destroyOK")),
                _flag(_mapping(extension.get("shutdown")).get("cleanupDestroyOK")),
            ]
        ),
        "observerJoined": _flag(
            _mapping(extension.get("memory")).get("finalObservation")
        ),
        "allOwnersJoined": _all(
            [
                normal_extension,
                _flag(process.get("joined")),
                _flag(process.get("processGroupEmpty")),
                _flag(process.get("outputReaderJoined")),
                _flag(_mapping(driver.get("nativeIO")).get("signalTaskJoined")),
                _flag(_mapping(driver.get("nativeIO")).get("joined")),
                _flag(_mapping(client.get("owners")).get("joined")),
                connection_drivers,
                _flag(routing.get("joined")),
                _flag(relay.get("joined")) if relay else True,
                origin_joins,
                peer_joined,
            ]
        ),
        "noForcedKill": _all(
            [
                _eq(extension.get("forcedTermination"), False),
                _eq(relay.get("forcedTermination"), False) if relay else True,
                _eq(group.get("killRequested"), False),
            ]
        ),
        "noAbnormalExit": _all(
            [
                normal_extension,
                _eq(process.get("exit_code"), 0),
                _eq(driver.get("executionOK"), True),
            ]
        ),
    }
    if linux:
        process = _mapping(driver.get("memory"))
        evidence["memory"] = _linux_memory(process)
        cleanup = _mapping(driver.get("cleanup"))
        dns_origin = _mapping(run_record.get("linuxDNSOrigin"))
        normal_stop = _all(
            [
                _flag(process.get("sigint_requested")),
                process.get("exited_before_close", False) is False,
                _flag(cleanup.get("coreSIGINT")),
            ]
        )
        evidence["lifecycle"] = {
            "available": bool(driver),
            "normalStop": normal_stop,
            "coreExited": _all(
                [_eq(process.get("exit_code"), 0), _flag(cleanup.get("coreExit0"))]
            ),
            "observerJoined": _flag(process.get("cleanup")),
            "allOwnersJoined": _all(
                [
                    _flag(run_record.get("linuxGuestJoined")),
                    _flag(process.get("cleanup")),
                    *[
                        _flag(cleanup.get(key))
                        for key in (
                            "coreJoined",
                            "coreGroupEmpty",
                            "clientJoined",
                            "clientGroupEmpty",
                            "nativeIOJoined",
                            "nativePreparationCleaned",
                            "realTunCleaned",
                        )
                    ],
                    _flag(tun.get("cleanup")),
                    _flag(_mapping(client.get("owners")).get("joined")),
                    connection_drivers,
                    _flag(routing.get("joined")),
                    _flag(dns_origin.get("stoppedByOwner")),
                    _flag(dns_origin.get("normalExit")),
                    origin_joins,
                    peer_joined,
                ]
            ),
            "noForcedKill": _all(
                [
                    _eq(process.get("forced_signals"), []),
                    *[
                        _flag(cleanup.get(key))
                        for key in (
                            "noForcedSignals",
                            "noForcedCoreGroupCleanup",
                            "noForcedClientGroupCleanup",
                        )
                    ],
                ]
            ),
            "noAbnormalExit": _all(
                [
                    _eq(process.get("status"), "PASS"),
                    _flag(cleanup.get("coreExit0")),
                    _flag(cleanup.get("clientExit0")),
                ]
            ),
        }
    if windows or android:
        evidence["memory"] = _public(deepcopy(_mapping(device.get("memory"))))
        lifecycle = _mapping(device.get("lifecycle"))
        native_io = _mapping(driver.get("nativeIO"))
        evidence["lifecycle"] = {
            "available": bool(lifecycle or driver or process),
            "normalStop": _flag(lifecycle.get("normalStop")),
            "coreExited": _flag(lifecycle.get("coreExited")),
            "allOwnersJoined": _all(
                [
                    _flag(lifecycle.get("allOwnersJoined")),
                    _flag(process.get("joined")),
                    _flag(native_io.get("joined")),
                    _flag(
                        device.get("monitorJoined")
                        if android
                        else native_io.get("signalTaskJoined")
                    ),
                    _flag(_mapping(client.get("owners")).get("joined")),
                    connection_drivers,
                    _flag(routing.get("joined")),
                    _flag(device_dns.get("stoppedByOwner")),
                    _flag(device_dns.get("normalExit")),
                    origin_joins,
                    peer_joined,
                ]
            ),
            "noForcedKill": _flag(lifecycle.get("noForcedKill")),
            "noAbnormalExit": _all(
                [
                    _flag(lifecycle.get("noAbnormalExit")),
                    _eq(process.get("exit_code"), 0),
                    _flag(driver.get("executionOK")),
                ]
            ),
        }
    if public_manifest["coverage"]["visionUpstreamTLS13Required"]:
        https_remote = [
            row
            for row in origin_flows.values()
            if row.get("family") in ("https-h1", "https-h2")
        ]
        carried = _all(
            _all(
                [
                    _eq(row.get("origin_tls_version"), 772),
                    row.get("completed", 0) > 0
                    if _count(row.get("completed"))
                    else None,
                    _zero(row, "source_mismatches", "invalid_bodies", "invalid_stages"),
                ]
            )
            for row in https_remote
        )
        evidence["tls"]["visionCarriedUpstreamBusinessTLS13"] = _all(
            [carried, evidence["cnRouting"]["actualRouting"], receipt_identity]
        )
    cleanup = _mapping(run_record.get("cleanup"))
    evidence["cleanup"] = {
        "available": bool(cleanup),
        **{
            key: _flag(cleanup.get(key))
            for key in (
                "conclusionPersisted",
                "exactResourcesClosed",
                "privateMaterialsRemoved",
                "unrelatedResourcesPreserved",
            )
        },
    }
    build = _mapping(run_record.get("build"))
    build_eligibility = _build_eligibility(build)
    observed_identity = _mapping(run_record.get("identityVerification"))
    execution = _mapping(driver.get("execution"))
    device_identity = _mapping(device.get("identity"))
    if windows:
        native_tun = _windows_generator_tun(driver, device_identity)
    elif android:
        ready = _mapping(device.get("ready"))
        native_tun = _all(
            [
                _eq(driver.get("packetPath"), ANDROID_PACKET_PATH),
                _eq(ready.get("vpnPID"), device_identity.get("vpnPID")),
                _eq(ready.get("runID"), driver_manifest.get("runID")),
                _eq(ready.get("vpnNetwork"), driver.get("tunnelNetworkHandle")),
                _eq(ready.get("ethernetNetwork"), driver.get("physicalNetworkHandle")),
                _positive_count(ready.get("vpnNetwork")),
                _positive_count(ready.get("ethernetNetwork")),
                ready.get("vpnNetwork") != ready.get("ethernetNetwork"),
                _flag(device_identity.get("nativeTunVerified")),
            ]
        )
    elif linux:
        native_tun = _linux_tun_verified(tun, execution, process.get("pid"))
    else:
        native_tun = native_tun_verified(tun, extension.get("pid"))
    evidence["identity"] = {
        "available": bool(build),
        **deepcopy(public_manifest.get("identity", {})),
        "extensionPID": extension.get("pid"),
        "platform": "Darwin"
        if _mapping(run_record.get("environment")).get("platform") == "Darwin"
        else None,
        "packetPath": PACKET_PATH if native_tun is True else None,
        "nativeTunVerified": native_tun,
        "windowID": public_manifest["windowID"]
        if isinstance(driver_manifest.get("windowID"), str)
        and driver.get("windowID") == driver_manifest.get("windowID")
        and client.get("windowID") == driver_manifest.get("windowID")
        else None,
        "comparisonContext": deepcopy(public_manifest.get("comparisonContext"))
        if valid_comparison_context(public_manifest.get("comparisonContext"))
        else None,
        "freshExtension": _flag(observed_identity.get("freshExtension")),
        "buildVerified": _flag(build.get("verified")),
        "productionBuild": build_eligibility["productionBuild"],
        "buildEligibility": build_eligibility,
    }
    if linux:
        wrapper = _mapping(driver.get("workload"))
        process_identity = _mapping(process.get("identity"))
        frozen = _mapping(public_manifest.get("identity"))
        generator_sha = run_record.get("linuxGeneratorSHA256")
        pid = process.get("pid")
        start = process_identity.get("start")
        image = process_identity.get("executable_device_inode")
        core_owner = _mapping(execution.get("coreProcess"))
        generator_owner = _mapping(execution.get("driverProcess"))
        generator_pid = generator_owner.get("pid")
        generator_image = generator_owner.get("executableDeviceInode")
        evidence["identity"].update(
            platform=(
                "OpenWrt"
                if public_manifest["packetPath"] == OPENWRT_PACKET_PATH
                else "Linux"
            )
            if execution.get("packetPath") == public_manifest["packetPath"]
            else None,
            packetPath=public_manifest["packetPath"] if native_tun is True else None,
            corePID=pid,
            windowID=public_manifest["windowID"]
            if isinstance(driver_manifest.get("runID"), str)
            and driver.get("runID") == driver_manifest["runID"]
            and isinstance(driver_manifest.get("windowID"), str)
            and driver.get("windowID")
            == client.get("windowID")
            == driver_manifest["windowID"]
            else None,
            freshLinuxProcess=_all(
                [
                    _flag(execution.get("ready")),
                    _count(pid) and pid > 0,
                    _count(start) and start > 0,
                    isinstance(image, str)
                    and re.fullmatch(r"\d+:\d+", image) is not None,
                    _eq(core_owner.get("pid"), pid),
                    _eq(core_owner.get("executableDeviceInode"), image),
                    _count(process.get("samples")) and process["samples"] > 0,
                ]
            ),
            nativeExecutionVerified=_all(
                [
                    _eq(execution.get("client"), "vole"),
                    _flag(execution.get("inputsVerified")),
                    _eq(wrapper.get("executionDriver"), "linux-vole"),
                    _eq(wrapper.get("client"), "vole"),
                    _eq(wrapper.get("packetPath"), public_manifest["packetPath"]),
                    _eq(
                        wrapper.get("processingMode"), public_manifest["processingMode"]
                    ),
                    _eq(
                        client.get("processingMode"), public_manifest["processingMode"]
                    ),
                    _eq(client.get("status"), "MEASURED"),
                    "referenceClient" in client and client["referenceClient"] is None,
                    "referenceMeasurementPolicy" not in client,
                    "referenceMeasurementPolicy" not in wrapper,
                    _eq(wrapper.get("driver"), client),
                    _count(generator_pid) and generator_pid > 0,
                    _eq(_mapping(driver.get("client")).get("pid"), generator_pid),
                    isinstance(generator_image, str)
                    and re.fullmatch(r"\d+:\d+", generator_image) is not None,
                    _eq(execution.get("coreSHA256"), frozen["coreBinarySHA256"])
                    if is_sha256(frozen.get("coreBinarySHA256"))
                    else None,
                    _eq(execution.get("driverSHA256"), generator_sha)
                    if is_sha256(generator_sha)
                    else None,
                ]
            ),
        )
    if android:
        pid = device_identity.get("vpnPID")
        generator = process.get("processID")
        distinct = (
            _positive_count(pid) and _positive_count(generator) and pid != generator
        )
        evidence["identity"].update(
            platform="Android"
            if _mapping(run_record.get("environment")).get("platform") == "Android"
            else None,
            packetPath=ANDROID_PACKET_PATH if native_tun is True else None,
            vpnPID=pid,
            generatorPID=generator,
            freshVPNProcess=_all(
                [_flag(device_identity.get("freshVPNProcess")), distinct]
            ),
            vpnSessionContinuous=_flag(device_identity.get("vpnSessionContinuous")),
            nativeExecutionVerified=_all(
                [
                    native_tun,
                    distinct,
                    _flag(device_identity.get("nativeExecutionVerified")),
                    _eq(driver.get("runID"), driver_manifest.get("runID")),
                    _eq(driver_manifest.get("path"), ANDROID_PACKET_PATH),
                    _eq(
                        client.get("processingMode"), public_manifest["processingMode"]
                    ),
                    _eq(client.get("status"), "MEASURED"),
                    "referenceClient" in client and client["referenceClient"] is None,
                    "referenceMeasurementPolicy" not in client,
                ]
            ),
        )
    if windows:
        provider_pid, session_pid, generator_pid = (
            device_identity.get("providerPID"),
            device_identity.get("sessionHostPID"),
            process.get("processID"),
        )
        process_ids = (provider_pid, session_pid, generator_pid)
        distinct = (
            all(_positive_count(pid) for pid in process_ids)
            and len(set(process_ids)) == len(process_ids)
            if all(pid is not None for pid in process_ids)
            else None
        )
        evidence["identity"].update(
            extensionPID=None,
            platform="Windows"
            if _mapping(run_record.get("environment")).get("platform") == "Windows"
            else None,
            packetPath=WINDOWS_PACKET_PATH if native_tun is True else None,
            providerPID=provider_pid,
            sessionHostPID=session_pid,
            generatorPID=generator_pid,
            windowID=public_manifest["windowID"]
            if isinstance(driver_manifest.get("runID"), str)
            and driver.get("runID") == driver_manifest["runID"]
            and isinstance(driver_manifest.get("windowID"), str)
            and driver.get("windowID")
            == client.get("windowID")
            == driver_manifest["windowID"]
            else None,
            freshProvider=_all([_flag(device_identity.get("freshProvider")), distinct]),
            freshSessionHost=_all(
                [_flag(device_identity.get("freshSessionHost")), distinct]
            ),
            vpnSessionContinuous=_flag(device_identity.get("vpnSessionContinuous")),
            nativeExecutionVerified=_all(
                [
                    _flag(device_identity.get("nativeExecutionVerified")),
                    _eq(driver_manifest.get("path"), WINDOWS_PACKET_PATH),
                    _eq(driver.get("packetPath"), WINDOWS_PACKET_PATH),
                    _eq(
                        client.get("processingMode"), public_manifest["processingMode"]
                    ),
                    _eq(client.get("status"), "MEASURED"),
                    "referenceClient" in client and client["referenceClient"] is None,
                    "referenceMeasurementPolicy" not in client,
                    distinct,
                ]
            ),
        )
    if (
        build.get("verified") is not True
        or _mapping(run_record.get("inputVerification")).get("after") is not True
    ):
        evidence["identity"]["available"] = None
        evidence["identity"]["freshExtension"] = None
    evidence["cpuReference"] = {
        "networkExtension": _cpu(
            extension.get("usage"), extension.get("actualWallSeconds")
        ),
        "generatorParent": _cpu(
            driver.get("parentSelfResources"), process.get("elapsed_seconds")
        ),
        "separateScopes": True,
    }
    if linux:
        evidence["cpuReference"] = {
            "linuxCore": {
                "userCPUSeconds": process.get("user_seconds"),
                "systemCPUSeconds": process.get("system_seconds"),
                "source": "owned-child-wait4",
                "referenceOnly": True,
            },
            "separateScopes": True,
        }
    if android:
        evidence["cpuReference"] = {
            "vpnProcess": {"cpuMS": device.get("cpuMS"), "referenceOnly": True},
            "separateScopes": True,
        }
    if windows:
        evidence["cpuReference"] = {
            **_public(deepcopy(_mapping(device.get("cpuReference")))),
            "generatorParent": _cpu(
                driver.get("parentSelfResources"), process.get("elapsed_seconds")
            ),
            "separateScopes": True,
        }
    evidence["audit"] = {
        "schemaVersion": 1,
        "driverWindowID": driver_manifest.get("windowID"),
        "actualFrozenInputsSHA256": prepared.get("inputsSHA256"),
        "privateManifestSHA256": prepared.get("manifestSHA256"),
        "originReceiptSHA256": {
            branch: digest(receipt) for branch, receipt in origins.items()
        },
        "nativeEvidenceSHA256": digest(_public(native)) if native else None,
        "diagnostic": _flag(driver.get("diagnostic")),
        "missingEvidencePolicy": (
            "UNKNOWN; never inferred from exit zero, preparation or PASS labels"
        ),
    }
    public = _public(evidence)
    result = _without_missing(public)
    # Explicit N/A values belong to the exact frozen input identity. Removing
    # them as missing observations would make every TCP-only context differ.
    context = public["identity"].get("comparisonContext")
    if isinstance(context, dict):
        result["identity"]["comparisonContext"] = deepcopy(context)
    return result
