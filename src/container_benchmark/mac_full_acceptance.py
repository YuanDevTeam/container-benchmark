"""Independent, evidence-driven gates for the versioned compound workload.

No collector or launcher is imported here. Missing counters and native receipts
remain UNKNOWN; a successful preparation or a caller's status string is not a
measurement. Legacy Linux transport and Mac workload policies remain separate.
"""

from __future__ import annotations

import math
from copy import deepcopy
from fractions import Fraction

from . import linux_matrix_tcp
from .mac_full_plan import (
    ACTIVE_SECONDS,
    ANDROID_PACKET_PATH,
    BUILD_IDENTITY_FIELDS,
    HTTP_FAMILIES,
    LINUX_PATHS,
    MAX_PRODUCTION_CANDIDATES,
    MEMORY_LIMIT_BYTES,
    OPENWRT_PACKET_PATH,
    UDP_PAYLOAD_BYTES,
    WINDOWS_PACKET_PATH,
    WORKLOAD_VERSION,
    digest,
    is_sha256,
    planned_udp_packets,
    scope_digest,
    valid_comparison_context,
    validate_manifest,
)
from .mac_memory import MEMORY_COVERAGE, PROCESS_SCOPE
from .memory_policy import assess_memory

LINUX_REFERENCE_TYPE = "linux-real-tun-protocol-path-v1"
RAW_DELIVERY_POLICY = "mihomo-raw-delivery-v1"
ACTUAL_IO_QUALIFICATION = "mihomo-actual-io-v1"
RELATIVE_REFERENCE_TOLERANCE = 0.40
THROUGHPUT_ONLY_CANDIDATES = 10
THROUGHPUT_ONLY_POLICY = f"matrix-{THROUGHPUT_ONLY_CANDIDATES}-throughput-only-v1"
REFERENCE_PLATFORM_FIELDS = (
    "hostIdentity",
    "architecture",
    "tunKind",
    "queueIdentity",
    "environmentIdentity",
)
SUCCESS_STATUSES = ("PASS_DEFAULT", "PASS_STRICT", "PASS_RELATIVE")


def _count(value):
    return type(value) is int and value >= 0


def _axis(checks: dict) -> dict:
    values = list(checks.values())
    status = (
        "FAIL"
        if False in values
        else (
            "PASS" if values and all(value is True for value in values) else "UNKNOWN"
        )
    )
    return {"status": status, "checks": checks}


def _flag(row, key):
    value = row.get(key)
    return value if type(value) is bool else None


def _observed(row, booleans=(), *, equalities=None, counters=None):
    if not isinstance(row, dict):
        row = {}
    checks = {"available": True if row.get("available") is True else None}
    checks.update({key: _flag(row, key) for key in booleans})
    for key, expected in (equalities or {}).items():
        checks[key] = (
            None
            if key not in row
            else (type(row[key]) is type(expected) and row[key] == expected)
        )
    for key, expected in (counters or {}).items():
        checks[key] = (
            None if key not in row else (_count(row[key]) and row[key] == expected)
        )
    return _axis(checks)


def _cells(rows, expected):
    if not isinstance(rows, list):
        return {}, None
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            return {}, False
        key = tuple(row.get(field) for field in expected[0])
        if not all(isinstance(value, str) for value in key):
            return {}, False
        if key in result:
            return {}, False
        result[key] = row
    return result, set(result) == set(expected[1])


def _http(manifest, evidence):
    expected = [
        (family, direction, branch)
        for family in HTTP_FAMILIES
        for direction in ("up", "down")
        for branch in ("hit", "miss")
    ]
    cells, shape = _cells(
        evidence.get("httpCells"), (("family", "direction", "cnBranch"), expected)
    )
    integrity = {"allFamilyDirectionCNCells": shape}
    processing = {"allFamilyDirectionCNCells": shape}
    total = raw = fallback = native_only = 0
    counters_available = shape is True
    by_family = {family: 0 for family in HTTP_FAMILIES}
    for key in expected:
        row = cells.get(key, {})
        prefix = ":".join(key)
        counts = tuple(
            row.get(field)
            for field in (
                "sentBytes",
                "deliveredByDeadlineBytes",
                "activeReceivedBytes",
                "verifiedFinalActiveBytes",
                "rawActiveReceivedBytes",
                "fallbackActiveBytes",
                "nativeOnlyActiveBytes",
            )
        )
        valid_counts = all(_count(value) for value in counts)
        if valid_counts:
            sent, delivered, active, verified, row_raw, row_fallback, row_native = (
                counts
            )
            valid_counts = (
                sent > 0
                and 0 <= verified <= active <= delivered <= sent
                and active <= row_raw
                and row_fallback <= row_raw
                and row_native <= row_raw
            )
        counters_available &= valid_counts
        integrity[prefix + ":available"] = (
            True if row.get("available") is True else None
        )
        integrity[prefix + ":counters"] = valid_counts if row else None
        for field in (
            "payloadValid",
            "sourceValid",
            "originClientSequenceReceiptsMatch",
        ):
            integrity[prefix + ":" + field] = _flag(row, field)
        integrity[prefix + ":completeSentPrefix"] = (
            counts[0] == counts[1] if valid_counts else None
        )
        fields = ("jsSucceeded", "finalDigestVerified", "originalURLSelectionVerified")
        mixed = manifest["processingMode"] == "mixed"
        fields += ("nativeBeforeJS",) if mixed else ("nativeRulesInactive",)
        row_processing = {field: _flag(row, field) for field in fields}
        row_processing["actualVerifiedFinalBytes"] = (
            counts[3] > 0 if valid_counts else None
        )
        processing.update({prefix + ":" + k: v for k, v in row_processing.items()})
        if valid_counts:
            raw += counts[4]
            fallback += counts[5]
            native_only += counts[6]
            # Final bytes are counted once; native work is never added to JS work.
            if all(value is True for value in row_processing.values()) and (
                row.get("payloadValid") is True and row.get("sourceValid") is True
            ):
                total += counts[3]
                by_family[key[0]] += counts[3]
    return (
        _axis(integrity),
        _axis(processing),
        {
            "available": counters_available,
            "verifiedFinalHTTPActiveBytes": total if counters_available else None,
            "verifiedFinalActiveBytesByFamily": by_family
            if counters_available
            else None,
            "rawHTTPActiveBytes": raw if counters_available else None,
            "fallbackHTTPActiveBytes": fallback if counters_available else None,
            "nativeOnlyHTTPActiveBytes": native_only if counters_available else None,
        },
    )


def _udp(manifest, evidence):
    if not manifest["workload"]["udpApplicable"]:
        return {"status": "NOT_APPLICABLE", "checks": {}}, {
            "available": True,
            "uniqueValidUDPActiveBytes": 0,
            "udpSentPackets": None,
            "udpLostPackets": None,
            "udpLossRate": None,
        }
    expected = [
        (direction, branch)
        for direction in ("up", "down")
        for branch in ("hit", "miss")
    ]
    cells, shape = _cells(
        evidence.get("udpCells"), (("direction", "cnBranch"), expected)
    )
    checks = {"allDirectionCNCells": shape}
    total_sent = total_lost = total_active = 0
    available = shape is True
    for key in expected:
        row = cells.get(key, {})
        prefix = ":".join(key)
        counts = tuple(
            row.get(field)
            for field in (
                "sentPackets",
                "uniqueValidReceivedPackets",
                "activeUniqueValidReceivedPackets",
                "activeUniqueValidBytes",
            )
        )
        valid = all(_count(value) for value in counts)
        if valid:
            sent, received, active, active_bytes = counts
            valid = 0 <= active <= received <= sent and (
                active_bytes == active * UDP_PAYLOAD_BYTES
            )
        available &= valid
        checks[prefix + ":available"] = True if row.get("available") is True else None
        checks[prefix + ":counters"] = valid if row else None
        for field in (
            "payloadValid",
            "sourceValid",
            "deduplicated",
            "fixedDeadlineObserved",
        ):
            checks[prefix + ":" + field] = _flag(row, field)
        checks[prefix + ":actualValidDelivery"] = (
            True if valid and counts[1] > 0 else None
        )
        checks[prefix + ":actualSends"] = True if valid and counts[0] > 0 else None
        if valid:
            total_sent += counts[0]
            total_lost += counts[0] - counts[1]
            if all(
                row.get(field) is True
                for field in (
                    "payloadValid",
                    "sourceValid",
                    "deduplicated",
                    "fixedDeadlineObserved",
                )
            ):
                total_active += counts[3]
    return _axis(checks), {
        "available": available and total_sent > 0,
        "uniqueValidUDPActiveBytes": total_active if available else None,
        "udpSentPackets": total_sent if available else None,
        "udpLostPackets": total_lost if available else None,
        "udpLossRate": total_lost / total_sent if available and total_sent else None,
    }


def _input(manifest, evidence):
    row = evidence.get("input", {})
    planned = manifest["workload"]["pacing"]["httpPlannedAttempts"]
    booleans = ("clockMappingValid", "ownerReceiptsValid", "pacingWindowValid")
    if manifest["workload"]["udpApplicable"]:
        booleans += ("udpSenderReceiptsValid",)
    result = _observed(
        row,
        booleans,
        equalities={
            "rateMbps": 1000,
            "activeSeconds": 60,
            "drainSeconds": 10,
            "flows": 64,
            "httpBodyBytes": 65536,
            "udpPayloadBytes": 1200,
            "dnsQPS": 1000,
            "dnsUniqueQueries": 60000,
            "pacingSubdivisions": 16,
        },
        counters={"plannedHttpAttempts": planned},
    )
    counts = [
        row.get(key)
        for key in ("attemptedHttpSlots", "admittedHttpSlots", "busyHttpSlots")
    ]
    result["checks"]["admissionConserved"] = (
        counts[1] + counts[2] <= counts[0] <= planned
        if all(_count(value) for value in counts)
        else None
    )
    return _axis(result["checks"])


def _dns(evidence):
    row = evidence.get("dns", {})
    if not isinstance(row, dict):
        row = {}
    result = _observed(
        row,
        ("directRouteVerified", "fixedDeadlineObserved", "actualSentAccounting"),
        counters={"planned": 60000, "errors": 0},
    )
    sent, completed = row.get("unique"), row.get("completed")
    result["checks"]["completedActualSends"] = (
        0 < sent == completed <= 60000 if _count(sent) and _count(completed) else None
    )
    return _axis(result["checks"])


def _ports(manifest, evidence):
    row = evidence.get("ports", {})
    candidates = row.get("candidatePorts")
    valid = (
        isinstance(candidates, list)
        and (bool(candidates) or manifest["profileID"] == "direct")
        and all(type(port) is int and 1 <= port <= 65535 for port in candidates)
    )
    checks = {
        "available": True if row.get("available") is True else None,
        "candidatePortsValid": valid if candidates is not None else None,
        "candidatePortBudget": len(set(candidates)) <= 50 if valid else None,
        "canonicalDeduplicatedSet": len(set(candidates)) == len(candidates)
        if valid
        else None,
    }
    hopping = row.get("hopping")
    checks["explicitHoppingStatus"] = (
        type(hopping) is bool if hopping is not None else None
    )
    if hopping is True:
        checks["atLeastTwoCandidates"] = len(candidates) >= 2 if valid else None
        checks["businessAcrossHops"] = _flag(row, "businessAcrossHops")
    return _axis(checks)


def _memory(evidence, *, input_qualified):
    row = evidence.get("memory", {})
    peak = row.get("peakBytes")
    checks = {
        "available": _flag(row, "available"),
        "metric": row.get("metric") in ("phys_footprint", "physical_footprint")
        if "metric" in row
        else None,
        "kernelLifetime": row.get("peakKind") == "kernel_lifetime"
        if "peakKind" in row
        else None,
        "machKernelSource": row.get("source") == "mach-kernel"
        if "source" in row
        else None,
        "networkExtensionScope": row.get("scope") == PROCESS_SCOPE
        if "scope" in row
        else None,
        "extensionPIDMatches": (
            type(row.get("extensionPID")) is int
            and row["extensionPID"] > 0
            and row["extensionPID"] == evidence.get("identity", {}).get("extensionPID")
        )
        if "extensionPID" in row
        else None,
        "coverage": set(MEMORY_COVERAGE) <= set(row.get("coverage", []))
        if isinstance(row.get("coverage"), list)
        else None,
        "positivePeak": _count(peak) and peak > 0 if peak is not None else None,
        "limitInclusive": peak <= MEMORY_LIMIT_BYTES if _count(peak) else None,
    }
    observation = _axis(checks)
    observation.update(
        peakBytes=peak if _count(peak) else None,
        limitBytes=MEMORY_LIMIT_BYTES,
        headroomBytes=MEMORY_LIMIT_BYTES - peak if _count(peak) else None,
        observationStatus=observation["status"],
        qualified=input_qualified,
        uncoveredTail="after-final-kernel-read",
        rssReferenceBytes=row.get("rssReferenceBytes"),
    )
    if input_qualified is not True and observation["status"] == "PASS":
        observation["status"] = "UNKNOWN"
    return observation


def assess_protocol_reference(manifest: dict, reference: dict | None) -> dict:
    """Validate a protocol-path reference, with explicit processing differences.

    Reference content/compatibility and memory findings are retained separately;
    they cannot excuse any Vole content, memory or owner gate.
    """
    validate_manifest(manifest)
    row = reference or {}
    context = manifest.get("comparisonContext")
    reference_type = row.get("referenceType")
    reference_context = row.get("comparisonContext")
    differences = row.get("platformDifferences", {})
    shared_context_matches = sides_disclosed = False
    if isinstance(context, dict) and isinstance(reference_context, dict):
        shared_context_matches = {
            key: value
            for key, value in context.items()
            if key not in REFERENCE_PLATFORM_FIELDS
        } == {
            key: value
            for key, value in reference_context.items()
            if key not in REFERENCE_PLATFORM_FIELDS
        }
        sides_disclosed = isinstance(differences, dict) and all(
            isinstance(differences.get(field), dict)
            and differences[field].get("vole") == context.get(field)
            and differences[field].get("reference") == reference_context.get(field)
            and reference_context.get(field) is not None
            and reference_context.get(field) != ""
            for field in REFERENCE_PLATFORM_FIELDS
        )
    allowed = row.get("allowedDifferences")
    raw_bytes = row.get("rawActiveBytes")
    observations = row.get("observations", {})
    required_differences = {
        "http-processing",
        "client-platform",
        "client-tun-stack",
        "client-scheduler",
    }
    checks = {
        "referenceType": reference_type == LINUX_REFERENCE_TYPE,
        "metricPolicy": row.get("metricPolicy") == RAW_DELIVERY_POLICY,
        "referenceQualificationPolicy": row.get("referenceQualificationPolicy")
        == ACTUAL_IO_QUALIFICATION,
        "profileAndMode": row.get("windowID") == manifest["windowID"],
        "workloadVersion": row.get("workloadVersion") == WORKLOAD_VERSION,
        "contextComplete": valid_comparison_context(context)
        and context["tunKind"] == manifest["packetPath"],
        "contextMatches": shared_context_matches,
        "platformDifferencesDisclosed": sides_disclosed,
        "linuxTunKind": isinstance(reference_context, dict)
        and reference_context.get("tunKind") == "linux-real-tun",
        "processingDifferencesExplicit": (
            isinstance(allowed, list)
            and all(isinstance(value, str) for value in allowed)
            and required_differences
            <= set(allowed)
            <= required_differences | {"trust-anchors"}
        ),
        "officialPlatformClient": row.get("clientPlatform") == "Linux"
        and row.get("officialBinary") is True,
    }
    actual_sent, actual_received = (
        row.get("actualSentBytes"),
        row.get("actualReceivedBytes"),
    )
    ratio = row.get("deliveryRatio")
    try:
        checks["actualByteDelivery"] = (
            _count(actual_sent)
            and actual_sent > 0
            and _count(actual_received)
            and type(ratio) in (int, float)
            and math.isfinite(ratio)
            and ratio == actual_received / actual_sent
            and _count(raw_bytes)
            and raw_bytes <= actual_received
            and math.isfinite(raw_bytes * 8 / 60_000_000)
        )
    except OverflowError:
        checks["actualByteDelivery"] = False
    for field in (
        "fullWindow",
        "actualIO",
        "ownersClosed",
        "inputValid",
        "fixedDeadlineObserved",
    ):
        checks[field] = observations.get(field) is True
    checks["packetPathVerified"] = (
        observations.get("realTUN") is True
        and observations.get("tunTrafficVerified") is True
    )
    checks["activeSeconds"] = row.get("activeSeconds") == ACTIVE_SECONDS
    udp = manifest["workload"]["udpApplicable"]
    sent = row.get("udpSentPackets")
    received = row.get("udpReceivedPackets")
    counts_valid = _count(sent) and sent > 0 and _count(received)
    if udp:
        checks["actualUDPIO"] = counts_valid
    usable = all(value is True for value in checks.values())
    mbps = raw_bytes * 8 / 60_000_000 if usable else None
    lost = max(0, sent - received) if counts_valid else None
    loss = lost / sent if usable and udp else None
    relative_loss = None
    if usable and udp:
        # Scale exact packet counts before rounding, preserving inclusive bounds.
        tolerance = Fraction(str(RELATIVE_REFERENCE_TOLERANCE))
        relative_loss = max(
            0.01, min(1.0, float(Fraction(lost, sent) * (1 + tolerance)))
        )
    result = {
        "schemaVersion": 1,
        "referenceType": reference_type,
        "status": "MATCHED_MEASURABLE" if usable else "REF_UNAVAILABLE",
        "usable": usable,
        "windowID": manifest["windowID"],
        "scopeSHA256": scope_digest(manifest),
        "checks": checks,
        "rawGoodputMbps": mbps,
        "udpLossRate": loss,
        "strictMinimumMbps": min(800, mbps) if usable else None,
        "strictMaximumUDPLoss": max(0.01, loss) if usable and udp else None,
        "relativeToleranceFraction": RELATIVE_REFERENCE_TOLERANCE,
        "relativeMinimumMbps": min(800, (1 - RELATIVE_REFERENCE_TOLERANCE) * mbps)
        if usable
        else None,
        "relativeMaximumUDPLoss": relative_loss,
        "compatibilityErrors": deepcopy(row.get("compatibilityErrors", [])),
        "memoryObservation": deepcopy(row.get("memoryObservation")),
        "memoryPolicy": "informational-reference-only",
        "platformDifferences": deepcopy(differences),
    }
    for field in (
        "metricPolicy",
        "referenceQualificationPolicy",
        "actualSentBytes",
        "actualReceivedBytes",
        "deliveryRatio",
        "rawActiveBytes",
        "udpSentPackets",
        "udpReceivedPackets",
        "udpPlannedPackets",
        "udpUnsentPackets",
        "dnsSupply",
    ):
        if field in row:
            result[field] = deepcopy(row[field])
    return result


def _performance(metrics, manifest, minimum, maximum_loss):
    goodput, loss = metrics["effectiveGoodputMbps"], metrics["udpLossRate"]
    checks = {
        "effectiveThroughput": goodput >= minimum if goodput is not None else None
    }
    if manifest["workload"]["udpApplicable"] and maximum_loss is not None:
        checks["weightedUDPLoss"] = loss <= maximum_loss if loss is not None else None
    return _axis(checks) | {
        "minimumEffectiveMbps": minimum,
        "maximumWeightedUDPLoss": maximum_loss,
    }


def automatic_relative_min_candidates(manifest):
    return THROUGHPUT_ONLY_CANDIDATES


def _eligible_stage(manifest, stage):
    if not valid_stage_receipts(manifest, stage):
        return False
    return stage["scopeSHA256"] == scope_digest(manifest)


def valid_stage_receipts(manifest, stage):
    """Check the claimed scope and audit before launch, never grant eligibility."""
    if not isinstance(stage, dict) or stage.get("kind") is not None:
        return False
    attempts = stage.get("attempts")
    if (
        not isinstance(attempts, list)
        or not 2 <= len(attempts) <= MAX_PRODUCTION_CANDIDATES
    ):
        return False
    scope = stage.get("scopeSHA256")
    if not (
        is_sha256(scope)
        and stage.get("windowID") == manifest["windowID"]
        and stage.get("workloadVersion") == WORKLOAD_VERSION
        and stage.get("schemaVersion") == 1
        and stage.get("optimizationCandidateCount") == len(attempts)
        and stage.get("eligible") is True
        and stage.get("strictStageEnded") is True
    ):
        return False
    closure = stage.get("closure")
    if len(attempts) < automatic_relative_min_candidates(manifest) and not (
        isinstance(closure, dict)
        and closure.get("explicit") is True
        and isinstance(closure.get("reason"), str)
        and closure["reason"].strip()
    ):
        return False
    for field in ("candidateID", "changeSHA256", "candidateBuildIdentity"):
        values = [
            attempt.get(field) for attempt in attempts if isinstance(attempt, dict)
        ]
        if (
            len(values) != len(attempts)
            or not all(isinstance(value, str) and value for value in values)
            or len(set(values)) != len(values)
        ):
            return False
    run_ids = []
    for attempt in attempts:
        proof = attempt.get("closedWindow", {})
        if not (
            attempt.get("runKind") == "production-optimization"
            and is_sha256(attempt.get("changeSHA256"))
            and attempt.get("parentBuildIdentity")
            != attempt.get("candidateBuildIdentity")
            and isinstance(proof, dict)
            and proof.get("scopeSHA256") == scope
            and is_sha256(proof.get("reportSHA256"))
            and all(
                proof.get(key) is True
                for key in (
                    "fullWindow",
                    "inputValid",
                    "measurementClosed",
                    "ownersClosed",
                )
            )
            and isinstance(proof.get("runID"), str)
            and proof["runID"]
        ):
            return False
        run_ids.append(proof["runID"])
    audit = {
        key: stage.get(key)
        for key in (
            "schemaVersion",
            "workloadVersion",
            "windowID",
            "scopeSHA256",
            "attempts",
            "closure",
        )
    }
    return len(set(run_ids)) == len(run_ids) and stage.get("auditSHA256") == digest(
        audit
    )


def assess_window(
    manifest: dict,
    evidence: dict,
    *,
    reference=None,
    stage=None,
    stage_environment=None,
) -> dict:
    """Assess one physical processing-mode window from closed counter evidence."""
    validate_manifest(manifest)
    if manifest["workloadVersion"] != WORKLOAD_VERSION:
        raise ValueError("strict throughput acceptance requires the primary workload")
    if not isinstance(evidence, dict):
        raise ValueError("window evidence must be an object")
    http_integrity, processing, http_metrics = _http(manifest, evidence)
    udp_integrity, udp_metrics = _udp(manifest, evidence)
    metrics = http_metrics | udp_metrics
    planned = planned_udp_packets(manifest["workload"])
    sent = metrics["udpSentPackets"]
    metrics["udpPlannedPackets"] = planned
    metrics["udpUnsentPackets"] = max(0, planned - sent) if _count(sent) else None
    metrics["dnsUnsentQueries"] = evidence.get("dns", {}).get("unsent")
    metrics["available"] = http_metrics["available"] and udp_metrics["available"]
    metrics["effectiveGoodputMbps"] = (
        (metrics["verifiedFinalHTTPActiveBytes"] + metrics["uniqueValidUDPActiveBytes"])
        * 8
        / 60_000_000
        if metrics["available"]
        else None
    )
    gates = {
        "input": _input(manifest, evidence),
        "tcpIntegrity": http_integrity,
        "udpIntegrity": udp_integrity,
        "processing": processing,
    }
    tls = evidence.get("tls", {})
    gates["tls"] = _observed(
        tls,
        (
            "httpsH1ActualTLS",
            "httpsH1ActualALPN",
            "httpsH2ActualTLS",
            "httpsH2ActualALPN",
            "mitmActuallyUsed",
        ),
    )
    if manifest["coverage"]["visionUpstreamTLS13Required"]:
        gates["tls"]["checks"]["visionCarriedUpstreamBusinessTLS13"] = _flag(
            tls, "visionCarriedUpstreamBusinessTLS13"
        )
        gates["tls"] = _axis(gates["tls"]["checks"])
    gates["dns"] = _dns(evidence)
    gates["originAccounting"] = _observed(
        evidence.get("originAccounting"),
        ("sealed", "receiptsValid", "countersConserved"),
    )
    gates["cnRouting"] = _observed(
        evidence.get("cnRouting"),
        ("fullNonLite", "actualRouting", "frozenSnapshot"),
    )
    gates["peerHealth"] = _observed(
        evidence.get("peerHealth"),
        ("healthy", "ownedTarget", "identityVerified"),
    )
    option = linux_matrix_tcp.option_for(manifest["packetPath"], manifest["profileID"])
    if option:
        proof = manifest.get("actualExecutionContext", {}).get("tcpOptions")
        gates["tcpOptions"] = _axis(
            {"negotiatedOnBothEnds": linux_matrix_tcp.verified(proof, option)}
        )
    gates["ports"] = _ports(manifest, evidence)
    identity = evidence.get("identity", {})
    production_build = _flag(identity, "productionBuild")
    linux = manifest["packetPath"] in LINUX_PATHS
    windows = manifest["packetPath"] == WINDOWS_PACKET_PATH
    android = manifest["packetPath"] == ANDROID_PACKET_PATH
    input_qualified = gates["input"]["status"] == "PASS" and production_build is True
    gates["memory"] = (
        assess_memory(
            "android" if android else "windows" if windows else "linux",
            evidence.get("memory"),
            qualified=input_qualified,
        )
        if linux or windows or android
        else _memory(evidence, input_qualified=input_qualified)
    )
    frozen = manifest.get("identity", {})
    context = manifest.get("comparisonContext")
    checks = {
        "available": True if identity.get("available") is True else None,
        "platform": identity.get("platform")
        == (
            "Android"
            if android
            else "Windows"
            if windows
            else "OpenWrt"
            if manifest["packetPath"] == OPENWRT_PACKET_PATH
            else "Linux"
            if linux
            else "Darwin"
        )
        if "platform" in identity
        else None,
        "packetPath": identity.get("packetPath") == manifest["packetPath"]
        if "packetPath" in identity
        else None,
        "nativeTunVerified": _flag(identity, "nativeTunVerified"),
        "windowID": identity.get("windowID") == manifest["windowID"]
        if "windowID" in identity
        else None,
        "contextFrozen": context["tunKind"] == manifest["packetPath"]
        if valid_comparison_context(context)
        else None,
        "contextMatches": identity.get("comparisonContext") == context
        if "comparisonContext" in identity
        else None,
        "productionBuild": production_build,
    }
    if linux:
        checks["freshLinuxProcess"] = _flag(identity, "freshLinuxProcess")
        checks["nativeExecutionVerified"] = _flag(identity, "nativeExecutionVerified")
    elif android:
        for key in (
            "freshVPNProcess",
            "vpnSessionContinuous",
            "nativeExecutionVerified",
        ):
            checks[key] = _flag(identity, key)
    elif windows:
        for key in (
            "freshProvider",
            "freshSessionHost",
            "vpnSessionContinuous",
            "nativeExecutionVerified",
        ):
            checks[key] = _flag(identity, key)
    else:
        checks["freshExtension"] = _flag(identity, "freshExtension")
    for field in BUILD_IDENTITY_FIELDS:
        checks[field] = (
            identity[field] == frozen[field]
            if is_sha256(frozen.get(field)) and is_sha256(identity.get(field))
            else None
        )
    gates["identity"] = _axis(checks)
    gates["lifecycle"] = _observed(
        evidence.get("lifecycle"),
        (
            "normalStop",
            "coreExited" if linux or windows or android else "coreDestroyed",
            "allOwnersJoined",
            "noForcedKill",
            "noAbnormalExit",
        ),
    )
    gates["cleanup"] = _observed(
        evidence.get("cleanup"),
        (
            "conclusionPersisted",
            "exactResourcesClosed",
            "privateMaterialsRemoved",
        ),
    )
    default = _performance(metrics, manifest, 800, 0.01)
    ref = assess_protocol_reference(manifest, reference)
    strict = {"status": "REF_UNAVAILABLE"}
    relative = {"status": "STAGE_NOT_ELIGIBLE"}
    stage_manifest = manifest
    if stage_environment is not None:
        if not windows or not is_sha256(stage_environment):
            raise ValueError("A Windows stage environment requires an exact identity")
        stage_manifest = manifest | {
            "comparisonContext": manifest["comparisonContext"]
            | {"environmentIdentity": stage_environment}
        }
    eligible = _eligible_stage(stage_manifest, stage)
    if eligible and len(stage["attempts"]) >= THROUGHPUT_ONLY_CANDIDATES:
        ref["relativePolicy"] = THROUGHPUT_ONLY_POLICY
        ref["relativeToleranceFraction"] = 0.50
        ref["relativeMinimumMbps"] = (
            min(800, 0.50 * ref["rawGoodputMbps"]) if ref["usable"] else None
        )
        ref["relativeMaximumUDPLoss"] = None
    if ref["usable"]:
        strict = _performance(
            metrics, manifest, ref["strictMinimumMbps"], ref["strictMaximumUDPLoss"]
        )
        if eligible:
            relative = _performance(
                metrics,
                manifest,
                ref["relativeMinimumMbps"],
                ref["relativeMaximumUDPLoss"],
            )
    performance_status = (
        "PASS_DEFAULT"
        if default["status"] == "PASS"
        else "PASS_STRICT"
        if strict["status"] == "PASS"
        else "PASS_RELATIVE"
        if relative["status"] == "PASS"
        else "UNKNOWN"
        if default["status"] == "UNKNOWN"
        else "FAIL"
    )
    independent = [row["status"] for row in gates.values()]
    overall = (
        "FAIL"
        if "FAIL" in independent
        else "UNKNOWN"
        if "UNKNOWN" in independent
        else performance_status
    )
    gates["performance"] = {
        "status": "PASS"
        if performance_status in SUCCESS_STATUSES
        else performance_status,
        "qualification": performance_status,
    }
    return {
        "schemaVersion": 1,
        "workloadVersion": WORKLOAD_VERSION,
        "windowID": manifest["windowID"],
        "scopeSHA256": scope_digest(manifest),
        "identity": deepcopy(frozen),
        "status": overall,
        "accepted": overall in SUCCESS_STATUSES,
        "referenceRequired": default["status"] == "FAIL",
        "metrics": metrics,
        "gates": gates,
        "performance": {"default": default, "strict": strict, "relative": relative},
        "reference": ref,
        "stage": deepcopy(stage),
        "scope": manifest["acceptanceScope"],
    }
