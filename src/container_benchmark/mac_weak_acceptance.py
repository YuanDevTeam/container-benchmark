"""Qualify one macOS weak-network window by NE kernel footprint alone."""

from .mac_full_collect import native_tun_verified
from .mac_full_plan import WEAK_WORKLOAD_VERSION, scope_digest, validate_manifest
from .memory_policy import assess_memory

PHASES = ("initialization", "active", "weak", "recovery", "drain")


def _shaped(record, target_names):
    targets = record.get("targets", {})

    def observed(target):
        duration = target.get("durationGuestNS", {})
        return (
            all(type(duration.get(key)) is int for key in ("lower", "upper"))
            and 59 * 10**9 <= duration["lower"] <= duration["upper"] <= 61 * 10**9
            and all(
                0
                <= target[phase]["finishedHostMonotonicNS"]
                - target[phase]["scheduledHostMonotonicNS"]
                <= 10**9
                for phase in ("enable", "disable")
            )
        )

    return (
        all(
            record.get(key) is True
            for key in ("scheduled", "joined", "restored", "trafficObserved")
        )
        and set(targets) == target_names
        and all(observed(target) for target in targets.values())
    )


def _slow_observations(manifest, client):
    config = manifest["weakNetwork"]
    weak_begin = config["cleanSeconds"] * 10**9
    hold = config["holdMilliseconds"] * 10**6
    weak_end = weak_begin + config["weakSeconds"] * 10**9
    flows = [row for row in client.get("httpFlows", []) if row.get("slowRead")]
    expected = {
        (family, branch)
        for family in ("http-plain", "https-h1", "https-h2")
        for branch in ("hit", "miss")
    }
    covered = set()
    for row in flows:
        for sample in row["slowRead"].get("samples", []):
            started = sample.get("responseHeadElapsedNS")
            first_read = sample.get("firstBodyReadElapsedNS")
            size = sample.get("appBytes")
            if (
                type(started) is int
                and weak_begin <= started < weak_end - hold
                and type(first_read) is int
                and started + hold <= first_read < weak_end
                and type(size) is int
                and 0 < size <= 65536
                and sample.get("concurrentEntities") == 1
                and row.get("direction") == "down"
                and (
                    sample.get("releasedH2Bytes") == size
                    if row.get("family") == "https-h2"
                    else sample.get("prefetchedBodyBytes", 65536) < 65536
                )
            ):
                covered.add((row.get("family"), row.get("cnBranch")))
                break
    return flows, covered == expected


def _metrics(client, extension, active_seconds):
    http = client.get("httpFlows", [])
    recv = (client.get("udpReceiver") or {}).get("flows", [])
    send = client.get("udpSendFlows") or []
    verified = sum(row.get("verifiedFinalActiveBytes", 0) for row in http)
    origins = [
        (row.get("receipt") or {}).get("receipt") or {}
        for row in client.get("originReceipts", [])
    ]
    origin_udp = [
        flow
        for origin in origins
        for flow in origin.get("flows", [])
        if flow.get("family") == "udp"
    ]
    origins_sealed = len(origins) == 2 and all(
        row.get("sealed") is True for row in origins
    )

    def total(rows, direction, field):
        return sum(
            row.get(field, 0) for row in rows if row.get("direction") == direction
        )

    def delivery(sent, received):
        return {
            "sent": sent,
            "received": received,
            "lossRate": max(0, 1 - received / sent)
            if sent and received is not None
            else None,
        }

    udp_verified = (
        total(origin_udp, "up", "active_rx_bytes")
        + total(recv, "down", "activeUniqueValidBytes")
        if origins_sealed
        else None
    )
    return {
        "verifiedHTTPMbps": verified * 8 / (active_seconds * 10**6),
        "effectiveMbps": (verified + udp_verified) * 8 / (active_seconds * 10**6)
        if udp_verified is not None
        else None,
        "httpFamilies": {
            key: {
                "complete": sum(
                    x.get("completed", 0) for x in http if x.get("family") == key
                ),
                "errors": sum(
                    x.get("errorCount", 0) for x in http if x.get("family") == key
                ),
                "terminal": sum(
                    x.get("terminalErrorCount", 0)
                    for x in http
                    if x.get("family") == key
                ),
            }
            for key in ("http-plain", "https-h1", "https-h2")
        },
        "udp": {
            "up": delivery(
                total(send, "up", "sentPackets"),
                total(origin_udp, "up", "unique_sequences") if origins_sealed else None,
            ),
            "down": delivery(
                total(origin_udp, "down", "udp_sent") if origins_sealed else None,
                total(recv, "down", "uniqueValidReceivedPackets"),
            ),
        },
        "dns": {
            key: (client.get("dns") or {}).get(key)
            for key in ("sent", "succeeded", "timed_out")
        },
        "processUsage": extension.get("usage"),
        "sharedBodyBudgetBytes": 4 * 1024**2,
        "sharedBodyPeakBytes": extension.get("sharedBodyPeakBytes"),
    }


def assess(manifest, record):
    validate_manifest(manifest)
    if manifest["workloadVersion"] != WEAK_WORKLOAD_VERSION:
        raise ValueError("weak memory requires its versioned macOS workload")
    driver = record.get("driver") or {}
    client = driver.get("client") or {}
    extension = driver.get("networkExtension") or {}
    kernel = extension.get("memory") or {}
    stages = extension.get("stageMemory") or {}
    pid = extension.get("pid")
    phase_rows = [stages.get(name, {}) for name in PHASES]
    timestamps = [
        row.get("observedMonotonicNanoseconds") for row in (*phase_rows, kernel)
    ]
    slow, slow_observed = _slow_observations(manifest, client)
    checks = {
        "frozenInputs": all(
            record.get("inputVerification", {}).get(key) is True
            for key in ("before", "after")
        ),
        "measured": record.get("executionStatus") == "MEASURED"
        and client.get("status") == "MEASURED",
        "isolation": record.get("isolation", {}).get("restored") is True
        and record["isolation"].get("checks", 0) > 0,
        "realUtun": native_tun_verified(driver.get("tun"), pid) is True
        and extension.get("freshWindow") is True,
        "weakTransport": _shaped(
            record.get("weakNetem", {}),
            {"hit", "miss"} if manifest["profileID"] == "direct" else {"peer"},
        ),
        "slowRead": slow_observed,
        "phases": all(
            row.get("processID") == pid and row.get("currentAvailable") is True
            for row in phase_rows
        )
        and all(type(value) is int for value in timestamps)
        and all(
            left < right
            for left, right in zip(timestamps, timestamps[1:], strict=False)
        ),
        "finalKernelCoverage": kernel.get("processID") == pid
        and kernel.get("scope") == "network-extension-process"
        and kernel.get("observationPoint")
        == "after-core-stop-destroy-and-observer-join"
        and kernel.get("finalObservation") is True
        and {*PHASES, "core-stop", "core-destroy", "observer-join", "final-kernel-read"}
        <= set(kernel.get("coverage", [])),
        "ownersClosed": all(
            record.get("cleanup", {}).get(key) is True
            for key in (
                "conclusionPersisted",
                "exactResourcesClosed",
                "privateMaterialsRemoved",
            )
        ),
    }
    qualified = all(checks.values())
    memory = assess_memory(
        "macos",
        {
            "available": kernel.get("available") is True,
            "metric": kernel.get("metric"),
            "unit": kernel.get("unit"),
            "peakKind": "kernel_lifetime"
            if kernel.get("peakAvailable") is True
            else None,
            "peakBytes": kernel.get("lifetimePeakBytes"),
            "currentBytes": kernel.get("currentBytes"),
        },
        qualified=qualified,
    )
    valid = qualified and memory["available"] and memory["metricSuitable"]
    return {
        "schemaVersion": 1,
        "scope": manifest["acceptanceScope"],
        "scopeSHA256": scope_digest(manifest),
        "status": memory["status"] if valid else "UNMEASURABLE",
        "measurementComplete": valid,
        "accepted": memory["gateMet"] is True,
        "gates": {
            "measurement": {
                "status": "PASS" if valid else "UNMEASURABLE",
                "checks": checks,
            },
            "memory": memory,
        },
        "stages": stages,
        "slowRead": [
            {
                "flow": row["flow"],
                "family": row["family"],
                "cnBranch": row["cnBranch"],
                **row["slowRead"],
            }
            for row in slow
        ],
        "metrics": _metrics(client, extension, manifest["workload"]["activeSeconds"]),
    }
