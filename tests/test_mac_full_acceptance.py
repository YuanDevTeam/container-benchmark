import unittest
from copy import deepcopy
from functools import partial
from types import SimpleNamespace

from container_benchmark.mac_full_acceptance import (
    ACTUAL_IO_QUALIFICATION,
    LINUX_REFERENCE_TYPE,
    RAW_DELIVERY_POLICY,
    REFERENCE_PLATFORM_FIELDS,
    assess_protocol_reference,
    assess_window,
)
from container_benchmark.mac_full_plan import (
    BUILD_IDENTITY_FIELDS,
    COMPARISON_CONTEXT_FIELDS,
    HTTP_FAMILIES,
    LINUX_PACKET_PATH,
    MEMORY_LIMIT_BYTES,
    PACKET_PATH,
    WINDOWS_PACKET_PATH,
    WORKLOAD_VERSION,
    bind_manifest,
    manifest_for_profile,
    scope_digest,
)
from container_benchmark.mac_full_rounds import CandidateLedger
from container_benchmark.mac_memory import MEMORY_COVERAGE, PROCESS_SCOPE


def example_manifest(mode="js", *, udp=True, vision=False, packet_path=PACKET_PATH):
    profile = SimpleNamespace(
        name="vless-test",
        backend="custom",
        case={"protocol": "vless", "vision": vision},
        modes=("tcp", "udp", "mixed") if udp else ("tcp",),
        udp_destinations=64,
        note="synthetic offline evidence",
    )
    manifest = manifest_for_profile(profile, mode, packet_path=packet_path)
    context = dict.fromkeys(COMPARISON_CONTEXT_FIELDS, "frozen-test-input")
    context.update(
        architecture="arm64",
        addressFamily=4,
        candidatePorts=[23000],
        tunKind=packet_path,
    )
    return bind_manifest(
        manifest,
        identity=dict.fromkeys(BUILD_IDENTITY_FIELDS, "a" * 64),
        comparison_context=context,
    )


def closed_evidence(manifest, *, http_cell_bytes=343750000):
    def flags(*names):
        return {"available": True, **dict.fromkeys(names, True)}

    http = []
    for family in HTTP_FAMILIES:
        for direction in ("up", "down"):
            for branch in ("hit", "miss"):
                http.append(
                    {
                        **flags(
                            "payloadValid",
                            "sourceValid",
                            "completeByDeadline",
                            "originClientSequenceReceiptsMatch",
                            "jsSucceeded",
                            "finalDigestVerified",
                            "rewriteVerified",
                            "originalURLSelectionVerified",
                            "finalLengthPreserved",
                            "nativeSucceeded",
                            "nativeBeforeJS",
                            "jsObservedNativeResult",
                            "nativeRulesInactive",
                        ),
                        "family": family,
                        "direction": direction,
                        "cnBranch": branch,
                        "sentBytes": http_cell_bytes,
                        "deliveredByDeadlineBytes": http_cell_bytes,
                        "activeReceivedBytes": http_cell_bytes,
                        "verifiedFinalActiveBytes": http_cell_bytes,
                        "rawActiveReceivedBytes": http_cell_bytes,
                        "fallbackActiveBytes": 0,
                        "nativeOnlyActiveBytes": 0,
                    }
                )
    attempts = manifest["workload"]["pacing"]["httpPlannedAttempts"]
    evidence = {
        "httpCells": http,
        "udpCells": [
            {
                **flags(
                    "payloadValid",
                    "sourceValid",
                    "deduplicated",
                    "fixedDeadlineObserved",
                ),
                "direction": direction,
                "cnBranch": branch,
                "sentPackets": 390625,
                "uniqueValidReceivedPackets": 390625,
                "activeUniqueValidReceivedPackets": 390625,
                "activeUniqueValidBytes": 468750000,
            }
            for direction in ("up", "down")
            for branch in ("hit", "miss")
        ],
        "input": {
            **flags(
                "quotasValid",
                "clockMappingValid",
                "ownerReceiptsValid",
                "udpSupplyValid",
                "pacingWindowValid",
                "sentWithinActiveWindow",
                "udpSenderReceiptsValid",
            ),
            "rateMbps": 1000,
            "activeSeconds": 60,
            "drainSeconds": 10,
            "flows": 64,
            "httpBodyBytes": 65536,
            "udpPayloadBytes": 1200,
            "dnsQPS": 1000,
            "dnsUniqueQueries": 60000,
            "pacingSubdivisions": 16,
            "plannedHttpAttempts": attempts,
            "attemptedHttpSlots": attempts,
            "admittedHttpSlots": attempts - 1,
            "busyHttpSlots": 1,
            **dict.fromkeys(
                (
                    "lateSlots",
                    "boundarySlots",
                    "cancelledSlots",
                    "terminalSlots",
                    "channelErrors",
                    "earlySends",
                    "activeBoundaryViolations",
                    "unattemptedReleasedSlots",
                ),
                0,
            ),
        },
        "tls": flags(
            "httpsH1ActualTLS",
            "httpsH1ActualALPN",
            "httpsH2ActualTLS",
            "httpsH2ActualALPN",
            "mitmActuallyUsed",
        ),
        "dns": {
            **flags(
                "directRouteVerified", "fixedDeadlineObserved", "actualSentAccounting"
            ),
            "planned": 60000,
            "unique": 60000,
            "completed": 60000,
            "errors": 0,
            "unsent": 0,
        },
        "originAccounting": flags(
            "sealed",
            "receiptsValid",
            "countersConserved",
            "clockMappingValid",
            "independentlyObserved",
        ),
        "cnRouting": flags(
            "fullNonLite", "bothBranchWitnesses", "actualRouting", "frozenSnapshot"
        ),
        "peerHealth": flags("ready", "healthy", "ownedTarget", "identityVerified"),
        "ports": {
            **flags("preflightBeforeResources"),
            "candidatePorts": [23000],
            "hopping": False,
        },
        "memory": {
            **flags(),
            "peakBytes": MEMORY_LIMIT_BYTES,
            "metric": "phys_footprint",
            "peakKind": "kernel_lifetime",
            "source": "mach-kernel",
            "scope": PROCESS_SCOPE,
            "extensionPID": 123,
            "coverage": list(MEMORY_COVERAGE),
            "rssReferenceBytes": 100000000,
        },
        "identity": {
            **flags("freshExtension", "nativeTunVerified"),
            "productionBuild": True,
            **manifest["identity"],
            "extensionPID": 123,
            "platform": "Darwin",
            "packetPath": manifest["packetPath"],
            "windowID": manifest["windowID"],
            "comparisonContext": deepcopy(manifest["comparisonContext"]),
        },
        "lifecycle": flags(
            "normalStop",
            "coreDestroyed",
            "observerJoined",
            "allOwnersJoined",
            "noForcedKill",
            "noAbnormalExit",
        ),
        "cleanup": flags(
            "conclusionPersisted",
            "exactResourcesClosed",
            "privateMaterialsRemoved",
            "unrelatedResourcesPreserved",
        ),
    }
    return evidence


def reference_for(manifest, mbps=650):
    actual_received = int(mbps * 60_000_000 / 8)
    actual_sent = actual_received * 6 // 5
    reference = {
        "referenceType": LINUX_REFERENCE_TYPE,
        "windowID": manifest["windowID"],
        "workloadVersion": WORKLOAD_VERSION,
        "comparisonContext": deepcopy(manifest["comparisonContext"]),
        "allowedDifferences": [
            "http-processing",
            "trust-anchors",
            "client-platform",
            "client-tun-stack",
            "client-scheduler",
        ],
        "clientPlatform": "Linux",
        "officialBinary": True,
        "metricPolicy": RAW_DELIVERY_POLICY,
        "referenceQualificationPolicy": ACTUAL_IO_QUALIFICATION,
        "rawActiveBytes": actual_received,
        "actualSentBytes": actual_sent,
        "actualReceivedBytes": actual_received,
        "deliveryRatio": actual_received / actual_sent,
        "activeSeconds": 60,
        "udpSentPackets": 10000,
        "udpReceivedPackets": 9800,
        "observations": dict.fromkeys(
            (
                "realTUN",
                "tunTrafficVerified",
                "fullWindow",
                "actualIO",
                "ownersClosed",
                "inputValid",
                "fixedDeadlineObserved",
            ),
            True,
        ),
        "compatibilityErrors": ["separate reference compatibility finding"],
        "memoryObservation": {"status": "FAIL", "peakBytes": 100000000},
    }
    for field in REFERENCE_PLATFORM_FIELDS:
        reference["comparisonContext"][field] = "linux-" + field
    reference["comparisonContext"]["tunKind"] = "linux-real-tun"
    reference["platformDifferences"] = {
        field: {
            "vole": manifest["comparisonContext"][field],
            "reference": reference["comparisonContext"][field],
        }
        for field in REFERENCE_PLATFORM_FIELDS
    }
    return reference


def closed_relative_stage(manifest, count=2, *, close_early=True):
    ledger = CandidateLedger()
    for index in range(1, count + 1):
        ledger.add(
            manifest,
            {
                "candidateID": str(index),
                "changeSHA256": f"{index:064x}",
                "parentBuildIdentity": "baseline",
                "candidateBuildIdentity": f"candidate-{index}",
                "runKind": "production-optimization",
                "closedWindow": {
                    "scopeSHA256": scope_digest(manifest),
                    "reportSHA256": f"{100 + index:064x}",
                    "runID": f"run-{index}",
                    "fullWindow": True,
                    "inputValid": True,
                    "measurementClosed": True,
                    "ownersClosed": True,
                },
            },
        )
    stage = ledger.policy(manifest)
    if close_early and not stage["eligible"]:
        return ledger.close_strict(manifest, reason="independent approaches closed")
    return stage


class MacFullAcceptanceTests(unittest.TestCase):
    def test_windows_requires_native_vpn_identity_without_memory_budget(self):
        manifest = example_manifest(packet_path=WINDOWS_PACKET_PATH)
        evidence = closed_evidence(manifest)
        evidence["identity"].update(
            platform="Windows",
            packetPath=WINDOWS_PACKET_PATH,
            freshProvider=True,
            freshSessionHost=True,
            vpnSessionContinuous=True,
            nativeExecutionVerified=True,
        )
        evidence["lifecycle"]["coreExited"] = True
        evidence.pop("memory")
        result = assess_window(manifest, evidence)
        self.assertEqual(result["status"], "PASS_DEFAULT")
        self.assertEqual(result["gates"]["memory"]["status"], "NOT_APPLICABLE")
        self.assertIsNone(result["gates"]["memory"]["gateMet"])
        evidence["identity"]["vpnSessionContinuous"] = False
        self.assertEqual(assess_window(manifest, evidence)["status"], "FAIL")

    def test_forty_percent_throughput_requires_closed_stage_in_both_modes(self):
        for mode in ("js", "mixed"):
            with self.subTest(mode=mode):
                manifest = example_manifest(mode)
                reference = reference_for(manifest)
                evidence = closed_evidence(manifest, http_cell_bytes=87500000)
                policy = closed_relative_stage(manifest)
                self.assertEqual(
                    assess_window(manifest, evidence, reference=reference)["status"],
                    "FAIL",
                )
                result = assess_window(
                    manifest, evidence, reference=reference, stage=policy
                )
                self.assertAlmostEqual(result["metrics"]["effectiveGoodputMbps"], 390)
                self.assertEqual(result["status"], "PASS_RELATIVE")
                below = closed_evidence(manifest, http_cell_bytes=87499999)
                self.assertEqual(
                    assess_window(manifest, below, reference=reference, stage=policy)[
                        "status"
                    ],
                    "FAIL",
                )
                reference["observations"]["realTUN"] = False
                self.assertFalse(
                    assess_window(
                        manifest, evidence, reference=reference, stage=policy
                    )["accepted"]
                )

    def test_tenth_closed_candidate_enables_throughput_only_on_uwp_and_android(self):
        from container_benchmark.mac_full_plan import ANDROID_PACKET_PATH

        for path, mode in (
            (WINDOWS_PACKET_PATH, "js"),
            (WINDOWS_PACKET_PATH, "mixed"),
            (ANDROID_PACKET_PATH, "js"),
            (ANDROID_PACKET_PATH, "mixed"),
        ):
            with self.subTest(mode=mode, path=path):
                manifest = example_manifest(mode, packet_path=path)
                evidence = closed_evidence(manifest, http_cell_bytes=140625000)
                evidence["identity"].update(
                    platform="Android" if path == ANDROID_PACKET_PATH else "Windows",
                    packetPath=path,
                    freshVPNProcess=True,
                    freshProvider=True,
                    freshSessionHost=True,
                    vpnSessionContinuous=True,
                    nativeExecutionVerified=True,
                )
                evidence["lifecycle"]["coreExited"] = True
                for cell in evidence["udpCells"]:
                    cell.update(
                        uniqueValidReceivedPackets=156250,
                        activeUniqueValidReceivedPackets=156250,
                        activeUniqueValidBytes=156250 * 1200,
                    )
                ref = reference_for(manifest, 650)
                assess = partial(assess_window, manifest, evidence, reference=ref)
                open_stage = closed_relative_stage(manifest, 9, close_early=False)
                self.assertEqual(
                    assess(stage=open_stage)["performance"]["relative"]["status"],
                    "STAGE_NOT_ELIGIBLE",
                )
                early = closed_relative_stage(manifest, 9)
                relative = assess(stage=early)["performance"]["relative"]
                self.assertEqual(relative["status"], "FAIL")
                self.assertEqual(relative["minimumEffectiveMbps"], 390)
                self.assertEqual(relative["maximumWeightedUDPLoss"], 0.028)
                self.assertFalse(
                    assess(
                        stage=early
                        | {"optimizationCandidateCount": 10, "eligible": True}
                    )["accepted"]
                )
                full = closed_relative_stage(manifest, 10, close_early=False)
                self.assertIsNone(full["closure"])
                self.assertTrue(full["eligible"])
                self.assertFalse(full["limitReached"])
                result = assess(stage=full)
                self.assertEqual(result["metrics"]["effectiveGoodputMbps"], 325)
                self.assertEqual(result["metrics"]["udpLossRate"], 0.60)
                self.assertEqual(result["status"], "PASS_RELATIVE")
                self.assertEqual(
                    result["reference"]["relativePolicy"],
                    ("android" if path == ANDROID_PACKET_PATH else "windows")
                    + "-10-throughput-only-v1",
                )
                self.assertEqual(
                    result["performance"]["relative"]["minimumEffectiveMbps"], 325
                )
                self.assertIsNone(
                    result["performance"]["relative"]["maximumWeightedUDPLoss"]
                )
                self.assertTrue(result["referenceRequired"])
                for count in (11, 12, 19, 20):
                    with self.subTest(count=count):
                        later = closed_relative_stage(
                            manifest, count, close_early=False
                        )
                        self.assertEqual(later["limitReached"], count == 20)
                        self.assertEqual(assess(stage=later)["status"], "PASS_RELATIVE")
                self.assertFalse(assess(stage=full, reference=None)["accepted"])
                self.assertFalse(
                    assess(stage=full, reference=ref | {"windowID": "unrelated::js"})[
                        "accepted"
                    ]
                )
                cell = evidence["httpCells"][0]
                cell["verifiedFinalActiveBytes"] -= 1
                self.assertFalse(assess(stage=full)["accepted"])
                cell["verifiedFinalActiveBytes"] += 1
                evidence["udpCells"][0]["sourceValid"] = False
                self.assertFalse(assess(stage=full)["accepted"])

    def test_non_windows_ten_candidates_do_not_automatically_close_the_stage(self):
        for packet_path in (PACKET_PATH, LINUX_PACKET_PATH):
            with self.subTest(packet_path=packet_path):
                manifest = example_manifest(packet_path=packet_path)
                stage = closed_relative_stage(manifest, 10, close_early=False)
                self.assertFalse(stage["eligible"])
                self.assertFalse(stage["strictStageEnded"])

    def test_mac_keeps_udp_relative_gate_after_twenty_candidates(self):
        manifest = example_manifest()
        result = assess_window(
            manifest,
            closed_evidence(manifest),
            reference=reference_for(manifest),
            stage=closed_relative_stage(manifest, 20),
        )
        self.assertEqual(result["reference"]["relativeMinimumMbps"], 390)
        self.assertEqual(
            result["performance"]["relative"]["maximumWeightedUDPLoss"], 0.028
        )

    def test_forty_percent_loss_is_proportional_with_an_inclusive_boundary(self):
        for mode in ("js", "mixed"):
            with self.subTest(mode=mode):
                manifest = example_manifest(mode)
                reference = reference_for(manifest)
                evidence = closed_evidence(manifest, http_cell_bytes=218750000)
                for cell, lost in zip(
                    evidence["udpCells"], (10937, 10937, 10938, 10938), strict=True
                ):
                    received = cell["sentPackets"] - lost
                    cell.update(
                        uniqueValidReceivedPackets=received,
                        activeUniqueValidReceivedPackets=received,
                        activeUniqueValidBytes=received * 1200,
                    )
                policy = closed_relative_stage(manifest)
                result = assess_window(
                    manifest, evidence, reference=reference, stage=policy
                )
                self.assertEqual(result["metrics"]["udpLossRate"], 0.028)
                self.assertEqual(
                    assess_protocol_reference(manifest, reference)[
                        "relativeMaximumUDPLoss"
                    ],
                    0.028,
                )
                self.assertEqual(result["status"], "PASS_RELATIVE")
                cell = evidence["udpCells"][0]
                cell["uniqueValidReceivedPackets"] -= 1
                cell["activeUniqueValidReceivedPackets"] -= 1
                cell["activeUniqueValidBytes"] -= 1200
                self.assertEqual(
                    assess_window(
                        manifest, evidence, reference=reference, stage=policy
                    )["status"],
                    "FAIL",
                )

    def test_default_boundary_counts_only_final_active_and_unique_udp_bytes(self):
        manifest = example_manifest()
        result = assess_window(manifest, closed_evidence(manifest))
        self.assertEqual(result["status"], "PASS_DEFAULT")
        self.assertEqual(result["metrics"]["effectiveGoodputMbps"], 800)
        self.assertEqual(result["gates"]["memory"]["headroomBytes"], 0)
        self.assertFalse(result["referenceRequired"])

    def test_mixed_requires_both_stages_in_order_on_original_url(self):
        manifest = example_manifest("mixed")
        for field in (
            "nativeBeforeJS",
            "originalURLSelectionVerified",
            "jsSucceeded",
            "finalDigestVerified",
        ):
            evidence = closed_evidence(manifest)
            evidence["httpCells"][0][field] = False
            with self.subTest(field=field):
                result = assess_window(manifest, evidence)
                self.assertEqual(result["gates"]["processing"]["status"], "FAIL")
                self.assertEqual(result["status"], "FAIL")
                self.assertLess(result["metrics"]["effectiveGoodputMbps"], 800)
        evidence = closed_evidence(manifest)
        evidence["httpCells"][0]["rawActiveReceivedBytes"] *= 2
        evidence["httpCells"][0]["fallbackActiveBytes"] = 1000
        self.assertEqual(
            assess_window(manifest, evidence)["metrics"]["effectiveGoodputMbps"], 800
        )

    def test_footprint_metric_scope_lifetime_and_45mib_are_independent_hard_gates(self):
        manifest = example_manifest()
        for field, value in (
            ("metric", "rss"),
            ("peakBytes", MEMORY_LIMIT_BYTES + 1),
            ("extensionPID", 999),
            ("peakKind", "sampled_max"),
            ("scope", "standalone-core"),
            ("coverage", ["active"]),
        ):
            evidence = closed_evidence(manifest)
            evidence["memory"][field] = value
            with self.subTest(field=field):
                result = assess_window(manifest, evidence)
                self.assertEqual(result["status"], "FAIL")
                self.assertFalse(result["referenceRequired"])
        evidence = closed_evidence(manifest)
        evidence["input"]["pacingWindowValid"] = False
        result = assess_window(manifest, evidence)
        self.assertEqual(result["gates"]["memory"]["observationStatus"], "PASS")
        self.assertEqual(result["gates"]["memory"]["status"], "UNKNOWN")

    def test_linux_retains_strict_rewrite_and_native_identity_with_reference_memory(
        self,
    ):
        for mode in ("js", "mixed"):
            with self.subTest(mode=mode):
                manifest = example_manifest(mode, packet_path=LINUX_PACKET_PATH)
                evidence = closed_evidence(manifest)
                evidence["identity"].update(
                    platform="Linux",
                    freshLinuxProcess=True,
                    nativeExecutionVerified=True,
                )
                evidence["lifecycle"]["coreExited"] = True
                evidence["memory"].update(
                    metric="rss", unit="bytes", peakBytes=100 * 1024**2
                )
                result = assess_window(manifest, evidence)
                self.assertEqual(result["status"], "PASS_DEFAULT")
                self.assertEqual(result["gates"]["memory"]["status"], "NOT_APPLICABLE")
                self.assertEqual(result["gates"]["memory"]["peakBytes"], 100 * 1024**2)
                evidence["httpCells"][0]["jsSucceeded"] = False
                result = assess_window(manifest, evidence)
                self.assertEqual(result["gates"]["processing"]["status"], "FAIL")
                evidence["httpCells"][0]["jsSucceeded"] = True
                evidence["identity"]["nativeExecutionVerified"] = False
                result = assess_window(manifest, evidence)
                self.assertEqual(result["gates"]["identity"]["status"], "FAIL")
                evidence["identity"]["nativeExecutionVerified"] = True
                manifest["comparisonContext"]["tunKind"] = PACKET_PATH
                evidence["identity"]["comparisonContext"]["tunKind"] = PACKET_PATH
                result = assess_window(manifest, evidence)
                self.assertEqual(result["gates"]["identity"]["status"], "FAIL")

    def test_new_raw_reference_ignores_dns_supply_and_uses_only_sent_packets(self):
        manifest = example_manifest()
        reference = reference_for(manifest)
        reference["observations"]["dnsValid"] = False
        reference.pop("referenceQualificationPolicy")
        self.assertFalse(assess_protocol_reference(manifest, reference)["usable"])
        reference.update(
            referenceQualificationPolicy=ACTUAL_IO_QUALIFICATION,
            udpPlannedPackets=12000,
            udpUnsentPackets=2000,
            dnsSupply={"planned": 60000, "sent": 59969, "unsent": 31},
        )
        result = assess_protocol_reference(manifest, reference)
        self.assertTrue(result["usable"])
        self.assertNotIn("dnsValid", result["checks"])
        self.assertEqual(result["udpLossRate"], (10000 - 9800) / 10000)
        self.assertEqual(result["udpUnsentPackets"], 2000)
        self.assertEqual(result["dnsSupply"]["unsent"], 31)
        reference["observations"]["fullWindow"] = False
        self.assertFalse(assess_protocol_reference(manifest, reference)["usable"])

    def test_vole_counts_only_sent_udp_and_dns_after_partial_supply(self):
        manifest = example_manifest()
        evidence = closed_evidence(manifest, http_cell_bytes=350000000)
        evidence["input"].update(
            quotasValid=False, udpSupplyValid=False, lateSlots=43, channelErrors=43
        )
        evidence["udpCells"][0].update(
            sentPackets=390582,
            uniqueValidReceivedPackets=390577,
            activeUniqueValidReceivedPackets=390577,
            activeUniqueValidBytes=390577 * 1200,
        )
        evidence["dns"].update(unique=59993, completed=59993, unsent=7)
        result = assess_window(manifest, evidence)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["metrics"]["udpSentPackets"], 1_562_457)
        self.assertEqual(result["metrics"]["udpUnsentPackets"], 43)
        self.assertEqual(result["metrics"]["udpLossRate"], 5 / 1_562_457)
        self.assertEqual(result["metrics"]["dnsUnsentQueries"], 7)
        legacy = deepcopy(manifest)
        legacy["policy"].pop("senderAccounting")
        with self.assertRaises(ValueError):
            assess_window(legacy, evidence)
        evidence["dns"]["completed"] -= 1
        self.assertEqual(
            assess_window(manifest, evidence)["gates"]["dns"]["status"], "FAIL"
        )

    def test_raw_reference_never_waives_vole_processing_dns_or_memory(self):
        manifest = example_manifest()
        reference = reference_for(manifest)
        for axis in ("processing", "dns", "memory"):
            with self.subTest(axis=axis):
                evidence = closed_evidence(manifest)
                if axis == "processing":
                    evidence["httpCells"][0]["jsSucceeded"] = False
                elif axis == "dns":
                    evidence["dns"]["errors"] = 1
                else:
                    evidence["memory"]["peakBytes"] = MEMORY_LIMIT_BYTES + 1
                assessment = assess_window(manifest, evidence, reference=reference)
                self.assertTrue(assessment["reference"]["usable"])
                self.assertEqual(assessment["gates"][axis]["status"], "FAIL")
                self.assertFalse(assessment["accepted"])
        tcp_manifest = example_manifest(udp=False)
        reference = reference_for(tcp_manifest)
        reference.pop("udpSentPackets")
        reference.pop("udpReceivedPackets")
        self.assertTrue(assess_protocol_reference(tcp_manifest, reference)["usable"])
