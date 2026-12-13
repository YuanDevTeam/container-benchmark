"""Synthetic offline owner receipts; no programs, keys or resources are opened."""

import hashlib
import json
import unittest
from copy import deepcopy

from container_benchmark.mac_full_collect import (
    _windows_peer_cleanup,
    bind_window,
    collect,
    public_record,
)
from container_benchmark.mac_full_inputs import full_flows
from container_benchmark.mac_full_plan import (
    LINUX_PACKET_PATH,
    MEMORY_LIMIT_BYTES,
    PACKET_PATH,
    manifest_for_profile,
)
from container_benchmark.mac_memory import (
    FINAL_OBSERVATION_POINT,
    MEMORY_COVERAGE,
    PROCESS_SCOPE,
)
from container_benchmark.pressure_catalog import Profile


class WindowsPeerCleanupTests(unittest.TestCase):
    def test_native_peer_uses_its_join_and_listener_receipts(self):
        process = {
            "pid": 4567,
            "startTicks": 58804,
            "listeners": [["172.24.63.250", 24510]],
        }
        close = {
            "joined": True,
            "exit_code": -15,
            "exited_before_close": False,
            "forced_signals": [],
        }
        peer = {
            "snapshots": {
                "before": {"processes": [process]},
                "after": {"processes": [process]},
            },
            "environment": {
                "server_cleanup": {
                    "status": "STOPPED",
                    "joined": True,
                    "processes": [close],
                }
            },
        }
        self.assertTrue(_windows_peer_cleanup(peer))
        peer["environment"]["server_cleanup"]["processes"] = [
            close | {"forced_signals": [9]}
        ]
        self.assertFalse(_windows_peer_cleanup(peer))
        peer["environment"]["server_cleanup"]["processes"] = [close]
        peer["snapshots"]["after"]["processes"] = [process | {"startTicks": 59903}]
        self.assertFalse(_windows_peer_cleanup(peer))


def fixture():
    profile = Profile("direct", "direct", modes=("tcp",))
    public = manifest_for_profile(profile, "js")
    flows = full_flows(public)
    prepared = {
        "runID": "r-public",
        "source": {"commit": "a" * 40, "dirty": False},
        "benchmarkSource": {"commit": "b" * 40, "dirty": False},
        "inputsSHA256": "c" * 64,
        "manifestSHA256": "d" * 64,
        "originManifestSHA256": "e" * 64,
        "windowIdentity": {
            "driverWindowID": "w-test",
            "acceptanceWindowID": public["windowID"],
        },
        "ports": {"plain": 28201, "tlsH1": 28202, "tlsH2": 28203},
        "proxyPorts": {
            "declaredCandidates": [],
            "actualCandidates": [],
            "maximumCandidatePorts": 50,
        },
        "geoData": {
            "revision": "f" * 40,
            "selection": "complete supplied non-lite DAT files; no filtering",
            "files": [
                {"name": "geosite.dat", "sha256": "1" * 64},
                {"name": "geoip.dat", "sha256": "2" * 64},
            ],
        },
        "dnsCarrier": {"kind": "owned-dns", "fixtureSHA256": "3" * 64},
        "dnsBackend": {"kind": "owned-full-dns-origin-v1", "fixtureSHA256": "9" * 64},
        "tls": {"originLeafSHA256": "4" * 64},
    }
    build = {
        "target": "aarch64-apple-darwin",
        "joined": True,
        "httpDiagnostics": False,
        "diagnosticSymbols": False,
        "fixtureSources": {
            "src/full_client.rs": "5" * 64,
            "src/compound_dns.rs": "a" * 64,
            "src/full_client/dns.rs": "b" * 64,
        },
    }
    token = "6" * 64
    token_hash = hashlib.sha256(bytes.fromhex(token)).hexdigest()
    driver_manifest = {
        "windowID": "w-test",
        "token": token,
        "mode": "js",
        "fullFlows": flows,
    }
    native_cells, client_rows, origin_rows = [], [], {"hit": [], "miss": []}
    seen_hash = hashlib.sha256(bytes([1]) + bytes(32767)).hexdigest()
    for row in flows:
        client_rows.append(
            {
                **row,
                "httpAdmissionPolicy": "complete-body-boundary-v2",
                "attemptedRequests": 1,
                "boundaryNotAdmittedRequests": 0,
                "failedBeforeAdmissionRequests": 0,
                "submittedBodyBytes": 65536 if row["direction"] == "up" else 0,
                "boundaryNotAdmittedBodyBytes": 0,
                "failedBeforeAdmissionBodyBytes": 0,
                "attemptFailures": 0,
                "errorCount": 0,
                "lastBoundaryNotAdmitted": None,
                "requests": 1,
                "completed": 1,
                "sentBodyBytes": 65536 if row["direction"] == "up" else 0,
                "deliveredBytes": 65536,
                "rawActiveReceivedBytes": 65536,
                "verifiedFinalActiveBytes": 65536,
                "fallbackActiveBytes": 0,
                "nativeOnlyActiveBytes": 0,
                "payloadValid": True,
                "sourceValid": True,
                "stageValid": True,
                "seenSHA256": seen_hash,
                "completeSHA256": seen_hash,
                "driver": {"joined": True, "normalClose": True},
            }
        )
        origin_rows[row["cnBranch"]].append(
            {
                "flow": row["flow"],
                "family": row["family"],
                "branch": row["cnBranch"],
                "direction": row["direction"],
                "accepted": 1,
                "completed": 1,
                "incomplete": 0,
                "duplicates": 0,
                "source_mismatches": 0,
                "invalid_bodies": 0,
                "invalid_stages": 0,
                "in_flight": 0,
                "tx_bytes": 65536 if row["direction"] == "down" else 0,
                "rx_bytes": 65536 if row["direction"] == "up" else 0,
                "seen_sha256": seen_hash,
                "complete_sha256": seen_hash,
                "origin_tls_version": 772 if row["family"] != "http-plain" else 0,
            }
        )
    for family in ("http-plain", "https-h1", "https-h2"):
        for direction in ("up", "down"):
            for branch in ("hit", "miss"):
                native_cells.append(
                    {
                        "family": family,
                        "direction": direction,
                        "cnBranch": branch,
                        **dict.fromkeys(
                            (
                                "jsSucceeded",
                                "rewriteVerified",
                                "finalDigestVerified",
                                "originalURLSelectionVerified",
                                "finalLengthPreserved",
                                "nativeRulesInactive",
                            ),
                            True,
                        ),
                    }
                )
    receipts = [
        {
            "cnBranch": branch,
            "clock": {
                "available": True,
                "sampleCount": 14,
                "setupSampleCount": 7,
                "setupComplete": True,
                "afterWindowSampleCount": 7,
                "afterWindowComplete": True,
                "offsetLowerNS": -100,
                "offsetUpperNS": 100,
                "uncertaintyNS": 100,
            },
            "receipt": {
                "receipt": {
                    "window_id": "w-test",
                    "token_sha256": token_hash,
                    "mode": "js",
                    "allowed_branch": branch,
                    "in_flight": 0,
                    "sealed": True,
                    "valid": True,
                    "flows": origin_rows[branch],
                }
            },
        }
        for branch in ("hit", "miss")
    ]
    client = {
        "windowID": "w-test",
        "formalWindow": True,
        "preflightOnly": False,
        "httpFlows": client_rows,
        "originReceipts": receipts,
        "evidence": {"httpCells": native_cells},
        "owners": {"joined": True},
    }
    cleanup = {
        "status": "STOPPED",
        "processes": [
            {
                "joined": True,
                "exit_code": 0,
                "output_overflow": False,
                "log_truncated": False,
            }
        ],
    }
    origins = {
        branch: {
            "started": True,
            "joined": True,
            "binarySHA256": "7" * 64,
            "container": {"joined": True, "name": "owned-" + branch},
            "serverCleanup": deepcopy(cleanup),
        }
        for branch in ("hit", "miss")
    }
    record = {
        "preparation": prepared,
        "candidatePorts": [],
        "driver": {"client": client, "windowID": "w-test"},
        "origins": origins,
        "peer": {"status": "NOT_APPLICABLE", "joined": True},
        "build": {"verified": True, "diagnosticOnly": False, "record": deepcopy(build)},
        "environment": {
            "platform": "Darwin",
            "architecture": "arm64",
            "hostIdentity": {"os": "owned-Darwin"},
            "environmentIdentity": {"runtime": "frozen"},
            "queueIdentity": {"mtu": 1500},
        },
        "inputVerification": {"before": True, "after": True},
        "portPreflightBeforeResources": True,
    }
    return public, driver_manifest, record, build


def drifting_clock(client, drift_ns):
    start_ns = 8_000_000_000
    active_end_ns = start_ns + 60_000_000_000
    drain_end_ns = active_end_ns + 10_000_000_000
    client["clockWindow"] = {
        "activeStartNS": start_ns,
        "activeEndNS": active_end_ns,
        "drainEndNS": drain_end_ns,
    }
    client["originStart"] = []
    for index, row in enumerate(client["originReceipts"], 1):
        origin_offset = index * 2_000_000_000
        row["clock"].update(
            offsetLowerNS=origin_offset - 100,
            offsetUpperNS=origin_offset + 100,
            afterOffsetLowerNS=origin_offset + drift_ns - 100,
            afterOffsetUpperNS=origin_offset + drift_ns + 100,
        )
        deadlines = {
            "start_mono_ns": start_ns + origin_offset,
            "active_end_mono_ns": active_end_ns + origin_offset,
            "seal_mono_ns": drain_end_ns + origin_offset,
        }
        row["receipt"]["receipt"].update(
            deadlines, sealed_at_mono_ns=deadlines["seal_mono_ns"] + 50_000
        )
        client["originStart"].append({"cnBranch": row["cnBranch"], "start": deadlines})
        row["clockBoundaries"] = {}
        for phase, scheduled, boundary in (
            ("start", start_ns, deadlines["start_mono_ns"]),
            ("activeEnd", active_end_ns, deadlines["active_end_mono_ns"]),
            ("drainEnd", drain_end_ns, deadlines["seal_mono_ns"]),
        ):
            elapsed = scheduled - start_ns
            center = scheduled - drift_ns * elapsed // (drain_end_ns - start_ns)
            row["clockBoundaries"][phase] = {
                "scheduledNS": scheduled,
                "originMonoNS": boundary,
                "samples": [
                    {
                        "localBeforeNS": center - 200_000,
                        "localAfterNS": center - 100_000,
                        "remoteReceiveMonoNS": boundary - 150_000,
                        "remoteSendMonoNS": boundary - 149_000,
                    },
                    {
                        "localBeforeNS": center + 100_000,
                        "localAfterNS": center + 200_000,
                        "remoteReceiveMonoNS": boundary + 149_000,
                        "remoteSendMonoNS": boundary + 150_000,
                    },
                ],
            }


class MacFullCollectTests(unittest.TestCase):
    def test_clock_boundary_proof_accepts_positive_and_negative_drift(self):
        for drift in (-29_000_000, 21_000_000):
            with self.subTest(drift=drift):
                public, manifest, record, _ = fixture()
                client = record["driver"]["client"]
                drifting_clock(client, drift)
                evidence = collect(public, manifest, record)
                proof = evidence["clockBoundaries"]
                self.assertTrue(evidence["input"]["clockMappingValid"])
                self.assertEqual(set(proof["origins"]), {"hit", "miss"})
                self.assertEqual(proof["maxErrorNS"], abs(drift) + 200_000)
                ending = proof["origins"]["miss"]["drainEnd"]
                self.assertEqual(ending["method"], "causal")
                self.assertEqual(
                    ending["lowerNS"],
                    client["clockWindow"]["drainEndNS"] - drift - 200_000,
                )
                self.assertEqual(ending["upperNS"] - ending["lowerNS"], 400_000)

    def test_complete_boundary_proof_accepts_missing_and_partial_tail_samples(self):
        public, manifest, record, _ = fixture()
        client = record["driver"]["client"]
        drifting_clock(client, 21_000_000)
        missing, partial = (origin["clock"] for origin in client["originReceipts"])
        for field in (
            "afterOffsetLowerNS",
            "afterOffsetUpperNS",
            "afterWindowSampleCount",
            "afterWindowComplete",
        ):
            del missing[field]
        missing["sampleCount"] = 7
        partial.update(
            sampleCount=10, afterWindowSampleCount=3, afterWindowComplete=False
        )
        evidence = collect(public, manifest, record)
        self.assertTrue(evidence["input"]["clockMappingValid"])
        self.assertEqual(evidence["clockBoundaries"]["maxErrorNS"], 21_200_000)

    def test_common_offset_and_live_probe_bound_one_missing_side(self):
        public, manifest, record, _ = fixture()
        client = record["driver"]["client"]
        drifting_clock(client, 0)
        for index, origin in enumerate(client["originReceipts"]):
            edge = origin["clockBoundaries"]["start"]
            edge["samples"] = edge["samples"][index : index + 1]
            offset = edge["originMonoNS"] - edge["scheduledNS"]
            origin["clock"].update(
                offsetLowerNS=offset - 100_000,
                offsetUpperNS=offset + 100_000,
                afterOffsetLowerNS=offset - 60_000,
                afterOffsetUpperNS=offset + 25_000,
            )
        evidence = collect(public, manifest, record)
        self.assertTrue(evidence["input"]["clockMappingValid"])
        scheduled = client["clockWindow"]["activeStartNS"]
        for origin, upper in zip(
            client["originReceipts"], (49_000, 50_000), strict=True
        ):
            edge = evidence["clockBoundaries"]["origins"][origin["cnBranch"]]["start"]
            self.assertEqual(edge["method"], "common-offset")
            self.assertEqual(edge["lowerNS"], scheduled - 25_000)
            self.assertEqual(edge["upperNS"], scheduled + upper)

    def test_common_offset_requires_complete_calibration_and_matching_near_probe(self):
        for defect in (
            "partial tail",
            "unmatched probe",
            "stale probe",
            "no direct side",
        ):
            with self.subTest(defect=defect):
                public, manifest, record, _ = fixture()
                client = record["driver"]["client"]
                drifting_clock(client, 0)
                origin = client["originReceipts"][0]
                edge = origin["clockBoundaries"]["start"]
                edge["samples"].pop()
                sample = edge["samples"][0]
                if defect == "partial tail":
                    origin["clock"].update(afterWindowComplete=False)
                elif defect == "unmatched probe":
                    sample["remoteReceiveMonoNS"] -= 1_000_000
                    sample["remoteSendMonoNS"] -= 1_000_000
                elif defect == "stale probe":
                    for key in sample:
                        sample[key] -= 63_000_000
                else:
                    sample["remoteReceiveMonoNS"] = edge["originMonoNS"] - 500
                    sample["remoteSendMonoNS"] = edge["originMonoNS"] + 500
                    sample["localBeforeNS"] = edge["scheduledNS"] - 50_000
                    sample["localAfterNS"] = edge["scheduledNS"] + 50_000
                evidence = collect(public, manifest, record)
                self.assertFalse(evidence["input"]["clockMappingValid"])
                self.assertNotIn("clockBoundaries", evidence)

    def test_clock_boundary_proof_rejects_incomplete_or_inconsistent_evidence(self):
        for defect in (
            "sample",
            "round trip",
            "bracket",
            "deadline",
            "setup",
            "outside margin",
        ):
            with self.subTest(defect=defect):
                public, manifest, record, _ = fixture()
                client = record["driver"]["client"]
                drifting_clock(
                    client, 63_000_000 if defect == "outside margin" else 21_000_000
                )
                origin = client["originReceipts"][0]
                samples = origin["clockBoundaries"]["activeEnd"]["samples"]
                if defect == "sample":
                    samples[0]["localBeforeNS"] = samples[0]["localAfterNS"] + 1
                elif defect == "round trip":
                    samples[0]["remoteReceiveMonoNS"] -= 1_000_000
                elif defect == "bracket":
                    samples.pop()
                elif defect == "deadline":
                    client["originStart"][0]["start"]["active_end_mono_ns"] += 1
                elif defect == "setup":
                    origin["clock"]["setupSampleCount"] = 6
                evidence = collect(public, manifest, record)
                self.assertFalse(evidence["input"]["clockMappingValid"])
                self.assertNotIn("clockBoundaries", evidence)

    def test_new_clock_receipts_cannot_fall_back_to_the_legacy_gate(self):
        public, manifest, record, _ = fixture()
        self.assertTrue(collect(public, manifest, record)["input"]["clockMappingValid"])
        client = record["driver"]["client"]
        for origin in client["originReceipts"]:
            origin["clock"].update(afterOffsetLowerNS=None, afterOffsetUpperNS=None)
        self.assertTrue(collect(public, manifest, record)["input"]["clockMappingValid"])

        incomplete_legacy = deepcopy(record)
        incomplete_legacy["driver"]["client"]["originReceipts"][0]["clock"].update(
            sampleCount=13, afterWindowSampleCount=6, afterWindowComplete=False
        )
        self.assertFalse(
            collect(public, manifest, incomplete_legacy)["input"]["clockMappingValid"]
        )

        drifting_clock(client, 21_000_000)
        del client["clockWindow"]
        for declared in ("tail", "boundaries"):
            with self.subTest(declared=declared):
                downgraded = deepcopy(record)
                for origin in downgraded["driver"]["client"]["originReceipts"]:
                    if declared == "tail":
                        del origin["clockBoundaries"]
                    else:
                        origin["clock"].update(
                            afterOffsetLowerNS=None, afterOffsetUpperNS=None
                        )
                self.assertFalse(
                    collect(public, manifest, downgraded)["input"]["clockMappingValid"]
                )

    def test_native_pacing_and_signal_receipts_match_formal_ne(self):
        public, manifest, record, build = fixture()
        driver = record["driver"]
        driver["nativeIO"] = {"signalTaskJoined": True, "joined": True}
        driver["coreLifecycle"] = {"stopOK": True, "destroyOK": True}
        driver["networkExtension"] = {
            "joined": True,
            "disconnected": True,
            "forcedTermination": False,
        }
        record["driverProcess"] = dict.fromkeys(
            ("joined", "processGroupEmpty", "outputReaderJoined"), True
        )
        record["routing"] = {"joined": True}
        client = driver["client"]
        for key, role in (("pacing", "business"), ("dns", "dns")):
            client[key] = {
                "pacingTimer": {"backend": "ordinary", "healthy": True},
            }
            receipt = {
                "schemaVersion": 1,
                "kind": "qos",
                "ownerRole": role,
                "healthy": True,
                "cleanupReturned": True,
                "nativePolicyRequested": False,
                "selfPortAcquired": False,
            }
            if key == "dns":
                client[key]["pacingTimer"]["threadScheduling"] = receipt
            else:
                client[key].update(batchLimit=16, threadScheduling=receipt)
        client["dns"]["runtimeOwner"] = {"kind": "dedicated"} | dict.fromkeys(
            (
                "threadCreated",
                "runtimeCreated",
                "resultReceived",
                "nativeThreadJoined",
                "runtimeDropped",
                "healthy",
            ),
            True,
        )
        bound = bind_window(public, record["preparation"], build, "8" * 64, record)
        evidence = collect(bound, manifest, record)
        self.assertIs(evidence["input"]["ownerReceiptsValid"], True)
        self.assertIs(evidence["lifecycle"]["allOwnersJoined"], True)
        client["dns"]["pacingTimer"]["threadScheduling"]["nativePolicyRequested"] = True
        driver["nativeIO"]["signalTaskJoined"] = False
        evidence = collect(bound, manifest, record)
        self.assertIs(evidence["input"]["ownerReceiptsValid"], False)
        self.assertIs(evidence["lifecycle"]["allOwnersJoined"], False)

    @staticmethod
    def add_partial_boundary(record):
        row = next(
            row
            for row in record["driver"]["client"]["httpFlows"]
            if row["direction"] == "up"
        )
        row.update(
            attemptedRequests=2,
            boundaryNotAdmittedRequests=1,
            submittedBodyBytes=65536 + 57344,
            boundaryNotAdmittedBodyBytes=57344,
            lastBoundaryNotAdmitted={
                "sequence": 7,
                "sentBodyBytes": 57344,
                "headerCommitted": True,
                "bodySubmissionComplete": False,
                "uploadActiveBoundary": True,
                "activeBoundaryPhase": "body",
                "protocolComplete": False,
                "complete": False,
                "finalValid": False,
                "responseStatus": None,
                "originReceipt": None,
                "rawReceivedBytes": 0,
                "verifiedFinalActiveBytes": 0,
                "deliveredBodyBytes": 0,
                "startedOffsetNS": 59_999_069_250,
                "finishedOffsetNS": 60_000_787_042,
                "error": "H2 upload capacity crossed active boundary",
            },
        )
        return row

    def test_partial_boundary_attempt_retains_the_completed_origin_cohort(self):
        public, manifest, record, _ = fixture()
        baseline = collect(public, manifest, record)
        row = self.add_partial_boundary(record)
        evidence = collect(public, manifest, record)
        self.assertEqual(row["submittedBodyBytes"], 65536 + 57344)
        self.assertTrue(evidence["originAccounting"]["countersConserved"])
        self.assertEqual(evidence["httpCells"], baseline["httpCells"])
        self.assertTrue(
            all(cell["completeByDeadline"] for cell in evidence["httpCells"])
        )

    def test_independent_http_receipts_join_every_actual_flow(self):
        public, manifest, record, _ = fixture()
        evidence = collect(public, manifest, record)
        self.assertEqual(len(evidence["httpCells"]), 12)
        self.assertTrue(evidence["originAccounting"]["countersConserved"])
        self.assertTrue(
            all(
                row["originClientSequenceReceiptsMatch"]
                for row in evidence["httpCells"]
            )
        )
        self.assertEqual(
            sum(row["verifiedFinalActiveBytes"] for row in evidence["httpCells"]),
            64 * 65536,
        )
        # Missing scheduling/readback evidence cannot inherit the good bodies.
        self.assertNotIn("ownerReceiptsValid", evidence["input"])

    def test_exact_extension_kernel_memory_and_bidirectional_utun_are_required(self):
        public, manifest, record, _ = fixture()
        memory = {
            "schemaVersion": 1,
            "metric": "physical_footprint",
            "unit": "bytes",
            "processID": 4242,
            "available": True,
            "currentAvailable": True,
            "peakAvailable": True,
            "currentBytes": 16 * 1024**2,
            "lifetimePeakBytes": MEMORY_LIMIT_BYTES,
            "machStatus": 0,
            "returnedWords": 84,
            "finalObservation": True,
            "observationPoint": FINAL_OBSERVATION_POINT,
            "scope": PROCESS_SCOPE,
            "coverage": list(MEMORY_COVERAGE),
        }
        record["driver"]["networkExtension"] = {
            "pid": 4242,
            "memory": memory,
            "usage": {
                "userCPUMicros": 2000000,
                "systemCPUMicros": 1000000,
                "maxRSSBytes": 100 * 1024**2,
            },
            "actualWallSeconds": 75,
        }
        record["driver"]["tun"] = {
            "kind": PACKET_PATH,
            "interfaceName": "utun7",
            "extensionPID": 4242,
            "ingressPackets": 100,
            "egressPackets": 99,
        }
        record["driver"]["parentSelfResources"] = {
            "userCPUMicros": 1000000,
            "systemCPUMicros": 2000000,
        }
        record["driverProcess"] = {"elapsed_seconds": 80}
        evidence = collect(public, manifest, record)
        self.assertEqual(evidence["memory"]["peakBytes"], MEMORY_LIMIT_BYTES)
        self.assertTrue(evidence["identity"]["nativeTunVerified"])
        self.assertEqual(evidence["identity"]["packetPath"], PACKET_PATH)
        self.assertEqual(
            evidence["cpuReference"]["networkExtension"]["totalCPUSeconds"], 3
        )
        self.assertEqual(
            evidence["cpuReference"]["networkExtension"]["averagePercentOfOneCPU"], 4
        )
        self.assertEqual(
            evidence["cpuReference"]["generatorParent"]["averagePercentOfOneCPU"], 3.75
        )
        record["driver"]["tun"]["egressPackets"] = 0
        self.assertFalse(
            collect(public, manifest, record)["identity"]["nativeTunVerified"]
        )
        record["driver"]["tun"]["egressPackets"] = 99
        record["driver"]["networkExtension"]["pid"] = 4243
        invalid = collect(public, manifest, record)
        self.assertFalse(invalid["memory"]["available"])
        self.assertNotIn("peakBytes", invalid["memory"])
        self.assertFalse(invalid["identity"]["nativeTunVerified"])

    def test_linux_receipts_require_cli_owned_tun_and_strict_vole_execution(self):
        _, manifest, record, _ = fixture()
        profile = Profile("direct", "direct", modes=("tcp",))
        public = manifest_for_profile(profile, "js", packet_path=LINUX_PACKET_PATH)
        core_sha, generator_sha = "1" * 64, "2" * 64
        public["identity"] = {"coreBinarySHA256": core_sha}
        client = record["driver"].pop("client")
        client.update(processingMode="js", referenceClient=None, status="MEASURED")
        wrapper = {
            "executionDriver": "linux-vole",
            "client": "vole",
            "packetPath": LINUX_PACKET_PATH,
            "processingMode": "js",
            "driver": deepcopy(client),
        }
        guest = {
            "driver": client,
            "workload": wrapper,
            "client": {"pid": 4321},
            "execution": {
                "client": "vole",
                "packetPath": LINUX_PACKET_PATH,
                "coreSHA256": core_sha,
                "driverSHA256": generator_sha,
                "inputsVerified": True,
                "ready": True,
                "routerTunVerified": True,
                "routerTun": {"fds": [7], "pid": 4242, "verified": True},
                "coreProcess": {"pid": 4242, "executableDeviceInode": "7:12"},
                "driverProcess": {"pid": 4321, "executableDeviceInode": "7:13"},
            },
            "tun": {
                "kind": LINUX_PACKET_PATH,
                "tunFlags": 0x1001,
                "routerPID": 4242,
                "tunFDs": [7],
                "verification": True,
                "autoRoute": True,
                "autoDetectInterface": True,
                "fwForwardPackets": [4, 4, 6, 6],
                "packet_deltas": dict.fromkeys(
                    ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes"), 1
                ),
                "host_tun_preserved": True,
                "routes_preserved": True,
                "traffic_seen": True,
            },
            "memory": {
                "pid": 4242,
                "identity": {"start": 312, "executable_device_inode": "7:12"},
                "samples": 80,
                "memory_available": True,
                "proc_vm_hwm_peak_bytes": 100 * 1024**2,
                "sampled_current_max_bytes": 90 * 1024**2,
            },
        }
        record.update(linuxGuest=guest, linuxGeneratorSHA256=generator_sha)
        evidence = collect(public, manifest, record)
        self.assertEqual(evidence["identity"]["packetPath"], LINUX_PACKET_PATH)
        self.assertTrue(evidence["identity"]["nativeTunVerified"])
        self.assertTrue(evidence["identity"]["nativeExecutionVerified"])
        self.assertTrue(evidence["identity"]["freshLinuxProcess"])
        self.assertEqual(evidence["memory"]["scope"], "linux-core-process")
        self.assertEqual(evidence["memory"]["peakBytes"], 100 * 1024**2)
        guest["tun"]["autoDetectInterface"] = False
        forged = collect(public, manifest, record)
        self.assertFalse(forged["identity"]["nativeTunVerified"])
        self.assertNotIn("packetPath", forged["identity"])
        guest["tun"]["autoDetectInterface"] = True
        client["referenceClient"] = wrapper["driver"]["referenceClient"] = "mihomo"
        forged = collect(public, manifest, record)
        self.assertFalse(forged["identity"]["nativeExecutionVerified"])

    def test_public_export_excludes_dynamic_tokens_keys_and_raw_runtime(self):
        public, manifest, record, build = fixture()
        bound = bind_window(public, record["preparation"], build, "8" * 64, record)
        output = public_record(
            {
                "acceptanceManifest": bound,
                "evidence": collect(public, manifest, record),
                "token": manifest["token"],
                "driver": {"token": manifest["token"]},
                "actualExecutionContext": {
                    "controlToken": "do-not-export",
                    "privateKey": "-----BEGIN PRIVATE KEY-----",
                    "tokenSHA256": "9" * 64,
                },
            }
        )
        encoded = json.dumps(output)
        self.assertNotIn(manifest["token"], encoded)
        self.assertNotIn("do-not-export", encoded)
        self.assertNotIn("BEGIN PRIVATE KEY", encoded)
        self.assertIn("9" * 64, encoded)
