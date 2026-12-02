"""Offline checks for the independent weak-network memory acceptance."""

import unittest

from container_benchmark.mac_full_plan import (
    HTTP_FAMILIES,
    build_plan,
    manifest_for_profile,
)
from container_benchmark.mac_weak_acceptance import PHASES, assess
from container_benchmark.memory_policy import MEMORY_LIMIT_BYTES
from container_benchmark.pressure_catalog import catalogue


class WeakAcceptanceTests(unittest.TestCase):
    def test_weak_plan_keeps_both_modes_in_the_six_rounds(self):
        primary, weak = build_plan(), build_plan(weak_network=True)
        self.assertEqual(primary["rounds"], weak["rounds"])
        self.assertEqual(len(weak["windows"]), 350)
        self.assertNotEqual(primary["workloadVersion"], weak["workloadVersion"])
        self.assertEqual(weak["windows"][0]["workload"]["dns"]["uniqueQueries"], 11000)

    def test_memory_boundary_and_missing_weak_effect(self):
        manifest = manifest_for_profile(catalogue()["direct"], "js", weak_network=True)
        kernel = {
            "available": True,
            "metric": "physical_footprint",
            "unit": "bytes",
            "scope": "network-extension-process",
            "peakAvailable": True,
            "lifetimePeakBytes": MEMORY_LIMIT_BYTES,
            "finalObservation": True,
            "observationPoint": "after-core-stop-destroy-and-observer-join",
            "coverage": [
                *PHASES,
                "core-stop",
                "core-destroy",
                "observer-join",
                "final-kernel-read",
            ],
            "observedMonotonicNanoseconds": 20,
            "processID": 18,
        }
        stage = {"processID": 18, "currentAvailable": True}
        target = {
            "durationGuestNS": {"lower": 60 * 10**9, "upper": 60 * 10**9},
            **{
                key: {"finishedHostMonotonicNS": 20, "scheduledHostMonotonicNS": 10}
                for key in ("enable", "disable")
            },
        }
        sample = {
            "responseHeadElapsedNS": 21 * 10**9,
            "firstBodyReadElapsedNS": 23 * 10**9,
            "appBytes": 1024,
            "releasedH2Bytes": 1024,
            "prefetchedBodyBytes": 0,
            "concurrentEntities": 1,
        }
        record = {
            "executionStatus": "MEASURED",
            "driver": {
                "tun": {
                    "kind": "macos-ne-utun",
                    "interfaceName": "utun4",
                    "extensionPID": 18,
                    "ingressPackets": 5,
                    "egressPackets": 5,
                },
                "networkExtension": {
                    "pid": 18,
                    "freshWindow": True,
                    "stageMemory": {
                        key: stage | {"observedMonotonicNanoseconds": 1 + i}
                        for i, key in enumerate(PHASES)
                    },
                    "memory": kernel,
                },
                "client": {
                    "status": "MEASURED",
                    "dns": {"sent": 11000, "succeeded": 0, "timed_out": 11000},
                    "httpFlows": [
                        {
                            "flow": i,
                            "family": family,
                            "cnBranch": branch,
                            "direction": "down",
                            "errorCount": 10,
                            "slowRead": {"samples": [sample]},
                        }
                        for i, (family, branch) in enumerate(
                            (family, branch)
                            for family in HTTP_FAMILIES
                            for branch in ("hit", "miss")
                        )
                    ],
                },
            },
            "weakNetem": {
                "targets": {"hit": target, "miss": target},
                **dict.fromkeys(
                    ("scheduled", "joined", "restored", "trafficObserved"), True
                ),
            },
            "inputVerification": {"before": True, "after": True},
            "isolation": {"restored": True, "checks": 20},
            "cleanup": dict.fromkeys(
                (
                    "conclusionPersisted",
                    "exactResourcesClosed",
                    "privateMaterialsRemoved",
                ),
                True,
            ),
        }
        self.assertEqual(assess(manifest, record)["status"], "PASS")
        kernel["lifetimePeakBytes"] += 1
        self.assertEqual(assess(manifest, record)["status"], "FAIL")
        record["weakNetem"]["trafficObserved"] = False
        self.assertEqual(assess(manifest, record)["status"], "UNMEASURABLE")
