"""Footprint acceptance must not depend on RSS or diagnostic samples."""

import unittest

from container_benchmark import mac_memory
from container_benchmark.memory_policy import MEMORY_LIMIT_BYTES


def footprint_receipt(peak=MEMORY_LIMIT_BYTES, pid=4242):
    return {
        "schemaVersion": 1,
        "metric": "physical_footprint",
        "unit": "bytes",
        "processID": pid,
        "available": True,
        "currentAvailable": True,
        "peakAvailable": True,
        "currentBytes": min(16 * 1024**2, peak),
        "lifetimePeakBytes": peak,
        "machStatus": 0,
        "returnedWords": 84,
        "finalObservation": True,
        "observationPoint": mac_memory.FINAL_OBSERVATION_POINT,
        "scope": mac_memory.PROCESS_SCOPE,
        "coverage": list(mac_memory.MEMORY_COVERAGE),
    }


def extension_memory(peak=MEMORY_LIMIT_BYTES, rss=80 * 1024**2):
    return {
        "pid": 4242,
        "memory": footprint_receipt(peak),
        "usage": {"maxRSSBytes": rss},
    }


class MacMemoryTests(unittest.TestCase):
    def test_footprint_boundary_is_inclusive_and_rss_is_only_diagnostic(self):
        passed = mac_memory.evaluate(extension_memory(), qualified=True)
        self.assertEqual(passed["status"], "PASS")
        self.assertEqual(passed["peakBytes"], MEMORY_LIMIT_BYTES)
        self.assertEqual(passed["resident"]["peakBytes"], 80 * 1024**2)
        failed = mac_memory.evaluate(
            extension_memory(MEMORY_LIMIT_BYTES + 1, rss=1024), qualified=True
        )
        self.assertEqual(failed["status"], "FAIL")
        self.assertTrue(failed["qualified"])

    def test_missing_footprint_cannot_use_rss_or_phase_peak(self):
        for replacement in ({}, {"metric": "rss", "lifetimePeakBytes": 1024}):
            extension = extension_memory()
            extension["memory"] = replacement
            extension["memoryObserver"] = {
                "snapshots": [{"taskVM": {"physicalFootprintPeakBytes": 1024}}]
            }
            result = mac_memory.evaluate(extension, qualified=True)
            self.assertEqual(result["observedStatus"], "UNKNOWN")
            self.assertEqual(result["status"], "NOT_QUALIFIED")
            self.assertIsNone(result["peakBytes"])

    def test_extension_pid_scope_and_final_observation_must_match(self):
        for mutate in (
            lambda owner: owner.update(pid=4243),
            lambda owner: owner.pop("pid"),
            lambda owner: owner["memory"].pop("scope"),
            lambda owner: owner["memory"].update(coverage=["active"]),
            lambda owner: owner["memory"].update(finalObservation=False),
        ):
            extension = extension_memory()
            mutate(extension)
            self.assertFalse(
                mac_memory.evaluate(extension, qualified=True)["qualified"]
            )

    def test_diagnostic_or_incomplete_load_keeps_observation_without_qualification(
        self,
    ):
        result = mac_memory.evaluate(extension_memory(), qualified=False)
        self.assertEqual(result["observedStatus"], "PASS")
        self.assertEqual(result["status"], "NOT_QUALIFIED")
        self.assertEqual(result["peakBytes"], MEMORY_LIMIT_BYTES)
        direct = mac_memory.evaluate({}, qualified=False, applicable=False)
        self.assertEqual(direct["status"], "NOT_APPLICABLE")
