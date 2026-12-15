import unittest
from copy import deepcopy

from container_benchmark.mac_full_plan import (
    PACKET_PATH,
    WORKLOAD_VERSION,
    build_plan,
    validate_manifest,
)
from container_benchmark.pressure_catalog import catalogue


class MacFullPlanTests(unittest.TestCase):
    def test_current_catalogue_has_two_mode_windows_per_profile(self):
        plan = build_plan()
        self.assertEqual(plan["workloadVersion"], WORKLOAD_VERSION)
        self.assertEqual(
            plan["counts"],
            {
                "profilesIncludingDirect": 175,
                "proxyProfiles": 174,
                "udpCapableIncludingDirect": 168,
                "tcpOnly": 7,
                "physicalPrimaryWindows": 350,
                "groups": 37,
                "executionRounds": 15,
                "visionCoverageAliases": 16,
            },
        )
        windows = plan["windows"]
        identifiers = [row["windowID"] for row in windows]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(
            identifiers,
            [
                f"{name}::{mode}"
                for group in plan["groups"]
                for name in group["profileIDs"]
                for mode in ("js", "mixed")
            ],
        )
        self.assertEqual(
            identifiers[:4],
            [
                "direct::js",
                "direct::mixed",
                "vless-xhttp-reality::js",
                "vless-xhttp-reality::mixed",
            ],
        )
        self.assertEqual({row["packetPath"] for row in windows}, {PACKET_PATH})

    def test_modified_quota_or_processing_cannot_keep_workload_version(self):
        manifest = build_plan([catalogue()["direct"]])["windows"][0]
        for field, value in (
            ("activeSeconds", 61),
            ("rateMbps", 900),
            ("httpBodyBytes", 4096),
            ("flows", 32),
        ):
            changed = deepcopy(manifest)
            changed["workload"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_manifest(changed)
        changed = deepcopy(manifest)
        changed["processing"]["js"] = False
        with self.assertRaises(ValueError):
            validate_manifest(changed)
        for historical in (
            {"workloadVersion": "mac-compound-http-https-udp-1000-mitm-js-native-v2"},
            {"packetPath": "darwin-socketpair-simulated-tun"},
        ):
            with self.subTest(historical=historical), self.assertRaises(ValueError):
                validate_manifest(manifest | historical)
