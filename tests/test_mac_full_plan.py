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
                "groups": 27,
                "executionRounds": 6,
                "visionCoverageAliases": 16,
            },
        )
        self.assertEqual(
            [len(row["groupIDs"]) for row in plan["rounds"]], [5, 5, 5, 5, 5, 2]
        )
        self.assertEqual(
            [len(row["windowIDs"]) for row in plan["rounds"]], [82, 100, 42, 68, 52, 6]
        )
        vless_groups = [
            group for group in plan["groups"] if group["protocolFamily"] == "vless"
        ]
        self.assertEqual(vless_groups, plan["groups"][1 : 1 + len(vless_groups)])
        self.assertEqual(vless_groups[-1]["profileIDs"], ["vless-xray-xhttp-h3-smux"])
        for group in plan["groups"]:
            self.assertLessEqual(len(group["profileIDs"]), 10)
        identifiers = [row["windowID"] for row in plan["windows"]]
        self.assertEqual(len(set(identifiers)), 350)
        self.assertEqual(identifiers[:2], ["direct::js", "direct::mixed"])
        self.assertEqual({row["packetPath"] for row in plan["windows"]}, {PACKET_PATH})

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
