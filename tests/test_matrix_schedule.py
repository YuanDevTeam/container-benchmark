"""The full and filtered catalogues share window identities on every platform."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO

from container_benchmark import mac_full_campaign, windows_uwp_compound
from container_benchmark.mac_full_plan import (
    ANDROID_PACKET_PATH,
    LINUX_PACKET_PATH,
    OPENWRT_PACKET_PATH,
    WINDOWS_PACKET_PATH,
    build_plan,
    scope_digest,
)
from container_benchmark.pressure_catalog import catalogue


class MatrixScheduleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = build_plan()

    def test_rounds_partition_the_catalogue_within_protocol_and_size_limits(self):
        groups = {g["groupID"]: g for g in self.shared["groups"]}
        windows = {w["windowID"]: w for w in self.shared["windows"]}
        scheduled = []
        for index, execution in enumerate(self.shared["rounds"], 1):
            self.assertEqual(execution["executionRound"], index)
            self.assertLessEqual(len(execution["groupIDs"]), 5)
            keys = []
            for group_id in execution["groupIDs"]:
                group = groups[group_id]
                self.assertEqual(group["executionRound"], index)
                self.assertLessEqual(len(group["profileIDs"]), 10)
                for key in group["windowIDs"]:
                    row = windows[key]
                    self.assertEqual(row["groupID"], group_id)
                    self.assertEqual(row["executionRound"], index)
                    self.assertEqual(row["protocolFamily"], group["protocolFamily"])
                    keys.append(key)
            self.assertLessEqual(len({windows[k]["profileID"] for k in keys}), 20)
            self.assertEqual(keys, execution["windowIDs"])
            scheduled.extend(keys)
        self.assertEqual(scheduled, list(windows))

    def test_ordinary_workload_is_shared_but_proofs_and_readiness_are_scoped(self):
        for path in (
            OPENWRT_PACKET_PATH,
            LINUX_PACKET_PATH,
            ANDROID_PACKET_PATH,
            WINDOWS_PACKET_PATH,
        ):
            with self.subTest(path=path):
                plan = build_plan(packet_path=path)
                self.assertEqual(plan["groups"], self.shared["groups"])
                for row, original in zip(
                    plan["windows"], self.shared["windows"], strict=True
                ):
                    self.assertEqual(row["windowID"], original["windowID"])
                    self.assertEqual(row["workload"], original["workload"])
                    self.assertEqual(row["processing"], original["processing"])
                    self.assertEqual(row["packetPath"], path)
                self.assertNotEqual(
                    scope_digest(plan["windows"][0]),
                    scope_digest(self.shared["windows"][0]),
                )
                readiness = [r["readiness"] for r in plan["rounds"]]
                if path == WINDOWS_PACKET_PATH:
                    self.assertEqual(readiness[12], "platform-unsupported")
                    self.assertEqual(len(plan["rounds"][12]["windowIDs"]), 4)
                    self.assertEqual(readiness.count("runnable"), 14)
                elif path == ANDROID_PACKET_PATH:
                    self.assertEqual(set(readiness), {"requires-device-preflight"})
                else:
                    self.assertEqual(set(readiness), {"runnable"})

    def test_filtered_plan_retains_original_group_round_and_window_identities(self):
        profiles = catalogue()
        names = ("wireguard", "vless-tcp-plain-mptcp")
        plan = build_plan([profiles[name] for name in names])
        expected = [row for row in self.shared["windows"] if row["profileID"] in names]
        self.assertEqual(plan["windows"], expected)
        self.assertEqual([r["executionRound"] for r in plan["rounds"]], [13, 15])
        for rows in (plan["groups"], plan["rounds"]):
            self.assertEqual(
                [key for row in rows for key in row["windowIDs"]],
                [w["windowID"] for w in expected],
            )

    def test_windows_adapter_and_campaign_publish_the_same_rounds(self):
        expected = build_plan(packet_path=WINDOWS_PACKET_PATH)
        for entry, options in (
            (windows_uwp_compound.main, []),
            (mac_full_campaign.main, ["--packet-path", WINDOWS_PACKET_PATH]),
        ):
            with self.subTest(entry=entry.__module__):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(entry(["--list", *options]), 0)
                listed = json.loads(output.getvalue())
                for key in ("workloadVersion", "counts", "groups", "rounds"):
                    self.assertEqual(listed[key], expected[key])
