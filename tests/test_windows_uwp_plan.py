import json
import unittest
from collections import Counter
from contextlib import redirect_stdout
from io import StringIO

from container_benchmark import mac_full_campaign, windows_uwp_compound
from container_benchmark.mac_full_plan import (
    ANDROID_PACKET_PATH,
    WINDOWS_PACKET_PATH,
    build_plan,
)
from container_benchmark.windows_uwp_plan import (
    DEFAULT_SCHEDULE,
    MAX_PROFILES_PER_ROUND,
    SCHEDULES,
    build_windows_plan,
)


class WindowsUwpPlanTests(unittest.TestCase):
    def setUp(self):
        self.shared = build_plan(packet_path=WINDOWS_PACKET_PATH)
        self.windows = build_windows_plan()

    def test_schedule_metadata_and_legacy_fallback(self):
        self.assertEqual(SCHEDULES, ("legacy", "windows-v3"))
        self.assertEqual(DEFAULT_SCHEDULE, "windows-v3")
        self.assertEqual(build_windows_plan("legacy"), self.shared)
        self.assertEqual(self.windows["scheduleVersion"], DEFAULT_SCHEDULE)
        android = build_windows_plan(packet_path=ANDROID_PACKET_PATH)
        self.assertEqual(
            {row["readiness"] for row in android["rounds"]},
            {"requires-device-preflight"},
        )

    def test_windows_keep_their_ids_and_workload(self):
        original = {row["windowID"]: row for row in self.shared["windows"]}
        scheduled = {row["windowID"]: row for row in self.windows["windows"]}
        self.assertEqual(len(self.windows["windows"]), 350)
        self.assertEqual(scheduled.keys(), original.keys())
        profiles = Counter(row["profileID"] for row in scheduled.values())
        self.assertEqual(len(profiles), 175)
        self.assertEqual(set(profiles.values()), {2})
        for key, row in scheduled.items():
            self.assertEqual(
                row,
                original[key]
                | {"groupID": row["groupID"], "executionRound": row["executionRound"]},
            )

    def test_windows_groups_and_rounds_use_consistent_coordinates(self):
        groups = self.windows["groups"]
        rounds = self.windows["rounds"]
        self.assertEqual(len(groups), 37)
        self.assertEqual(len(rounds), 15)
        self.assertEqual(
            [len(row["windowIDs"]) for row in rounds],
            [26, 8, 40, 40, 30, 16, 34, 38, 12, 20, 22, 20, 4, 16, 24],
        )
        self.assertEqual(
            [row["readiness"] for row in rounds],
            ["runnable"] * 12 + ["platform-unsupported"] + ["runnable"] * 2,
        )
        groups_by_id = {group["groupID"]: group for group in groups}
        windows_by_id = {w["windowID"]: w for w in self.windows["windows"]}
        for round_id, execution in enumerate(rounds, 1):
            self.assertEqual(execution["executionRound"], round_id)
            self.assertLessEqual(len(execution["groupIDs"]), 5)
            round_profiles = {
                windows_by_id[key]["profileID"] for key in execution["windowIDs"]
            }
            self.assertLessEqual(len(round_profiles), MAX_PROFILES_PER_ROUND)
            round_windows = []
            for group_id in execution["groupIDs"]:
                group = groups_by_id[group_id]
                self.assertEqual(group["executionRound"], round_id)
                self.assertLessEqual(len(group["profileIDs"]), 10)
                round_windows.extend(group["windowIDs"])
            self.assertEqual(round_windows, execution["windowIDs"])

    def test_unified_cli_list_matches_windows_plan(self):
        expected = {
            key: self.windows[key]
            for key in (
                "schemaVersion",
                "workloadVersion",
                "counts",
                "groups",
                "rounds",
            )
        }
        out_uwp = StringIO()
        with redirect_stdout(out_uwp):
            self.assertEqual(windows_uwp_compound.main(["--list"]), 0)
        listed_uwp = json.loads(out_uwp.getvalue())
        self.assertEqual(listed_uwp.pop("scheduleVersion"), DEFAULT_SCHEDULE)
        self.assertEqual(listed_uwp, expected)

        out_campaign = StringIO()
        with redirect_stdout(out_campaign):
            self.assertEqual(
                mac_full_campaign.main(
                    ["--list", "--packet-path", WINDOWS_PACKET_PATH]
                ),
                0,
            )
        self.assertEqual(json.loads(out_campaign.getvalue()), expected)
