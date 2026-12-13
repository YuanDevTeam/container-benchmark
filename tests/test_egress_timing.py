"""Synthetic controller, echo and verification clocks."""

import unittest

from container_benchmark.egress_timing import describe_handover


def timing(samples):
    flow = {"responseTimeNs": 1500_000_000}
    return describe_handover(
        {
            "actions": [
                {
                    "action": "disable",
                    "events": [
                        {"event": "disable-request", "atMs": 1000},
                        {"event": "offline", "atMs": 1100},
                    ],
                }
            ],
            "phases": [
                {"action": "prefer-a"},
                {"action": "prefer-b"},
                {"action": "disable", "flows": {"tcp": flow, "udp": flow}},
            ],
            "sampling": [{"action": "disable", "verifiedNs": 1700_000_000}],
            "continuity": {
                "startedNs": 900_000_000,
                "transitions": [
                    {"confirmedMs": 10},
                    {"confirmedMs": 805},
                    {"startMs": 1000},
                ],
                "tcp": {"samples": samples},
                "udp": {"samples": samples},
            },
        }
    )


class TimingTest(unittest.TestCase):
    def test_early_echo_and_late_observer(self):
        data = timing(
            [
                {"sentMs": 70, "replyMs": 90, "coreSocket": {}},
                {"sentMs": 180, "replyMs": 210, "coreSocket": {}},
                {"sentMs": 220, "replyMs": 250},
                {"sentMs": 800, "replyMs": 840, "coreSocket": {}},
            ]
        )
        self.assertEqual(data["monitorConfirmedMs"], 705)
        tcp = data["tcp"]
        self.assertEqual(tcp["matchedGapMs"], 160)
        self.assertEqual(tcp["verifiedGapMs"], 510)
        self.assertEqual(tcp["continuousGapMs"], 750)
        self.assertEqual(tcp["continuousLagMs"], 240)
        self.assertEqual(tcp["verificationAfterFormalMs"], 200)
        self.assertEqual(tcp["firstVerifiedSource"], "phase")

    def test_new_owner_can_precede_formal_sampling(self):
        udp = timing([{"sentMs": 210, "replyMs": 230, "coreSocket": {}}])["udp"]
        self.assertEqual(udp["firstVerifiedMs"], 130)
        self.assertEqual(udp["firstVerifiedSource"], "continuity")
        self.assertEqual(udp["continuousLagMs"], 0)
        self.assertIsNone(udp["verifiedGapMs"])

    def test_missing_and_next_transition_do_not_invent_recovery(self):
        udp = timing(
            [{"sentMs": 220}, {"sentMs": 1100, "replyMs": 1200, "coreSocket": {}}]
        )["udp"]
        self.assertIsNone(udp["continuousLagMs"])
        self.assertIsNone(udp["continuousGapMs"])
