"""OpenWrt matrix selection, packet path and restart boundaries."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from container_benchmark import linux_matrix_tcp, openwrt_egress, tcp_options
from container_benchmark.inputs import save, sha256
from container_benchmark.linux_lan import tun_config
from container_benchmark.mac_full_acceptance import automatic_relative_min_candidates
from container_benchmark.mac_full_collect import _linux_tun_verified
from container_benchmark.mac_full_plan import (
    LINUX_PATHS,
    OPENWRT_PACKET_PATH,
    build_plan,
    validate_manifest,
)
from container_benchmark.matrix import _checkpoint, execute_queue
from container_benchmark.port_budget import validate_profile_ports
from container_benchmark.pressure_catalog import catalogue


class RouterMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = build_plan(packet_path=OPENWRT_PACKET_PATH)

    def test_all_profiles_including_mptcp_and_brutal(self):
        rows = self.plan["windows"]
        profiles = catalogue()
        self.assertEqual(len(rows), 350)
        self.assertEqual(len(self.plan["rounds"]), 15)
        self.assertEqual(len(self.plan["groups"]), 37)
        self.assertEqual(
            {row["windowID"] for row in rows},
            {f"{key}::{mode}" for key in profiles for mode in ("js", "mixed")},
        )
        self.assertTrue(all(r["readiness"] == "runnable" for r in self.plan["rounds"]))
        self.assertEqual(len(self.plan["rounds"][12]["windowIDs"]), 4)
        for row in rows:
            validate_manifest(row)
            self.assertLessEqual(
                len(validate_profile_ports(profiles[row["profileID"]])), 50
            )
            self.assertEqual(automatic_relative_min_candidates(row), 10)
            self.assertEqual(row["workload"]["rateMbps"], 1000)
            self.assertEqual(row["workload"]["dns"]["qps"], 1000)
            self.assertEqual(row["policy"]["minimumEffectiveMbps"], 800)
            self.assertEqual(row["policy"]["maximumWeightedUDPLoss"], 0.01)

    def test_tun_requires_both_forwarding_directions_and_owner(self):
        tun = dict(
            kind=OPENWRT_PACKET_PATH,
            tunFlags=0x1001,
            autoRoute=True,
            autoDetectInterface=True,
            tunFDs=[7],
            routerPID=45,
            verification=True,
            fwForwardPackets=[1, 1, 10, 8],
            host_tun_preserved=True,
            routes_preserved=True,
            traffic_seen=True,
            packet_deltas=dict(
                rx_packets=8, tx_packets=10, rx_bytes=1024, tx_bytes=1278
            ),
        )
        run = dict(
            packetPath=OPENWRT_PACKET_PATH,
            routerTunVerified=True,
            routerTun=dict(verified=True, fds=[7], pid=45),
        )
        self.assertTrue(_linux_tun_verified(tun, run, 45, "direct"))
        self.assertFalse(_linux_tun_verified(tun, run, 46, "direct"))
        self.assertFalse(
            _linux_tun_verified(
                tun | {"fwForwardPackets": [1, 1, 10, 0]}, run, 45, "direct"
            )
        )

    def test_switch_requires_the_new_bound_socket_not_a_prior_flow(self):
        peer = ("172.31.251.3", 40622)
        row = {
            "remote": [openwrt_egress.TARGET, openwrt_egress.PORT],
            "local": list(peer),
            "mark": 1,
            "boundDevice": openwrt_egress.B,
        }
        prior = row | {"local": ["172.31.251.2", peer[1]]}
        verify = openwrt_egress._socket_proof
        self.assertEqual(verify([prior, row], openwrt_egress.B, peer), row)
        for wrong in (prior, row | {"mark": 0}, row | {"boundDevice": ""}):
            with self.assertRaises(ValueError):
                verify([wrong], openwrt_egress.B, peer)

    def test_only_mptcp_uses_mark_only_routing_on_both_cli_clients(self):
        for path in LINUX_PATHS:
            for profile in catalogue():
                tun = tun_config(profile)
                self.assertTrue(tun["auto-route"])
                if profile == tcp_options.MPTCP_PROFILE:
                    self.assertFalse(tun["auto-detect-interface"])
                    self.assertEqual(
                        linux_matrix_tcp.option_for(path, profile), "mptcp"
                    )
                else:
                    self.assertTrue(tun["auto-detect-interface"])
            self.assertEqual(
                linux_matrix_tcp.option_for(path, tcp_options.BRUTAL_PROFILE), "brutal"
            )

    def test_tcp_proof_correlates_the_owned_wan_socket_with_the_accepted_fd(self):
        for option, readback in (
            (
                "mptcp",
                dict(protocol=262, tcp_is_mptcp=1, negotiated=True, fallback=False),
            ),
            (
                "brutal",
                dict(
                    protocol=6,
                    algorithm="brutal",
                    tcp_info={"bytes_sent": 1000},
                    brutal={
                        "version": 0x020001,
                        "rate_bytes_per_second": tcp_options.BRUTAL_BPS,
                    },
                ),
            ),
        ):
            client, server = "192.168.65.10", "192.168.65.11"
            observed = dict(
                runID="run", windowID="window", client=client, port=24500, option=option
            )
            outgoing = readback | dict(local=[client, 34900], remote=[server, 24500])
            incoming = readback | dict(
                local=["::ffff:" + server, 24500], remote=["::ffff:" + client, 34900]
            )
            proof = dict(
                runID="run",
                windowID="window",
                client=client,
                server=server,
                ports=[24500],
                outgoing=observed
                | dict(sample={"status": "PASS", "sockets": [outgoing]}),
                incoming=observed
                | dict(sample={"status": "PASS", "sockets": [incoming]}),
            )
            self.assertTrue(linux_matrix_tcp.verified(proof, option))
            incoming["remote"][1] += 1
            self.assertFalse(linux_matrix_tcp.verified(proof, option))
            incoming["remote"][1] -= 1
            if option == "mptcp":
                incoming["fallback"] = True
            else:
                incoming["tcp_info"] = {"bytes_sent": 0}
            self.assertFalse(linux_matrix_tcp.verified(proof, option))

    def test_resume_only_keeps_unmodified_passed_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            args = SimpleNamespace(
                platform="openwrt-25",
                weak=False,
                stage=None,
                resume=None,
                conclusions=out,
                preflight_only=False,
                retest_passed=False,
            )
            calls = []

            def run(row, label, check):
                calls.append(label)
                report = {
                    "windowID": row["windowID"],
                    "preflightOnly": check,
                    "executionStatus": "PREFLIGHT_PASSED" if check else "MEASURED",
                    "diagnosticCheck": {"passed": check},
                    "acceptance": {"accepted": not check},
                }
                path = out / (label + ".json")
                save(path, report)
                return report, path

            binding = {"inputs": "base", "coreCommit": "a", "benchmarkCommit": "b"}

            def run_next():
                return execute_queue(
                    args,
                    self.plan,
                    self.plan["windows"][:2],
                    run,
                    lambda w: binding.copy(),
                )

            self.assertEqual(run_next(), 0)
            args.resume = out / "checkpoint.json"
            self.assertEqual(run_next(), 0)
            self.assertEqual(len(calls), 3)
            binding["coreCommit"] = "next"
            key = self.plan["windows"][0]["windowID"]
            args.impact_review = out / "scope.json"
            save(
                args.impact_review,
                {
                    "coreCommit": "next",
                    "benchmarkCommit": "b",
                    "checkpointSHA256": sha256(args.resume),
                    "reason": "Only the mixed rule path changed",
                    "unaffectedWindowIDs": [key],
                },
            )
            binding["inputs"] = "different-peer"
            with self.assertRaises(ValueError):
                run_next()
            binding["inputs"] = "base"
            self.assertEqual(run_next(), 0)
            self.assertEqual(
                [name for name in calls[3:] if not name.endswith("-check")], [calls[2]]
            )
            args.impact_review = None
            self.assertEqual(run_next(), 0)
            self.assertEqual(len(calls), 5)
            save(out / (calls[-1] + ".json"), {})
            with self.assertRaises(ValueError):
                _checkpoint(args, self.plan)
