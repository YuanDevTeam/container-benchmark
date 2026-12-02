"""Offline contracts for the scoped Linux weak-network owner."""

import hashlib
import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from container_benchmark import mac_weak_shaping as host

SOURCE = Path(__file__).resolve().parents[1] / "fixtures/workload/weak_netem.py"
SPEC = importlib.util.spec_from_file_location("weak_netem_fixture", SOURCE)
guest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest)


def target(root, role, last, *, tcp=(28201, 28202, 28203), udp=(28300,), excluded=()):
    address = f"192.168.65.{last}"
    instance = Mock(spec=host.LinuxGuest)
    instance.root = root
    instance.role = "protocol-peer" if role == "peer" else f"full-origin-{role}"
    instance.record = {"network_mode": "nat", "started": True}
    instance.ipv4 = address
    instance.name = role
    return host.WeakNetemTarget(
        role, instance, "192.168.65.1", address, tcp, udp, excluded_ports=excluded
    )


def fake_guest(argv, log, *, timeout):
    action, raw = argv[3:]
    parameters = guest.configuration(json.loads(raw))
    common = {
        "owner": hashlib.sha256(raw.encode()).hexdigest(),
        "fixtureSHA256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    }
    if action == "prepare":
        receipt = {"phase": "prepared"}
    elif action == "cleanup":
        receipt = {"phase": "cleaned", "restored": True}
    else:
        assert timeout == 15
        fixture = guest.Netem(parameters)

        def counters(value):
            return {
                direction: {"packets": value, "bytes": 100 * value, "drops": 0}
                for direction in fixture.directions
            }

        start = 1000 if action == "enable" else 60_000_001_000
        receipt = {
            "phase": "enabled" if action == "enable" else "disabled",
            "startedGuestMonotonicNS": start,
            "finishedGuestMonotonicNS": start + 2,
            "gatesBefore": dict.fromkeys(fixture.directions, action == "disable"),
            "gatesAfter": dict.fromkeys(fixture.directions, action == "enable"),
            "qdiscsBefore": counters(3 if action == "enable" else 13),
            "qdiscs": counters(4 if action == "enable" else 13),
        }
    log.write_text(json.dumps(common | receipt))


class MacWeakShapingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name).resolve()
        (directory / ".work").mkdir()
        self.root = directory / ".work/run"
        self.root.mkdir()
        scoped_root = patch.object(host, "BENCHMARK_ROOT", directory)
        scoped_root.start()
        self.addCleanup(scoped_root.stop)

    def test_filters_shape_only_exact_lab_tuples_in_each_direction(self):
        selected = target(self.root, "hit", 4)
        config = guest.configuration(host._config(selected, run_id="r", window_id="w"))
        fixture = guest.Netem(config)
        up, down = (
            list(fixture.classifiers(direction)) for direction in ("up", "down")
        )
        self.assertEqual(len(up), len(selected.tcp_ports) + len(selected.udp_ports))
        self.assertEqual(len(down), len(up))
        self.assertIn("src_ip 192.168.65.1/32 dst_ip 192.168.65.4/32", " ".join(up[0]))
        self.assertIn("ip_proto tcp dst_port 28201 action mirred", " ".join(up[0]))
        self.assertIn(
            "src_ip 192.168.65.4/32 dst_ip 192.168.65.1/32", " ".join(down[0])
        )
        self.assertIn("ip_proto udp src_port 28300 action mirred", " ".join(down[-1]))
        self.assertIn(
            "delay 40ms 10ms loss random 0.5% rate 15mbit",
            " ".join(fixture.command("up")),
        )
        self.assertIn("limit 1024", " ".join(fixture.command("down")))
        self.assertNotEqual(fixture.seeds["up"], fixture.seeds["down"])
        self.assertEqual(fixture.seeds, guest.Netem(config | {"windowID": "w2"}).seeds)

    def test_rejects_management_ports_before_calling_any_guest(self):
        for invalid in (
            target(self.root, "peer", 4, tcp=(22,)),
            target(self.root, "peer", 4, tcp=(30001,), excluded=(30001,)),
            target(self.root, "peer", 4, tcp=range(30000, 30051)),
        ):
            with self.subTest(invalid=invalid.tcp_ports), self.assertRaises(ValueError):
                host.WeakNetem(self.root, run_id="r", window_id="w", targets=(invalid,))
            invalid.guest.execute.assert_not_called()

    def test_rejects_unowned_guest_and_foreign_barrier(self):
        selected = target(self.root, "peer", 4)
        selected.guest.root = self.root.parent
        with self.assertRaisesRegex(ValueError, "live owned Linux guest"):
            host.WeakNetem(self.root, run_id="r", window_id="w", targets=(selected,))
        selected.guest.root = self.root
        selected.guest.execute.side_effect = fake_guest
        with (
            host.WeakNetem(
                self.root, run_id="r", window_id="w", targets=(selected,)
            ) as owner,
            self.assertRaisesRegex(ValueError, "exact generator barrier"),
        ):
            owner.schedule({"runID": "other", "windowID": "w"})
        self.assertTrue(owner.record["restored"])
        self.assertFalse(owner.record["trafficObserved"])

    def test_direct_slots_partition_rate_and_join_both_transitions(self):
        targets = (target(self.root, "hit", 4), target(self.root, "miss", 5))
        for selected in targets:
            selected.guest.execute.side_effect = fake_guest
        with host.WeakNetem(
            self.root, run_id="r", window_id="w", targets=targets
        ) as owner:
            with patch.object(owner.stop, "wait", return_value=False):
                owner.schedule(
                    {
                        "runID": "r",
                        "windowID": "w",
                        "activeStartUnixNS": time.time_ns(),
                        "uncertaintyNS": 100,
                    }
                )
                for thread in owner.threads:
                    thread.join(timeout=2)
            owner.check()
        self.assertEqual(owner.record["ratesMbps"], {"up": 30, "down": 60})
        self.assertTrue(owner.record["restored"])
        self.assertTrue(owner.record["joined"])
        self.assertTrue(owner.record["trafficObserved"])
        for row in owner.record["targets"].values():
            self.assertEqual(row["configuration"]["ratesMbps"], {"up": 15, "down": 30})
            self.assertEqual(row["deltas"]["up"]["packets"], 10)
            self.assertEqual(row["durationGuestNS"]["lower"], 59_999_999_998)
            self.assertEqual(
                row["disable"]["scheduledHostMonotonicNS"]
                - row["enable"]["scheduledHostMonotonicNS"],
                60 * 10**9,
            )

    def test_partial_prepare_failure_closes_every_attempted_owner(self):
        hit, miss = target(self.root, "hit", 4), target(self.root, "miss", 5)
        hit.guest.execute.side_effect = fake_guest

        def fail_prepare(argv, log, *, timeout):
            if argv[3] == "prepare":
                raise RuntimeError("simulated partially prepared guest")
            fake_guest(argv, log, timeout=timeout)

        miss.guest.execute.side_effect = fail_prepare
        owner = host.WeakNetem(
            self.root, run_id="r", window_id="w", targets=(hit, miss)
        )
        with (
            self.assertRaisesRegex(RuntimeError, "simulated partially prepared guest"),
            owner,
        ):
            self.fail("partially prepared stage must fail")
        self.assertTrue(owner.record["restored"])
        self.assertTrue(owner.record["joined"])
        for selected in (hit, miss):
            self.assertEqual(
                [call.args[0][3] for call in selected.guest.execute.call_args_list],
                ["prepare", "cleanup"],
            )

    def test_fixture_never_takes_over_existing_clsact(self):
        selected = target(self.root, "peer", 4)
        fixture = guest.Netem(
            host._config(selected, run_id="r", window_id="w"), state_root=self.root
        )
        with (
            patch.object(fixture, "check_path"),
            patch.object(
                fixture, "interface_qdiscs", return_value=[{"kind": "clsact"}]
            ),
            patch.object(guest, "execute") as execute,
            self.assertRaisesRegex(RuntimeError, "existing ingress qdisc"),
        ):
            fixture.prepare()
        execute.assert_not_called()
        self.assertFalse(fixture.state.exists())


if __name__ == "__main__":
    unittest.main()
