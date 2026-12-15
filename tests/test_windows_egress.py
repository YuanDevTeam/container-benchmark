"""All data and socket operations below are synthetic, including the origin."""

import io
import json
import runpy
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark import windows_egress as e

reply = runpy.run_path(str(e.OBSERVER.with_name("origin.py")))["reply"]


def arguments(**options):
    return SimpleNamespace(
        **(
            {
                "backend": "wintun",
                "uplink_a": 51,
                "uplink_b": 13,
                "tun_ip": "198.18.0.2",
                "target": "10.42.0.10",
                "bypass": None,
                "topology": "physical",
                "scenario": "priority",
                "phase_timeout": 5,
                "nat_ip": None,
                "fixed": False,
            }
            | options
        )
    )


def snapshot(phase, virtual=False):
    def adapter(index, cost, online, kind):
        return {
            "index": index,
            "guid": str(e.uuid.UUID(int=index)),
            "online": online,
            "external": True,
            "kind": kind,
            "addresses": [f"10.10.1.{index}"],
            "defaults": [{"metric": cost, "gateway": "10.10.1.1"}],
        }

    return {
        "vmwareGuest": virtual,
        "uplinks": [
            adapter(51, 20, phase not in ("b-only", "offline"), 6),
            adapter(
                13,
                10 if phase == "prefer-b" else 30,
                phase not in ("a-only", "offline"),
                6 if virtual else 71,
            ),
        ],
        "owners": [{"pid": 10, "creation": "123"}],
        "conflicts": [],
        "tcp": [],
        "udp": [],
        "tunnel": [37],
        "wintun": True,
        "package": {"name": "Vole.Egress.Dev_test"},
        "capture": {"source": "198.18.0.2", "index": 37, "prefix": "0.0.0.0/1"},
        "bypass": {"source": "10.10.1.51", "index": 51},
        "vpn": True,
    }


class Lab:
    def __init__(self, args):
        self.socket_count = 0
        self.active = []
        self.args = args
        self.sequence = iter(
            phase
            for phase in e.SCENARIOS[args.scenario]
            for _ in range(1 if phase == "offline" else 2)
        )

    def observe(self, args, remaining):
        self.phase = next(self.sequence)
        data = snapshot(self.phase, args.topology == "virtual")
        for sock in self.active:
            if not sock.bypass and not (
                self.phase in ("b-only", "offline")
                and sock.endpoint["ip"] == "10.10.1.51"
            ):
                data[sock.transport].append(sock.endpoint)
        return data

    def socket(self, _family, kind):
        self.socket_count += 1
        bypass = self.args.bypass
        source = (
            "10.10.1.13"
            if self.phase in ("prefer-b", "b-only") and not self.args.fixed
            else "10.10.1.51"
        )
        port = 40000 + self.socket_count
        lab = self

        class Probe:
            transport = "tcp" if kind == e.socket.SOCK_STREAM else "udp"
            endpoint = {"ip": source, "port": port, "pid": 10}

            def __enter__(self):
                lab.active.append(self)
                return self

            def __exit__(self, *_):
                self.close()

            def close(self):
                if self in lab.active:
                    lab.active.remove(self)

            def settimeout(self, timeout):
                pass

            def connect(self, remote):
                self.bypass = remote[0] == bypass
                self.dns = remote[1] == e.DNS

            def getsockname(self):
                addr = "10.10.1.51" if self.bypass else lab.args.tun_ip
                return addr, port + 100

            def sendall(self, request):
                peer = self.getsockname() if self.bypass else (source, port)
                if lab.args.nat_ip:
                    peer = lab.args.nat_ip, peer[1]
                self.response = reply(request, peer, dns=self.dns)

            def recv(self, size):
                if self.transport == "tcp":
                    size = min(size, 8)
                data = self.response[:size]
                self.response = self.response[size:]
                return data

        return Probe()


class WindowsEgressTests(unittest.TestCase):
    def test_windows_powershell_uses_its_own_modules(self):
        with patch.dict(e.os.environ, PSModulePath="pwsh7-only"):
            env = e.powershell_env(VOLE_EGRESS_OBSERVE="test")
            self.assertNotIn("PSMODULEPATH", {k.upper() for k in env})
            self.assertEqual(env["VOLE_EGRESS_OBSERVE"], "test")
            self.assertEqual(e.os.environ["PSModulePath"], "pwsh7-only")

    def test_list_never_starts_probes_or_advertises_a_pass(self):
        with (
            patch.object(e.socket, "socket") as sock,
            patch.object(e.subprocess, "check_output") as observe,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(e.main(["--list"]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "NOT RUN")
            sock.assert_not_called()
            observe.assert_not_called()

    def exercise(self, args):
        lab = Lab(args)
        report = {"phases": []}
        with (
            patch.object(e.socket, "socket", side_effect=lab.socket),
            redirect_stdout(io.StringIO()),
        ):
            e.measure(args, report, observe=lab.observe)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(lab.active, [])
        self.assertIsNone(next(lab.sequence, None))
        return report["phases"]

    def test_real_probe_logic_follows_priority_and_drains_live_stream(self):
        phases = self.exercise(arguments(nat_ip="10.21.0.5", bypass="10.42.0.11"))
        self.assertEqual([p["selected"] for p in phases], [51, 13, 51])
        old, new = [p["flows"] for p in phases[:2]]
        self.assertEqual(new["draining"]["peerSaw"], old["tcp"]["peerSaw"])
        self.assertEqual(new["dnsWire"]["coreSocket"]["ip"], "10.10.1.13")
        self.assertEqual(new["udp"]["peerSaw"]["ip"], "10.21.0.5")
        self.assertEqual(new["bypass"]["client"]["ip"], "10.10.1.51")
        self.assertEqual(new["tcp"]["client"]["ip"], "198.18.0.2")

    def test_virtual_priority_uses_guest_ethernet_pair(self):
        phases = self.exercise(arguments(topology="virtual"))
        self.assertEqual([p["selected"] for p in phases], [51, 13, 51])
        self.assertTrue(all(p["network"]["vmwareGuest"] for p in phases))
        with self.assertRaisesRegex(ValueError, "topology"):
            e._select(arguments(), "prefer-a", snapshot("prefer-a", True), {})
        with self.assertRaisesRegex(ValueError, "topology"):
            e._select(arguments(topology="virtual"), "current", snapshot("current"), {})
        data = snapshot("prefer-a", True)
        data["uplinks"][1]["external"] = False
        with self.assertRaisesRegex(ValueError, "invalid adapter"):
            e._select(arguments(topology="virtual"), "prefer-a", data, {})

    def test_pinned_control_and_recovery_are_distinct(self):
        phases = self.exercise(arguments(fixed=True))
        self.assertEqual([p["selected"] for p in phases], [51, 51, 51])
        phases = self.exercise(arguments(backend="uwp", scenario="recovery"))
        self.assertEqual([p["selected"] for p in phases], [51, 13, None, 51])
        self.assertEqual(phases[2]["flows"], {})
        self.assertEqual(phases[2]["attemptedSamples"], 0)

    def test_failover_has_no_both_down_phase(self):
        for topology in ("physical", "virtual"):
            stages = self.exercise(arguments(topology=topology, scenario="failover"))
            self.assertEqual([s["selected"] for s in stages], [51, 13, 51])
            self.assertEqual(
                stages[0]["flows"]["tcp"]["coreSocket"], stages[1]["flows"]["retired"]
            )

    def test_ignore_disconnected_card_with_residual_default(self):
        data = snapshot("b-only")
        self.assertEqual(e._select(arguments(), "current", data, {})["index"], 13)
        with self.assertRaises(e.Pending):
            e._select(arguments(), "prefer-b", data, {})
        with self.assertRaises(e.Pending):
            e._select(arguments(), "offline", data, {})
        data["uplinks"][0].update(online=True, defaults=[])
        with self.assertRaises(e.Pending):
            e._select(arguments(), "b-only", data, {})

    def test_single_link_failover_refuses_an_observed_dual_outage(self):
        args = arguments(scenario="failover")
        lab = Lab(args)
        report = {"phases": []}

        def drop_both(*a):
            data = lab.observe(*a)
            return snapshot("offline") if lab.phase == "b-only" else data

        with (
            patch.object(e.socket, "socket", side_effect=lab.socket),
            redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(ValueError, "B to stay up"),
        ):
            e.measure(args, report, observe=drop_both)
        self.assertEqual(len(report["phases"]), 1)
        self.assertEqual(lab.active, [])

    def test_switch_rejects_wintun_restart_or_uwp_package_change(self):
        for backend in ("wintun", "uwp"):
            args = arguments(backend=backend)
            lab = Lab(args)

            def replaced(*a, lab=lab):
                data = lab.observe(*a)
                if lab.phase == "prefer-b":
                    data["owners"][0]["creation"] = "999"
                    data["package"]["name"] = "foreign"
                return data

            with (
                patch.object(e.socket, "socket", side_effect=lab.socket),
                redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(ValueError, "Wintun Core|package identity"),
            ):
                e.measure(args, {"phases": []}, observe=replaced)
            self.assertEqual(lab.active, [])

    def test_bypass_profile_or_control_interface_cannot_fake_capture(self):
        for invalid in [
            {"vpn": False},
            {"package": None},
            {"capture": {"source": "10.10.1.51", "index": 51}},
            {"tunnel": []},
            {"owners": []},
        ]:
            with self.subTest(invalid=invalid), self.assertRaises(e.Pending):
                e._select(
                    arguments(backend="uwp"),
                    "current",
                    snapshot("current") | invalid,
                    {},
                )
        blocked = snapshot("current") | {"conflicts": [{"index": 43}]}
        with self.assertRaisesRegex(ValueError, "competing"):
            e._select(arguments(), "current", blocked, {})
        with self.assertRaises(e.Pending):
            e._select(
                arguments(), "current", snapshot("current") | {"wintun": False}, {}
            )

    def test_wrong_socket_reuse_or_wrong_card_is_rejected_even_behind_nat(self):
        args = arguments(nat_ip="10.21.0.5")
        before = snapshot("prefer-b")
        for invalid in ("wrong-owner", "wrong-card", "old", "port", "overlap"):
            after = deepcopy(before)
            flows = {}
            for port, kind in enumerate(("tcp", "udp", "dnsWire"), 20000):
                endpoint = {"pid": 10, "ip": "10.10.1.13", "port": port}
                after["tcp" if kind == "tcp" else "udp"].append(endpoint)
                flows[kind] = {"peerSaw": {"ip": args.nat_ip, "port": port}}
            start = deepcopy(before)
            if invalid == "wrong-owner":
                after["udp"][1]["pid"] = 27
            if invalid == "wrong-card":
                after["udp"][1]["ip"] = "10.10.1.51"
            if invalid == "old":
                start["tcp"] = after["tcp"]
            if invalid == "port":
                after["tcp"][0]["port"] += 1
            if invalid == "overlap":
                after["uplinks"][0]["addresses"].append("10.10.1.13")
            with self.subTest(invalid=invalid), self.assertRaises(e.Pending):
                e._attribute(args, after["uplinks"][1], start, after, flows)

    def test_reject_swapped_index_and_ambiguous_gateway(self):
        data = snapshot("current")
        seen = {}
        e._select(arguments(), "current", data, seen)
        data["uplinks"][0]["guid"] = str(e.uuid.UUID(int=900))
        with self.assertRaisesRegex(ValueError, "identity"):
            e._select(arguments(), "current", data, seen)
        data["uplinks"][0]["defaults"][0]["gateway"] = "0.0.0.0"
        with self.assertRaisesRegex(ValueError, "gateway"):
            e._select(arguments(), "current", data, {})

    def test_wire_rejects_stale_messages_and_bad_dns(self):
        for kind in ("tcp", "udp", "dnsWire"):
            packet = e._query(kind, b"1" * 32)
            response = reply(packet, ("fd00::1", 45209), dns=kind == "dnsWire")
            self.assertEqual(e._decode(kind, packet, response)["ip"], "fd00::1")
            with self.assertRaises(ValueError):
                e._decode(kind, e._query(kind, b"2" * 32), response)
            self.assertIsNone(
                reply(packet + b"?", ("fd00::1", 1), dns=kind == "dnsWire")
            )

    def test_deadline_with_no_tun_never_opens_a_socket(self):
        now = 0

        def advance(delay):
            nonlocal now
            now += delay

        with (
            patch.object(e.time, "monotonic", side_effect=lambda: now),
            patch.object(e.time, "sleep", side_effect=advance),
            patch.object(e.socket, "socket") as sock,
            redirect_stdout(io.StringIO()),
            self.assertRaises(TimeoutError),
        ):
            e.measure(
                arguments(phase_timeout=2),
                {"phases": []},
                observe=lambda *a: snapshot("prefer-a") | {"capture": None},
            )
        self.assertEqual(now, 2)
        sock.assert_not_called()
