"""Run the handover state machine with synthetic Windows data and in-memory echo."""

import io
import json
import struct
import unittest
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from container_benchmark import egress_network as net
from container_benchmark import windows_egress as e
from container_benchmark import windows_egress_auto as auto

if __package__:
    from .test_windows_egress import Lab, arguments, snapshot
else:
    from test_windows_egress import Lab, arguments, snapshot

VIA = "10.10.1.200"


def receipt(**fields):
    return {
        "ok": True,
        "ethernet": 51,
        "wifi": 13,
        "ethernetGuid": str(e.uuid.UUID(int=51)),
        "wifiGuid": str(e.uuid.UUID(int=13)),
        "aIP": "10.10.1.51",
        "bIP": "10.10.1.13",
        "events": [],
    } | fields


def managed(**options):
    args = arguments(
        **({"via": VIA, "target": net.TARGET, "wifi_profile": "lab"} | options)
    )
    args.lab = net.Lab(args, receipt())
    return args


def physical(data, via=VIA):
    data["dns"] = []
    data["unexpectedCapture"] = 0
    data["capture"]["prefix"] = net.TARGET + "/32"
    for card in data["uplinks"]:
        default = card["defaults"][0]
        default["interfaceMetric"] = default["metric"]
        if not card["online"]:
            continue
        path = card["physicalRoute"] = {
            "index": card["index"],
            "gateway": via or default["gateway"],
            "prefix": net.PREFIX if via else "0.0.0.0/0",
            "source": card["addresses"][0],
        }
        if via:
            data["conflicts"].append(
                {
                    "index": card["index"],
                    "prefix": net.PREFIX,
                    "gateway": path["gateway"],
                    "routeMetric": 10,
                    "metric": default["metric"] + 10,
                    "active": True,
                }
            )
    return data


def helper(*replies):
    proc = MagicMock(returncode=0)
    proc.stdout = io.StringIO("".join(json.dumps(r) + "\n" for r in replies))
    return proc


def rapid(seconds):
    return receipt(
        events=[
            {"event": "disconnect-request", "atMs": 1},
            {"event": "offline", "atMs": 10},
            {"event": "reconnect-request", "atMs": 10 + seconds * 1000},
            {"event": "online", "atMs": 500 + seconds * 1000},
        ]
    )


class AutomationTests(unittest.TestCase):
    def test_offline_list_and_cli_guardrails(self):
        with (
            patch.object(e.subprocess, "Popen") as proc,
            patch.object(e.socket, "socket") as sock,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(auto.main(["--list"]), 0)
            cases = json.loads(output.getvalue())["scenarios"]
            self.assertEqual(sum(c["backend"] == "wintun" for c in cases), 6)
            self.assertEqual(sum(c["backend"] == "uwp" for c in cases), 10)
            self.assertEqual({c["status"] for c in cases}, {"NOT RUN"})
            args = [
                "--source",
                f"vole={Path.cwd()}",
                "--core-exe",
                __file__,
                "--wifi-profile",
                "lab",
                "--ethernet",
                "51",
                "--wifi",
                "13",
                "--output",
                "unused",
                "--scenario",
                "wifi-disconnect",
            ]
            for invalid in (
                ["--backend", "wintun"],
                ["--backend", "wintun", "--via", net.TARGET],
                ["--backend", "wintun", "--via", "fd00::1"],
                ["--backend", "wintun", "--via", VIA, "--anchor", "a"],
                ["--backend", "uwp", "--default-gateway"],
                ["--backend", "uwp", "--via", VIA, "--anchor", "a", "--manual-cable"],
            ):
                with self.assertRaises(SystemExit):
                    auto.main(args + invalid)
            proc.assert_not_called()
            sock.assert_not_called()

    def test_strict_prefix_pair_does_not_relax_default_scenario(self):
        for field, value in (
            ("prefix", net.TARGET + "/32"),
            ("gateway", "10.10.1.2"),
            ("active", False),
            ("index", 7),
            ("metric", 1),
            ("routeMetric", 7),
        ):
            data = physical(snapshot("prefer-b"))
            data["conflicts"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                e._select(managed(), "prefer-b", data, {})
        data = physical(snapshot("prefer-b"))
        self.assertEqual(e._select(managed(), "prefer-b", data, {})["index"], 13)
        with self.assertRaisesRegex(ValueError, "competing"):
            e._select(arguments(), "prefer-b", data, {})
        data["conflicts"].pop()
        with self.assertRaisesRegex(ValueError, "routes"):
            e._select(managed(), "prefer-b", data, {})
        args = managed(via=None)
        data = physical(snapshot("prefer-a"), None)
        self.assertEqual(e._select(args, "prefer-a", data, {})["index"], 51)
        data["uplinks"][0]["physicalRoute"]["gateway"] = VIA
        with self.assertRaisesRegex(ValueError, "next hop"):
            e._select(args, "prefer-a", data, {})

    def test_only_confirmed_capture_can_classify_wintun_dns(self):
        args = managed()
        data = physical(snapshot("prefer-b")) | {"dns": ["10.10.1.1"]}
        with self.assertRaises(e.Pending):
            e._select(args, "prefer-b", data | {"wintun": False}, {})
        with self.assertRaisesRegex(ValueError, "DNS"):
            e._select(args, "prefer-b", data, {})
        data.update(wintun=False, unexpectedCapture=1)
        with self.assertRaisesRegex(ValueError, "capture"):
            e._select(args, "prefer-b", data, {})

    def test_only_wifi_anchor_start_requests_winrt_observation(self):
        control = MagicMock()
        auto._switch(control, "prefer-b", await_wifi=True)
        control.assert_called_once_with("prefer-b", awaitWifiTransport=True)
        auto._switch(control, "prefer-b")
        control.assert_called_with("prefer-b")

    def test_reenumeration_requires_matching_guid_ip_and_capture(self):
        args = managed()
        args.lab.update(receipt(wifi=26))
        data = snapshot("prefer-b")
        data["uplinks"][1]["index"] = 26
        physical(data)
        self.assertEqual(e._select(args, "prefer-b", data, {})["index"], 26)
        for invalid in ({"unexpectedCapture": 1}, {"dns": ["10.10.1.1"]}):
            with self.assertRaisesRegex(ValueError, "unexpected VPN"):
                e._select(args, "prefer-b", data | invalid, {})
        with self.assertRaises(ValueError):
            args.lab.update(receipt(bIP="10.10.1.26"))
        data["capture"]["prefix"] = net.PREFIX
        with self.assertRaisesRegex(ValueError, "narrow VPN"):
            e._select(args, "prefer-b", data, {})
        data["uplinks"][1]["guid"] = str(e.uuid.UUID(int=27))
        with self.assertRaisesRegex(ValueError, "replaced"):
            e._select(args, "prefer-b", data, {})

    def test_direct_checks_pin_sources_before_vpn_and_reject_translation(self):
        args = managed()
        data = physical(snapshot("prefer-a")) | {"owners": [], "tunnel": []}
        report = {}
        lab = Lab(args)
        lab.phase = "prefer-a"
        bound = []

        def socket(family, kind):
            probe = lab.socket(family, kind)
            probe.setsockopt = lambda p, n, v: bound.append(
                (p, n, struct.unpack("!I", v)[0])
            )
            probe.bind = lambda addr: setattr(probe, "source", addr[0])
            probe.getsockname = lambda: (probe.source, 44441)
            # The pre-VPN echo sees exactly the client endpoint.
            probe.connect = lambda dst: (
                setattr(probe, "bypass", True),
                setattr(probe, "dns", dst[1] == e.DNS),
            )
            return probe

        with patch.object(e.socket, "socket", side_effect=socket):
            net.direct_checks(args, report, lambda *_: data)
            self.assertEqual(bound, [(0, 31, 51)] * 3 + [(0, 31, 13)] * 3)
            self.assertEqual(len(report["directChecks"]), 2)
            args.nat_ip = VIA
            with self.assertRaisesRegex(ValueError, "translated"):
                net.direct_checks(args, report, lambda *_: data)
        self.assertFalse(lab.active)

    def test_network_lease_always_waits_for_rollback(self):
        args = managed()
        for last in (receipt(restored=True), receipt(restored=False), {"ok": False}):
            report = {}
            proc = helper(receipt(), last)
            with (
                patch.object(net.subprocess, "Popen", return_value=proc),
                self.assertRaises((RuntimeError, ValueError)),
                net.network(args, report),
            ):
                raise ValueError("synthetic startup failure")
            self.assertEqual(report["networkRestored"], last.get("restored", False))
            proc.wait.assert_called_once()
            proc.stdin.close.assert_called_once()
            proc.kill.assert_not_called()

    def test_rapid_rejects_missing_or_early_reconnect(self):
        for invalid in (receipt(), rapid(1)):
            with self.assertRaisesRegex(ValueError, "rapid"):
                auto._switch(MagicMock(return_value=invalid), "rapid-3")

    def test_tun_disappears_before_connect_or_send(self):
        args = managed()
        before = physical(snapshot("prefer-a"))
        nic = e._select(args, "prefer-a", before, {})
        for values in ([False], [True, False]):
            args.lab.windows = MagicMock()
            args.lab.windows.captured.side_effect = values
            with (
                patch.object(e.socket, "socket") as socket,
                ExitStack() as stack,
                self.assertRaisesRegex(e.Pending, "TUN capture"),
            ):
                e._verify(
                    args,
                    "prefer-a",
                    before,
                    nic,
                    {},
                    e.time.monotonic() + 5,
                    stack,
                    None,
                    MagicMock(),
                    False,
                )
            stream = socket.return_value.__enter__.return_value
            self.assertEqual(stream.connect.call_count, len(values) - 1)
            stream.sendall.assert_not_called()

    def test_failure_or_cancellation_cannot_advance_the_switch(self):
        args = managed(scenario="wifi-disable", anchor=None)
        for error in (KeyboardInterrupt(), ValueError("wrong endpoint")):
            report = {"phases": []}
            proc = helper(receipt(), receipt(), receipt(restored=True))
            with (
                patch.object(auto, "preflight"),
                patch.object(auto, "direct_checks"),
                patch.object(auto, "observer", return_value=nullcontext(None)),
                patch.object(auto, "backend") as vpn,
                patch.object(auto, "monitor") as timing,
                patch.object(e, "_phase", side_effect=error),
                patch.object(e.subprocess, "Popen", return_value=proc),
                self.assertRaises(type(error)),
            ):
                auto.measure(args, report)
            self.assertTrue(report["networkRestored"])
            self.assertEqual(
                [row["action"] for row in report["actions"]],
                ["init", "prefer-b", "restore"],
            )
            self.assertNotEqual(report.get("status"), "PASS")
            vpn.return_value.__exit__.assert_called_once()
            timing.return_value.__exit__.assert_called_once()

    def test_lost_wifi_requires_retirement_before_the_client_closes(self):
        args = managed(scenario="single")
        lab = Lab(args)
        with (
            patch.object(e.socket, "socket", side_effect=lab.socket),
            patch.object(net.Lab, "require_capture"),
            ExitStack() as stack,
        ):
            lab.phase = "prefer-b"
            old, flow = e._open(
                stack, net.TARGET, "tcp", args.tun_ip, e.time.monotonic() + 5
            )
            flow["coreSocket"] = old.endpoint
            before = physical(snapshot("a-only"))
            nic = e._select(args, "a-only", before, {})
            lab.phase = "a-only"
            lab.sequence = iter(("a-only",))
            with self.assertRaisesRegex(e.Pending, "old uplink"):
                e._verify(
                    args,
                    "a-only",
                    before,
                    nic,
                    {},
                    e.time.monotonic() + 5,
                    stack,
                    (old, before["owners"], flow),
                    lambda *a: physical(lab.observe(*a)),
                    True,
                )
            self.assertIn(old, lab.active)
        self.assertFalse(lab.active)

    def test_all_automated_sequences_with_real_wire_and_attribution(self):
        for case in auto.plan():
            with self.subTest(case=case):
                self.exercise(case)
            if case["anchor"] == "b":
                with self.subTest(manual=case):
                    self.exercise(case, manual=True)

    def exercise(self, case, manual=False):
        args = managed(
            backend=case["backend"],
            anchor=case["anchor"],
            scenario="single",
            manual_cable=manual,
        )
        lab = Lab(args)
        args.scenario = case["scenario"]
        lab.sequence = iter(
            (
                "b-only"
                if step == "cable-out"
                else "a-only"
                if step in ("disconnect", "disable")
                else "prefer-a"
                if step == "prefer-a"
                else "prefer-b"
            )
            for step in (["cable-out"] if manual else []) + case["actions"]
            for _ in range(2)
        )
        report = {"phases": []}
        proc = helper(
            receipt(),
            *([receipt(), receipt()] if manual else []),
            *(
                rapid(int(s[-1])) if s.startswith("rapid-") else receipt()
                for s in case["actions"]
            ),
            receipt(restored=True),
        )
        retired = set()

        def observe(*a):
            data = physical(lab.observe(*a))
            if lab.phase == "a-only" or (
                args.scenario.startswith("rapid-")
                and len(report["phases"]) == len(case["actions"]) - 1
            ):
                if report["phases"]:
                    retired.add(
                        report["phases"][-1]["flows"]["tcp"]["coreSocket"]["port"]
                    )
                data["tcp"] = [t for t in data["tcp"] if t["port"] not in retired]
            return data

        with (
            patch.object(auto, "preflight"),
            patch.object(net.Lab, "require_capture"),
            patch.object(auto, "direct_checks"),
            patch.object(auto, "backend") as vpn,
            patch.object(auto, "monitor") as timing,
            patch.object(auto, "observer", return_value=nullcontext(observe)),
            patch.object(e.subprocess, "Popen", return_value=proc),
            patch.object(e.socket, "socket", side_effect=lab.socket),
            redirect_stdout(io.StringIO()),
        ):
            auto.measure(args, report)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["networkRestored"])
        self.assertEqual([p["action"] for p in report["phases"]], case["actions"])
        for entry in report["sampling"]:
            attempt = entry["attempts"][-1]
            times = [attempt[k] for k in ("startedNs", "snapshotNs", "attributedNs")]
            self.assertEqual(times, sorted(times))
            self.assertLessEqual(times[-1], entry["verifiedNs"])
        if manual:
            self.assertEqual(report["wifiStartup"]["selected"], 13)
            self.assertEqual(report["wifiStartup"]["status"], "PASS")
            self.assertEqual(
                [r["action"] for r in report["actions"][:4]],
                ["init", "prefer-b", "cable-out", "cable-in"],
            )
            self.assertEqual(
                vpn.return_value.__enter__.return_value.verify.call_count,
                len(case["actions"]) + 1,
            )
        self.assertFalse(lab.active)
        vpn.assert_called_once()
        self.assertEqual(
            timing.return_value.__enter__.return_value.confirm.call_count,
            len(case["actions"]),
        )
        for i, phase in enumerate(report["phases"]):
            flows = phase["flows"]
            self.assertTrue({"tcp", "udp", "dnsWire"} <= flows.keys())
            if i:
                lost = phase["phase"] == "a-only" or phase["action"].startswith(
                    "rapid-"
                )
                self.assertIn("retired" if lost else "draining", flows)
        if args.scenario in ("wifi-disconnect", "wifi-disable"):
            self.assertEqual(report["automaticRecovery"], "PASS")
            self.assertEqual(
                [p["selected"] for p in report["phases"]][-3:], [13, 51, 13]
            )
