"""Synthetic process receipts only. Never execute a VPN, CLI or PowerShell."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from container_benchmark import egress_backend as b

A, B = 51, 13
ADAPTERS = {A: "192.168.8.106", B: "192.168.8.226"}
SNAPSHOT = "private-synthetic-snapshot"
START = [
    "Session Host starting",
    "shared packet mapping opened",
    "auto-route=true (routes and DNS managed by VpnChannel), "
    "auto-detect-interface=true (business egress dynamic)",
    "Windows network recovery armed",
]
QUEUE = [
    "shared packet mapping prepared",
    "shared packet mapping accepted by Session Host",
]
RELEASE = "shared packet queue disconnect: full_waits=0"
RECOVERY = [
    RELEASE,
    "Windows network recovery requested after session cleanup",
    "Windows VPN Provider exit code=1 disconnected=true",
    "requesting one Windows VPN profile activation",
]
DISCONNECT = [
    RELEASE,
    "Session Host stopped",
    "disconnect: encapsulated=24 decapsulated=18 ingress_queue_dropped=0",
]
LOST = [
    "fail-closed stop requested: physical network is no longer available",
    "fail-closed channel Stop completed",
    *DISCONNECT,
]


def sample(index, pid=10, phase="prefer-b"):
    return {
        "network": {
            "owners": [{"pid": pid, "creation": str(pid + 20)}],
            "package": {"name": "signed-test-package"},
            "dns": [],
            "vpn": True,
            "wintun": True,
        },
        "flows": {"tcp": {"coreSocket": {"ip": ADAPTERS[index]}}},
        "selected": index,
        "phase": phase,
    }


def binding(index, pid=10, old="none", revision=1):
    return (
        f"binding probe pid={pid} ifIndex={index} source={ADAPTERS[index]} "
        f"revision={revision} tcp=ok udp=ok old={old}"
    )


def approval(anchor, *, only_a=False, revision=4):
    indices = [A] if only_a else [A, B]
    return (
        f"binding approval anchor={anchor} verified=true revision={revision} "
        f"interfaces={indices}"
    )


class BackendTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.args = SimpleNamespace(
            backend="uwp",
            scenario="wifi-disconnect",
            target=b.TARGET,
            core_exe=self.root / "vole-windows-session-host.exe",
            tun_ip="198.18.0.2",
            profile_name=b.PROFILE,
            anchor="b",
            uplink_a=A,
            uplink_b=B,
            output=self.root / "report.json",
        )
        self.report = {}
        self.enterContext(patch.dict(b.os.environ, LOCALAPPDATA=str(self.root)))
        self.enterContext(patch.object(b.sys, "platform", "win32"))
        self.process = self.enterContext(patch.object(b.subprocess, "Popen"))
        self.state = self.enterContext(patch.object(b, "_state"))
        self.state.return_value = {
            "busy": False,
            "family": "family",
            "package": "signed-test-package",
            "nrpt": "same",
        }
        self.logs = self.root / "Packages/family/LocalState/logs"
        self.logs.mkdir(parents=True)
        self.session = self.logs / "windows-vpn-session.log"
        self.provider = self.logs / "windows-vpn-provider.log"
        self.append(self.session, ["Session Host failed"])
        self.append(self.provider, ["shared packet mapping prepared"])
        self.token = None
        self.invoke = self.enterContext(patch.object(b, "_invoke", self.bridge))
        self.calls = []

    @staticmethod
    def append(path, rows):
        with path.open("a", encoding="utf-8") as stream:
            stream.write("".join(f"{line}\n" for line in rows))

    def bridge(self, action):
        self.calls.append(action)
        if action == "start":
            self.token = SNAPSHOT
        if action == "stop":
            self.append(self.session, [RELEASE, "Session Host stopped"])
            self.append(self.provider, DISCONNECT)
            self.token = None
        return ("connected" if self.token else "disconnected"), self.token

    def begin(self, vpn, anchor=B):
        self.append(self.session, [*START, binding(anchor)])
        self.append(self.provider, [*QUEUE, approval(anchor)])
        vpn.verify(sample(anchor))

    def test_wifi_start_requires_solo_approval_then_verified_dual_approval(self):
        with b.backend(self.args, self.report) as vpn:
            self.append(self.session, [*START, binding(B)])
            self.append(self.provider, [*QUEUE, approval(B)])
            with self.assertRaisesRegex(ValueError, "live physical"):
                vpn.verify(sample(B, phase="b-only"))
            solo = (
                f"binding approval anchor={B} verified=false revision=5 "
                f"interfaces=[{B}]"
            )
            virtual = (
                f"binding approval anchor={B} verified=true revision=6 "
                f"interfaces=[10, {B}]"
            )
            self.append(self.provider, [solo, virtual])
            startup = sample(B, phase="b-only")
            vpn.verify(startup)
            self.assertEqual(startup["lifecycle"]["approvedInterfaces"], [10, B])
            with self.assertRaisesRegex(ValueError, "live physical"):
                vpn.verify(sample(B))
            self.append(self.provider, [approval(B, revision=7)])
            vpn.verify(sample(B))
        self.assertEqual(self.report["backendEvidence"]["initialAnchor"], B)
        self.assertEqual(self.report["backendEvidence"]["activations"], 0)

    def test_recovery_requires_fresh_queue_and_one_confirmed_activation(self):
        with b.backend(self.args, self.report) as vpn:
            self.begin(vpn)
            # Old Session Host can exit after the new host's first binding.
            self.append(
                self.session,
                [*RECOVERY, *START, binding(A, 11), "Session Host stopped"],
            )
            self.append(self.provider, [*LOST, *QUEUE, approval(A, only_a=True)])
            offline = sample(A, 11, "a-only")
            vpn.verify(offline, lost_wifi=True)
            self.assertTrue(offline["lifecycle"]["rebuilt"])
            self.append(self.session, [binding(B, 11, "draining", 2)])
            self.append(self.provider, [approval(A, revision=5)])
            vpn.verify(sample(B, 11))
        report = self.report["backendEvidence"]
        self.assertEqual((report["activations"], report["sessions"]), (1, 2))
        self.assertEqual(report["cleanup"], "PASS")
        self.assertEqual(len(report["providerCounters"]), 2)
        self.assertNotIn(SNAPSHOT, json.dumps(self.report))
        self.assertEqual(self.calls.count("start"), 1)
        self.assertEqual(self.calls.count("stop"), 1)
        self.process.assert_not_called()

    def test_healthy_anchor_requires_same_session_and_revoked_old_leg(self):
        self.args.anchor = "a"
        with b.backend(self.args, self.report) as vpn:
            self.begin(vpn, A)
            self.append(self.session, [binding(B, old="draining", revision=2)])
            vpn.verify(sample(B))
            self.append(self.provider, [approval(A, only_a=True, revision=5)])
            self.append(self.session, [binding(A, old="revoked", revision=3)])
            with self.assertRaisesRegex(ValueError, "replacement"):
                vpn.verify(sample(A, 11, "a-only"), lost_wifi=True)
            vpn.verify(sample(A, phase="a-only"), lost_wifi=True)
        self.assertEqual(self.report["backendEvidence"]["activations"], 0)

    def test_unassigned_anchor_is_not_run_and_still_stops_our_profile(self):
        with (
            self.assertRaises(b.AnchorUnavailable),
            b.backend(self.args, self.report) as vpn,
        ):
            self.begin(vpn, A)
        self.assertEqual(self.calls.count("stop"), 1)

    def test_wrong_anchor_with_a_draining_binding_does_not_hide_wrong_pid(self):
        with (
            self.assertRaises(b.AnchorUnavailable),
            b.backend(self.args, self.report) as vpn,
        ):
            self.append(
                self.session, [*START, binding(A), binding(B, 10, "draining", 2)]
            )
            self.append(self.provider, [*QUEUE, approval(A)])
            with self.assertRaisesRegex(ValueError, "active flow"):
                vpn.verify(sample(B, 11))
            vpn.verify(sample(B))
        self.assertEqual(self.report["backendEvidence"]["initialAnchor"], A)
        self.assertEqual(self.calls.count("stop"), 1)

    def test_rapid_survival_needs_new_approval(self):
        self.args.scenario = "rapid-1"
        with b.backend(self.args, self.report) as vpn:
            self.begin(vpn)
            with self.assertRaisesRegex(ValueError, "primary transport"):
                vpn.verify(sample(B), lost_wifi=True)
            self.append(self.provider, [approval(B, revision=5)])
            result = sample(B)
            vpn.verify(result, lost_wifi=True)
            self.assertFalse(result["lifecycle"]["rebuilt"])

    def test_no_foreign_stop_after_an_external_start_or_lost_start_reply(self):
        with (
            self.assertRaisesRegex(ValueError, "refusing to stop"),
            b.backend(self.args, self.report) as vpn,
        ):
            self.begin(vpn)
            self.token = "replacement"
        self.assertNotIn("stop", self.calls)
        self.assertEqual(self.report["backendEvidence"]["cleanup"], "FAIL")
        with (
            patch.object(
                b, "_invoke", side_effect=[("disconnected", None), TimeoutError()]
            ) as bridge,
            self.assertRaises(TimeoutError),
            b.backend(self.args, self.report),
        ):
            self.fail("failed start cannot yield a live backend")
        self.assertEqual(
            [c.args[0] for c in bridge.call_args_list], ["status", "start"]
        )

    def test_reject_missing_or_duplicate_evidence_and_zero_return_packets(self):
        session = [*START, *RECOVERY, *START, "Session Host stopped"]
        provider = [*QUEUE, *LOST, *QUEUE]
        for rows, events in (
            (session + [RECOVERY[-1]], provider),
            ([s for s in session if s != RECOVERY[2]], provider),
            ([s for s in session if s != RELEASE], provider),
            (session, provider[:-1]),
            (session, [p for p in provider if p != LOST[0]]),
            (
                session,
                [p.replace("decapsulated=18", "decapsulated=0") for p in provider],
            ),
        ):
            with self.subTest(rows=rows, events=events), self.assertRaises(ValueError):
                b._lifecycle(rows, events, 2)

    def test_rolling_log_cursor_excludes_old_records(self):
        cursor = b._Log(self.session)
        self.append(self.session, ["one"])
        self.session.rename(self.session.with_suffix(".previous.log"))
        self.append(self.session, ["two"])
        self.assertEqual(cursor.lines(), ["one", "two"])

    def test_no_start_for_busy_resources_or_signed_profile_mismatch(self):
        self.state.return_value["busy"] = True
        with self.assertRaisesRegex(ValueError, "reserved address"):
            b.preflight(self.args)
        self.args.profile_name = "Vole Egress Test"
        with self.assertRaisesRegex(ValueError, "BindingProbe"):
            b.preflight(self.args)
        self.assertFalse(self.calls)

    def test_wintun_cli_confined_config_cancel_and_owner_check(self):
        self.args.backend = "wintun"
        self.args.tun_ip = "198.18.0.1"
        self.args.core_exe = self.root / "vole.exe"
        self.args.profile_name = None
        proc = self.process.return_value
        proc.pid = 10
        proc.wait.return_value = 0
        proc.poll.side_effect = [None, None, None, 0]
        with (
            patch.object(b.ctypes, "windll", Mock(), create=True),
            patch.object(b.signal, "CTRL_BREAK_EVENT", 1, create=True),
            patch.object(b.subprocess, "CREATE_NEW_PROCESS_GROUP", 512, create=True),
            patch.object(b, "sha256", return_value=b.WINTUN_X64),
            patch.dict(b.os.environ, VOLE_CONFIG_STRING="unrelated"),
            b.backend(self.args, self.report) as vpn,
        ):
            args, kwargs = self.process.call_args
            config = json.loads(Path(args[0][-1]).read_text())
            self.assertEqual(config["tun"]["route-address"], ["10.253.0.5/32"])
            self.assertTrue(config["tun"]["auto-route"])
            self.assertTrue(config["tun"]["auto-detect-interface"])
            self.assertFalse(config["dns"]["enable"])
            self.assertNotIn("VOLE_CONFIG_STRING", kwargs["env"])
            vpn.verify(sample(A))
            with self.assertRaisesRegex(ValueError, "owner"):
                vpn.verify(sample(B, 11))
        proc.send_signal.assert_called_once_with(1)
        proc.kill.assert_not_called()
        self.assertFalse(Path(args[0][-1]).exists())
