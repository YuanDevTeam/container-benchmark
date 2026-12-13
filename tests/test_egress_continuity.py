"""Offline replay with synthetic IP Helper tables and in-memory echo sockets."""

import ctypes
import runpy
import socket
import struct
import unittest
from collections import deque
from types import SimpleNamespace
from unittest.mock import Mock, patch

from container_benchmark import egress_continuity as continuity
from container_benchmark.windows_egress import ECHO, OBSERVER

ECHO_REPLY = runpy.run_path(str(OBSERVER.with_name("origin.py")))["reply"]
PEER = ("192.168.8.106", 53002)
ARGS = SimpleNamespace(
    target="10.253.0.5",
    tun_ip="198.18.0.2",
    lab=SimpleNamespace(
        cards={"ethernet": ("a", PEER[0]), "wifi": ("b", "192.168.8.226")}
    ),
)
NETWORK = {
    "capture": {"index": 42},
    "owners": [{"pid": 1234}],
    "uplinks": [{"addresses": [PEER[0]]}],
}
UWP = SimpleNamespace(
    **vars(ARGS),
    backend="uwp",
    core_exe=r"C:\Apps\Signed\vole-windows-session-host.exe",
)


class Echo:
    def __init__(self, family, kind):
        assert family == socket.AF_INET
        self.kind = kind
        self.closed = False
        self.data = deque()
        self.source = ARGS.tun_ip
        self.sent = []

    def settimeout(self, value):
        assert value > 0

    def connect(self, destination):
        assert destination == (ARGS.target, ECHO)

    def getsockname(self):
        return self.source, 42311

    def sendall(self, request):
        assert not self.closed
        reply = ECHO_REPLY(request, PEER)
        self.sent.append(reply)
        if self.kind == socket.SOCK_STREAM:
            self.data.extend((reply[:8], reply[8:]))
        else:
            self.data.append(reply)

    def recv(self, _count):
        item = self.data.popleft()
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


class IPHelperTests(unittest.TestCase):
    def setUp(self):
        with patch.object(ctypes, "WinDLL", create=True):
            self.windows = continuity.WindowsTables(ARGS)

    def test_route_requires_exact_prefix_source_and_interface(self):
        self.assertEqual(ctypes.sizeof(continuity._Route), 104)
        self.assertEqual(continuity._Route.next_hop.offset, 44)
        capture = [42, 32, ARGS.tun_ip]

        def query(luid, index, source, target, options, route, selected):
            self.assertEqual((luid, index, source, options), (None, 0, None, 0))
            row = ctypes.cast(route, ctypes.POINTER(continuity._Route)).contents
            row.index, row.length, ip = capture
            row.prefix = ctypes.cast(
                target, ctypes.POINTER(continuity._Address)
            ).contents
            src = ctypes.cast(selected, ctypes.POINTER(continuity._Address)).contents
            src.family = socket.AF_INET
            src.ip[:] = socket.inet_aton(ip)
            return 0

        self.windows.api.GetBestRoute2.side_effect = query
        self.assertTrue(self.windows.captured(42))
        self.assertFalse(self.windows.captured(43))
        capture[1] = 31
        self.assertFalse(self.windows.captured(42))
        capture[1:] = [32, PEER[0]]
        self.assertFalse(self.windows.captured(42))
        self.windows.api.GetBestRoute2.side_effect = None
        self.windows.api.GetBestRoute2.return_value = 1168
        self.assertFalse(self.windows.captured(42))

    def test_replacement_capture_needs_one_matching_route_and_luid(self):
        class Table(ctypes.Structure):
            _fields_ = [("count", ctypes.c_uint32), ("rows", continuity._Route * 2)]

        table = Table(1)
        table.rows[0] = continuity._Route(99, 45, self.windows.destination, 32)
        table.rows[1] = continuity._Route(100, 46, self.windows.destination, 32)
        self.windows._best_route = Mock(return_value=table.rows[0])

        def load(family, pointer):
            self.assertEqual(family, socket.AF_INET)
            ctypes.cast(pointer, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(
                table
            )
            return 0

        self.windows.api.GetIpForwardTable2.side_effect = load
        self.assertEqual(self.windows.capture_route(), (45, 99))
        table.count = 2
        self.assertIsNone(self.windows.capture_route())
        table.rows[0].length = 31
        self.assertIsNone(self.windows.capture_route())
        self.windows._best_route.return_value = table.rows[1]
        self.assertEqual(self.windows.capture_route(), (46, 100))
        self.assertEqual(self.windows.api.FreeMibTable.call_count, 4)
        self.windows._best_route.return_value = None
        self.assertIsNone(self.windows.capture_route())

    def test_owner_requires_same_live_image_and_rechecked_socket(self):
        with patch.object(ctypes, "WinDLL", create=True):
            windows = continuity.WindowsTables(UWP)
        kernel = windows.kernel
        kernel.OpenProcess.return_value = 9876
        windows._endpoint_pid = Mock(return_value=12)
        image = UWP.core_exe.upper()

        def query(handle, flags, path, size):
            path.value = image
            return True

        def times(handle, creation, exit_time, *unused):
            ctypes.cast(creation, ctypes.POINTER(ctypes.c_uint64))[0] = 123456789123456
            return True

        kernel.QueryFullProcessImageNameW.side_effect = query
        kernel.GetProcessTimes.side_effect = times
        args = ("tcp", {"ip": PEER[0], "port": PEER[1]}, ECHO)
        self.assertEqual(windows.session_owner(*args), (12, "123456789123456"))
        image = UWP.core_exe.replace("Signed", "Other")
        self.assertIsNone(windows.session_owner(*args))
        image = UWP.core_exe
        windows._endpoint_pid.side_effect = [12, 13]
        self.assertIsNone(windows.session_owner(*args))
        self.assertEqual(kernel.CloseHandle.call_count, 3)
        kernel.CloseHandle.assert_called_with(9876)

    def test_owner_tables_require_one_exact_endpoint(self):
        peer = {"ip": PEER[0], "port": PEER[1]}
        local = socket.inet_aton(PEER[0]) + struct.pack("!Hxx", PEER[1])
        remote = socket.inet_aton(ARGS.target) + struct.pack("!Hxx", ECHO)
        tcp = struct.pack("<I", 5) + local + remote + struct.pack("<I", 1234)
        udp = local + struct.pack("<I", 1234)
        api = self.windows.api
        for kind, read, variant, row in (
            ("tcp", api.GetExtendedTcpTable, 4, tcp),
            ("udp", api.GetExtendedUdpTable, 1, udp),
        ):
            with self.subTest(kind=kind):
                rows = [row]

                def table(
                    buf,
                    size,
                    sort,
                    family,
                    mode,
                    reserved,
                    *,
                    records=rows,
                    expected=variant,
                ):
                    self.assertEqual(
                        (sort, family, mode, reserved), (0, socket.AF_INET, expected, 0)
                    )
                    if len(buf) < 20000:
                        ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))[0] = 20000
                        return 122
                    raw = struct.pack("<I", len(records)) + b"".join(records)
                    buf[: len(raw)] = raw
                    return 0

                read.side_effect = table
                self.assertTrue(self.windows.owned(kind, 1234, peer, ECHO))
                self.assertFalse(self.windows.owned(kind, 1235, peer, ECHO))
                if kind == "tcp":
                    self.assertFalse(self.windows.owned(kind, 1234, peer, ECHO + 1))
                rows.append(row)
                self.assertFalse(self.windows.owned(kind, 1234, peer, ECHO))
                rows[-1] = row[:-4] + struct.pack("<I", 1235)
                self.assertFalse(self.windows.owned(kind, 1234, peer, ECHO))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.host = continuity._Monitor(ARGS, {}, None)
        self.host.session = (42, 1234, {PEER[0]})
        self.host.windows = Mock()
        self.host.windows.captured.return_value = True
        self.host.windows.owned.return_value = True
        self.probe = self.host.probes[1]
        self.open_socket = self.enterContext(
            patch.object(socket, "socket", side_effect=Echo)
        )

    def test_pause_does_not_open_new_socket_or_count_unsent_loss(self):
        self.probe.tick()
        old = self.probe.stream
        self.host.windows.captured.return_value = False
        self.probe.tick()
        self.probe.tick()
        self.assertTrue(old.closed)
        self.assertEqual(len(old.sent), 1)
        self.assertEqual(self.open_socket.call_count, 1)
        self.host.windows.captured.return_value = True
        self.probe.tick()
        result = self.probe.summary([])
        self.assertEqual(len(result["pauses"]), 1)
        self.assertIn("endMs", result["pauses"][0])
        self.assertEqual(result["sent"], 2)
        self.assertEqual(result["noReply"], 0)

    def test_uwp_tracks_new_tun_and_promotes_only_confirmed_generations(self):
        host = continuity._Monitor(UWP, {}, None)
        host.windows = self.host.windows
        host.workers = [Mock(done=lambda: False)]
        for probe in host.probes:
            probe.ready = Mock()

        def confirm(index, creation, package="signed"):
            host.mark("reconnect")
            host.confirm(
                {
                    "package": {"name": package},
                    "capture": {"index": index},
                    "owners": [{"pid": 1234, "creation": creation}],
                }
            )

        confirm(42, "100")
        for probe in host.probes:
            host.windows.capture_route.return_value = (42, 81)
            host.windows.session_owner.return_value = (1234, "100")
            probe.tick()
            old = probe.stream
            host.windows.capture_route.return_value = (52, 82)
            host.windows.session_owner.return_value = (1234, "200")
            probe.tick()
            self.assertTrue(old.closed)
            self.assertNotIn("coreSocket", probe.samples[1])
            self.assertEqual(probe.samples[1]["tunIndex"], 52)
            self.assertEqual(probe.samples[1]["coreCreation"], "200")
            self.assertGreaterEqual(
                probe.samples[1]["attributedMs"], probe.samples[1]["replyMs"]
            )
            host.windows.session_owner.return_value = (1234, "300")
            probe.tick()
            host.windows.session_owner.return_value = None
            probe.tick()
            host.windows.session_owner.return_value = (1234, str(2**63))
            probe.tick()
            self.assertNotIn("candidateSocket", probe.samples[-1])
            host.windows.capture_route.return_value = None
            probe.tick()
            self.assertIsNone(probe.stream)
            self.assertEqual(len(probe.samples), 5)
        confirm(52, "200")
        with self.assertRaisesRegex(ValueError, "package"):
            confirm(52, "300", package="changed")
        for probe in host.probes:
            result = probe.summary([])
            self.assertEqual(result["verified"], 2)
            self.assertEqual(result["unattributed"], 3)
            self.assertEqual(probe.samples[1]["coreSocket"]["pid"], 1234)
            for sample in probe.samples[2:]:
                self.assertIn("replyMs", sample)
                self.assertNotIn("coreSocket", sample)

    def test_uwp_capture_lost_at_connect_or_reused_index(self):
        host = continuity._Monitor(UWP, {}, None)
        host.windows, host.session = self.host.windows, self.host.session
        probe = host.probes[0]
        for after in (None, (42, 99)):
            host.windows.capture_route.side_effect = [(42, 87), after]
            probe.tick()
            self.assertEqual(probe.samples, [])
            self.assertIsNone(probe.stream)

    def test_wrong_socket_source_never_sends(self):
        stream = Echo(socket.AF_INET, socket.SOCK_DGRAM)
        stream.source = PEER[0]
        self.open_socket.side_effect = None
        self.open_socket.return_value = stream
        self.probe.tick()
        self.assertTrue(stream.closed)
        self.assertEqual(stream.sent, [])

    def test_lost_unattributable_and_duplicate_are_separate(self):
        self.probe.tick()
        stream = self.probe.stream
        stream.data.extend((stream.sent[0], TimeoutError()))
        with self.assertRaises(TimeoutError):
            self.probe.tick()
        self.probe.tick()  # delayed second response before the third
        self.host.windows.owned.return_value = False
        self.probe.tick()
        self.host.windows.captured.side_effect = [True, False]
        self.probe.tick()  # TUN disappeared while the response was in flight
        report = self.probe.summary([])
        expected = {
            "sent": 5,
            "duplicate": 1,
            "verified": 2,
            "late": 1,
            "noReply": 1,
            "unattributed": 2,
        }
        self.assertEqual({k: report[k] for k in expected}, expected)
        seq = [s["seq"] for s in report["samples"] if "coreSocket" in s]
        self.assertEqual(seq, [1, 3])
        stream.data.append(b"VE1 " + b"f" * 32 + b" 192.168.8.106,53002\n")
        self.host.windows.captured.side_effect = None
        with self.assertRaisesRegex(ValueError, "foreign UDP"):
            self.probe.tick()

    def test_widest_reply_gap_includes_pause_but_excludes_later_transitions(self):
        phases = [{"startMs": 3}, {"startMs": 100}]
        self.probe.samples = [
            {"sentMs": t - 1, "replyMs": t, "coreSocket": {}}
            for t in (2, 5, 78, 85, 250)
        ]
        self.probe.summary(phases)
        a, b = [item["udp"] for item in phases]
        self.assertEqual((a["lastBeforeMs"], a["firstAfterMs"]), (2, 5))
        self.assertEqual((a["widestGapFromMs"], a["widestGapToMs"]), (5, 78))
        self.assertEqual(b["maxObservedGapMs"], 165)

    def test_both_protocols_start_after_confirmation_and_stop_on_error(self):
        report = {}
        opened = []

        def create(*args):
            opened.append(Echo(*args))
            return opened[-1]

        self.open_socket.side_effect = create
        with (
            patch.object(continuity, "WindowsTables", return_value=self.host.windows),
            patch.object(continuity, "_PERIOD", 0.01),
            self.assertRaisesRegex(ValueError, "controller"),
            continuity.monitor(ARGS, report) as live,
        ):
            self.open_socket.assert_not_called()
            live.confirm(NETWORK)
            self.assertEqual(live.session[2], {PEER[0], "192.168.8.226"})
            live.mark("prefer-b")
            live.confirm(NETWORK)
            raise ValueError("controller failed")
        self.assertEqual(len(opened), 2)
        self.assertTrue(all(item.closed for item in opened))
        for kind in ("tcp", "udp"):
            summary = report["continuity"][kind]
            self.assertGreaterEqual(summary["verified"], 2)
            self.assertEqual(summary["verified"], summary["sent"])
            self.assertEqual(summary["samples"][0]["coreSocket"]["pid"], 1234)

    def test_recovery_recognizes_wifi_before_the_next_network_snapshot(self):
        # The previous state has no Wi-Fi address. Check the returned endpoint
        # against the original lease and owner, not just the previous snapshot.
        self.host.workers = [Mock(done=lambda: False)]
        self.host.mark("reconnect")
        for probe in self.host.probes:
            probe.ready = Mock()
        self.host.confirm(NETWORK)
        self.probe.ready.clear.assert_called_once()
        self.probe._receive = Mock(return_value={"ip": "192.168.8.226", "port": 53001})
        self.probe.tick()
        self.assertEqual(self.probe.samples[-1]["coreSocket"]["pid"], 1234)
        self.probe._receive.return_value = {"ip": "192.168.8.9", "port": 53001}
        self.probe.tick()
        self.assertNotIn("coreSocket", self.probe.samples[-1])
        self.host.windows.owned.assert_called_once()

    def test_monitor_without_verified_phase_does_nothing(self):
        with (
            patch.object(continuity, "WindowsTables") as api,
            continuity.monitor(ARGS, {}),
        ):
            pass
        api.assert_not_called()
        self.open_socket.assert_not_called()


class RapidTimingTests(unittest.TestCase):
    def test_offline_receipts_and_first_recovered_wifi_reply(self):
        a, b = PEER[0], "192.168.8.226"
        epoch = 1_765_778_999_998_500_000
        events = [
            {"event": name, "atMs": epoch // 1_000_000 + offset}
            for name, offset in [
                ("disconnect-request", 1),
                ("offline", 100),
                ("reconnect-request", 1100),
                ("online", 1300),
            ]
        ]
        phase = {"phase": "rapid-1"}
        samples = [
            {
                "seq": seq,
                "id": str(seq),
                "sentMs": sent,
                "replyMs": sent + 2,
                "coreSocket": {"ip": ip},
            }
            for seq, (sent, ip) in enumerate(
                [(99, a), (400, a), (650, b), (1299, a), (1310, b)], 1
            )
        ]
        report = {
            "continuity": {
                "startedNs": epoch,
                "transitions": [phase],
                "tcp": {"samples": samples},
                "udp": {"samples": [{"seq": 1, "sentMs": 600, "replyMs": 601}]},
            },
            "actions": [
                {"action": "rapid", "events": events, "ok": True, "aIP": a, "bIP": b}
            ],
            "phases": [
                {
                    "action": "rapid-1",
                    "status": "PASS",
                    "flows": {
                        k: {
                            "id": k,
                            "responseTimeNs": epoch + 1600_000_000,
                            "coreSocket": {"ip": b},
                        }
                        for k in ("tcp", "udp")
                    },
                }
            ],
        }
        continuity._align_rapid(report)
        rapid = phase["rapid"]
        self.assertEqual((rapid["offlineMs"], rapid["onlineMs"]), (99.5, 1299.5))
        self.assertEqual(rapid["tcp"]["offlineAReplies"], 1)
        self.assertEqual(rapid["tcp"]["firstOfflineASeq"], 2)
        self.assertEqual(
            rapid["tcp"]["firstBReply"],
            {"afterOnlineMs": 12.5, "source": "continuity", "id": "5"},
        )
        self.assertEqual(rapid["udp"]["offlineAReplies"], 0)
        self.assertIsNone(rapid["udp"]["firstOfflineASeq"])
        self.assertEqual(
            rapid["udp"]["firstBReply"],
            {"afterOnlineMs": 300.5, "source": "phase", "id": "udp"},
        )

    def test_failed_controller_receipt_does_not_claim_an_observation(self):
        transition = {"phase": "rapid-3"}
        report = {
            "continuity": {"startedNs": 0, "transitions": [transition]},
            "actions": [{"action": "rapid", "ok": False}],
        }
        continuity._align_rapid(report)
        self.assertNotIn("rapid", transition)
