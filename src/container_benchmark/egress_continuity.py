"""Low-rate IPv4 echo timing during a Windows switch, separate from phase acceptance."""

import ctypes
import secrets
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import pairwise

_PERIOD = 0.25
_TIMEOUT = 0.5


class _Address(ctypes.Structure):
    # netioapi.h uses SOCKADDR_INET even for IPv4.
    _fields_ = [
        ("family", ctypes.c_uint16),
        ("port", ctypes.c_uint16),
        ("ip", ctypes.c_ubyte * 4),
        ("reserved", ctypes.c_uint32 * 5),
    ]


class _Route(ctypes.Structure):
    # MIB_IPFORWARD_ROW2, including the padding of IP_ADDRESS_PREFIX.
    _fields_ = [
        ("luid", ctypes.c_uint64),
        ("index", ctypes.c_uint32),
        ("prefix", _Address),
        ("length", ctypes.c_uint8),
        ("next_hop", _Address),
        ("attributes", ctypes.c_uint32 * 8),
    ]


class WindowsTables:
    """Read-only IP Helper queries, without spawning PowerShell for every packet."""

    def __init__(self, args):
        self.destination = _Address(socket.AF_INET)
        self.destination.ip[:] = socket.inet_aton(args.target)
        self.source = socket.inet_aton(args.tun_ip)
        self.api = ctypes.WinDLL("iphlpapi")
        ptr, uint = ctypes.c_void_p, ctypes.c_uint32
        self.api.GetBestRoute2.argtypes = [ptr, uint, ptr, ptr, uint, ptr, ptr]
        for table in (self.api.GetExtendedTcpTable, self.api.GetExtendedUdpTable):
            table.argtypes = [ptr, ptr, uint, uint, uint, uint]

    def captured(self, index):
        route, source = _Route(), _Address()
        error = self.api.GetBestRoute2(
            None,
            0,
            None,
            ctypes.byref(self.destination),
            0,
            ctypes.byref(route),
            ctypes.byref(source),
        )
        return (
            not error
            and route.index == index
            and route.length == 32
            and route.prefix.family == source.family == socket.AF_INET
            and bytes(route.prefix.ip) == bytes(self.destination.ip)
            and bytes(source.ip) == self.source
        )

    def owned(self, kind, pid, peer, port):
        # TCP_TABLE_OWNER_PID_CONNECTIONS / UDP_TABLE_OWNER_PID. Match only
        # the echoed endpoint. Never serialize the machine's socket tables.
        if kind == "tcp":
            read, variant = self.api.GetExtendedTcpTable, 4
            row = struct.Struct("<I4sH2x4sH2xI")
            match = (
                5,
                socket.inet_aton(peer["ip"]),
                socket.htons(peer["port"]),
                bytes(self.destination.ip),
                socket.htons(port),
                pid,
            )
        else:
            read, variant = self.api.GetExtendedUdpTable, 1
            row = struct.Struct("<4sH2xI")
            match = (socket.inet_aton(peer["ip"]), socket.htons(peer["port"]), pid)
        size = ctypes.c_uint32(16384)
        for _ in range(3):
            table = ctypes.create_string_buffer(size.value)
            error = read(table, ctypes.byref(size), 0, socket.AF_INET, variant, 0)
            if error == 122:  # ERROR_INSUFFICIENT_BUFFER
                continue
            if error:
                raise ValueError(f"cannot attribute {kind} echo, IP Helper {error}")
            count = struct.unpack_from("<I", table)[0]
            records = memoryview(table).cast("B")[4 : 4 + count * row.size]
            return sum(item == match for item in row.iter_unpack(records)) == 1
        return False


class _Probe:
    def __init__(self, monitor, kind):
        self.monitor = monitor
        self.kind = kind
        self.samples = []
        self.pauses = []
        self.duplicate = self.late = self.unsent = 0
        self.tag = secrets.token_hex(12)
        self.stream = None
        self.ready = threading.Event()

    def _close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def _pause(self):
        self._close()
        if not self.pauses or "endMs" in self.pauses[-1]:
            self.pauses.append({"startMs": self.monitor.ms()})

    def _receive(self, request):
        from .windows_egress import _decode

        deadline = time.monotonic() + _TIMEOUT
        data = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self.stream.settimeout(remaining)
            chunk = self.stream.recv(256)
            if not chunk:
                raise ConnectionError
            data.extend(chunk)
            if len(data) > 255:
                raise ValueError("oversized continuity echo")
            if self.kind == "tcp" and not data.endswith(b"\n"):
                continue
            if self.kind == "tcp" or data.startswith(request[:-1] + b" "):
                return _decode(self.kind, request, bytes(data))
            # Never count a late UDP datagram as the response to a new request.
            if not data.startswith(b"VE1 " + self.tag.encode()):
                raise ValueError("foreign UDP continuity response")
            seq = int(data[28:36], 16)
            if not 1 <= seq < len(self.samples):
                raise ValueError("unknown UDP continuity sequence")
            old = self.samples[seq - 1]
            _decode(self.kind, b"VE1 " + old["id"].encode() + b"\n", bytes(data))
            if "replyMs" in old or "lateReplyMs" in old:
                self.duplicate += 1
            else:
                old["lateReplyMs"] = self.monitor.ms()
                self.late += 1
            data.clear()

    def tick(self):
        from .windows_egress import ECHO, _query

        m = self.monitor
        session = m.session
        index, pid, addresses = session
        if self.stream is None:
            if not m.windows.captured(index):
                return self._pause()
            stype = socket.SOCK_STREAM if self.kind == "tcp" else socket.SOCK_DGRAM
            self.stream = socket.socket(socket.AF_INET, stype)
            self.stream.settimeout(_TIMEOUT)
            self.stream.connect((m.args.target, ECHO))
        # No client binding. Even a connected UDP socket can outlive its TUN.
        ip, port = self.stream.getsockname()
        if ip != m.args.tun_ip or not m.windows.captured(index):
            return self._pause()
        if self.pauses and "endMs" not in self.pauses[-1]:
            self.pauses[-1]["endMs"] = m.ms()
        seq = len(self.samples) + 1
        request_id = f"{self.tag}{seq:08x}"
        request = _query(self.kind, request_id.encode())
        self.stream.settimeout(_TIMEOUT)
        sent = m.ms()
        self.stream.sendall(request)
        sample = {
            "seq": seq,
            "id": request_id,
            "sentMs": sent,
            "clientPort": port,
            "tunIndex": index,
        }
        self.samples.append(sample)
        peer = self._receive(request)
        sample["replyMs"] = m.ms()
        if (
            peer["ip"] in addresses
            and m.windows.captured(index)
            and m.windows.owned(self.kind, pid, peer, ECHO)
        ):
            sample["coreSocket"] = peer | {"pid": pid}
            if m.session is session:
                self.ready.set()

    def run(self):
        stop = self.monitor.stop
        try:
            while not stop.is_set():
                start = time.monotonic()
                count = len(self.samples)
                try:
                    self.tick()
                except OSError as exc:
                    if len(self.samples) == count:
                        self.unsent += 1
                        self._close()
                    # Keep UDP association to recognize delayed replies.
                    if self.kind == "tcp" or not isinstance(exc, TimeoutError):
                        self._close()
                stop.wait(max(0, _PERIOD - (time.monotonic() - start)))
        finally:
            self._close()
            if self.pauses and "endMs" not in self.pauses[-1]:
                self.pauses[-1]["endMs"] = self.monitor.ms()

    def summary(self, transitions):
        valid = [s for s in self.samples if "coreSocket" in s]
        missing = sum("replyMs" not in s for s in self.samples)
        for pos, transition in enumerate(transitions):
            start = transition["startMs"]
            end = (
                transitions[pos + 1]["startMs"] if pos + 1 < len(transitions) else None
            )
            prior = [s["replyMs"] for s in valid if s["replyMs"] < start]
            following = [
                s["replyMs"]
                for s in valid
                if s["sentMs"] >= start and (end is None or s["replyMs"] < end)
            ]
            replies = prior[-1:] + following
            gap = max(
                pairwise(replies), key=lambda pair: pair[1] - pair[0], default=None
            )
            transition[self.kind] = {
                "lastBeforeMs": prior[-1] if prior else None,
                "firstAfterMs": following[0] if following else None,
                "widestGapFromMs": gap[0] if gap else None,
                "widestGapToMs": gap[1] if gap else None,
                "maxObservedGapMs": round(gap[1] - gap[0], 3) if gap else None,
            }
        gaps = [b["replyMs"] - a["replyMs"] for a, b in pairwise(valid)]
        return {
            "sent": len(self.samples),
            "verified": len(valid),
            "noReply": missing,
            "unattributed": len(self.samples) - missing - len(valid),
            "unsentErrors": self.unsent,
            "duplicate": self.duplicate,
            "late": self.late,
            "maxObservedGapMs": round(max(gaps), 3) if gaps else None,
            "pauses": self.pauses,
            "samples": self.samples,
        }


class _Monitor:
    def __init__(self, args, report, pool):
        self.args = args
        self.result = report["continuity"] = {
            "scope": "timing only, not phase acceptance or exact outage duration",
            "target": args.target,
            "tunIP": args.tun_ip,
            "periodMs": int(_PERIOD * 1000),
            "replyTimeoutMs": int(_TIMEOUT * 1000),
            "startedNs": time.time_ns(),
            "transitions": [],
        }
        self.start = time.monotonic()
        self.pool = pool
        self.stop = threading.Event()
        self.probes = [_Probe(self, kind) for kind in ("tcp", "udp")]
        self.workers = []

    def ms(self):
        return round((time.monotonic() - self.start) * 1000, 3)

    def check(self):
        for future in self.workers:
            if future.done():
                future.result()

    def mark(self, phase):
        self.check()
        self.result["transitions"].append({"phase": phase, "startMs": self.ms()})

    def confirm(self, network):
        self.check()
        # The last confirmed snapshot may be Ethernet-only while Wi-Fi is
        # already back. Both GUID/address pairs are pinned by the lab lease.
        self.session = (
            network["capture"]["index"],
            network["owners"][0]["pid"],
            frozenset(ip for _, ip in self.args.lab.cards.values()),
        )
        if not self.workers:
            self.windows = WindowsTables(self.args)
            self.workers = [self.pool.submit(p.run) for p in self.probes]
            for probe in self.probes:
                if not probe.ready.wait(3):
                    self.check()
                    raise TimeoutError(f"no verified baseline {probe.kind} echo")
        else:
            self.result["transitions"][-1]["confirmedMs"] = self.ms()
            for probe in self.probes:
                probe.ready.clear()
            # Leave a short observation interval after a new TUN becomes
            # eligible. An absent diagnostic reply never replaces stage evidence.
            deadline = time.monotonic() + 1.25
            for probe in self.probes:
                probe.ready.wait(max(0, deadline - time.monotonic()))
            self.check()


def _align_rapid(report):
    """Map the controller's UTC observations to monitor-relative milliseconds."""
    timing = report["continuity"]
    epoch = timing["startedNs"]
    actions = iter(a for a in report.get("actions", []) if a["action"] == "rapid")
    for transition in timing["transitions"]:
        if not transition["phase"].startswith("rapid-"):
            continue
        action = next(actions, {})
        events = action.get("events", [])
        if (
            not action.get("ok")
            or not action.get("aIP")
            or not action.get("bIP")
            or len(events) != 4
            or events[1].get("event") != "offline"
            or events[3].get("event") != "online"
            or not all(isinstance(e.get("atMs"), int) for e in events)
        ):
            continue  # Preserve a controller failure with an incomplete receipt.
        offline, online = (
            round((event["atMs"] * 1_000_000 - epoch) / 1_000_000, 3)
            for event in (events[1], events[3])
        )
        rapid = transition["rapid"] = {"offlineMs": offline, "onlineMs": online}
        for kind in ("tcp", "udp"):
            during = []
            after = []
            for sample in timing[kind]["samples"]:
                if "coreSocket" not in sample:
                    continue
                ip = sample["coreSocket"]["ip"]
                if (
                    ip == action["aIP"]
                    and offline <= sample["sentMs"]
                    and sample["replyMs"] < online
                ):
                    during.append(sample["seq"])
                if ip == action["bIP"] and sample["sentMs"] >= online:
                    after.append((sample["replyMs"], "continuity", sample["id"]))
            # A healthy, long-lived flow can legitimately stay on Ethernet.
            # Also consider the fresh B flow verified after the online receipt.
            for phase in report.get("phases", []):
                if phase["action"] != transition["phase"] or phase["status"] != "PASS":
                    continue
                flow = phase["flows"][kind]
                reply = (flow["responseTimeNs"] - epoch) / 1_000_000
                if flow["coreSocket"]["ip"] == action["bIP"] and reply >= online:
                    after.append((reply, "phase", flow["id"]))
            item = rapid[kind] = {
                "offlineAReplies": len(during),
                "firstOfflineASeq": during[0] if during else None,
                "firstBReply": None,
            }
            if after:
                at, source, request_id = min(after)
                item["firstBReply"] = {
                    "afterOnlineMs": round(at - online, 3),
                    "source": source,
                    "id": request_id,
                }


@contextmanager
def monitor(args, report):
    """Confirm the baseline, then mark each transition before changing the link."""
    live = _Monitor(args, report, ThreadPoolExecutor(max_workers=2))
    try:
        yield live
    finally:
        live.stop.set()
        live.pool.shutdown(wait=True)
        for probe in live.probes:
            live.result[probe.kind] = probe.summary(live.result["transitions"])
        _align_rapid(report)
    live.check()
