"""Supervise the temporary network lease and check it against independent snapshots."""

import ipaddress
import json
import queue
import socket
import struct
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager

from . import windows_egress as e
from .egress_backend import TARGET

PREFIX = "10.253.0.4/31"
METRIC = 10


class Lab:
    """Pin physical identities and source IPs across adapter re-enumeration."""

    def __init__(self, args, initial):
        self.args = args
        self.windows = None
        self.cards = {}
        for key, addr in (("ethernet", "aIP"), ("wifi", "bIP")):
            guid = uuid.UUID(initial[key + "Guid"])
            ip = str(ipaddress.IPv4Address(initial[addr]))
            if not guid.int or ip in (args.via, TARGET, args.tun_ip):
                raise ValueError("invalid test interface identity")
            self.cards[key] = (guid, ip)
        if any(len(set(pair)) != 2 for pair in zip(*self.cards.values(), strict=True)):
            raise ValueError("ambiguous lab interface GUID or address")
        self.update(initial)

    def require_capture(self, index):
        # A signed UWP rebuild can drop the TUN /32 after a PowerShell snapshot.
        if self.windows is None:
            from .egress_continuity import WindowsTables

            self.windows = WindowsTables(self.args)
        if not self.windows.captured(index):
            raise e.Pending("waiting for this session's /32 TUN capture")

    def update(self, receipt):
        a, b = receipt["ethernet"], receipt["wifi"]
        if a != self.args.uplink_a or b <= 0 or b == a:
            raise ValueError("unexpected Ethernet or wireless index")
        for key, addr in (("ethernet", "aIP"), ("wifi", "bIP")):
            if self.cards[key] != (uuid.UUID(receipt[key + "Guid"]), receipt[addr]):
                raise ValueError("lab interface GUID or IP changed")
        self.args.uplink_b = b

    def validate(self, snap, cards, live, best):
        args = self.args
        wanted = {
            args.uplink_a: self.cards["ethernet"],
            args.uplink_b: self.cards["wifi"],
        }
        expected = {}
        for idx, (guid, source) in wanted.items():
            if idx in cards and uuid.UUID(cards[idx]["guid"]) != guid:
                raise ValueError("physical adapter replaced")
            if idx not in live:
                continue
            card = cards[idx]
            if card["addresses"] != [source] or len(card["defaults"]) != 1:
                raise ValueError("physical source or default path changed")
            default = card["defaults"][0]
            gateway = args.via or default["gateway"]
            prefix = PREFIX if args.via else "0.0.0.0/0"
            if card["physicalRoute"] != {
                "index": idx,
                "source": source,
                "prefix": prefix,
                "gateway": gateway,
            }:
                raise ValueError("unexpected physical next hop, prefix or source")
            if args.via:
                expected[idx] = {
                    "index": idx,
                    "gateway": gateway,
                    "prefix": prefix,
                    "routeMetric": METRIC,
                    "metric": METRIC + default["interfaceMetric"],
                    "active": True,
                }
        routes = snap["conflicts"]
        if len(routes) != len(expected) or {r["index"]: r for r in routes} != expected:
            raise ValueError("unexpected or missing physical lab routes")
        if expected and any(
            row["metric"] <= expected[best]["metric"]
            for idx, row in expected.items()
            if idx != best
        ):
            raise ValueError("lab and default priorities disagree")


def direct_checks(args, report, observe=e._observe):
    """Pre-VPN connectivity only. Do not include these replies in TUN acceptance."""
    deadline = time.monotonic() + args.phase_timeout
    checks = report["directChecks"] = []
    for idx in (args.uplink_a, args.uplink_b):
        snap = observe(args, e._remaining(deadline))
        if snap["owners"] or snap["tunnel"]:
            raise ValueError("test session is already active")
        try:
            e._uplink(args, "prefer-a", snap, {})
        except e.Pending as error:
            raise ValueError("expected both links and Ethernet priority") from error
        card = next(c for c in snap["uplinks"] if c["index"] == idx)
        source = card["addresses"][0]
        flows = {}
        checks.append({"index": idx, "path": card["physicalRoute"], "flows": flows})
        for kind in ("tcp", "udp", "dnsWire"):
            transport = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
            with socket.socket(socket.AF_INET, transport) as stream:
                stream.settimeout(min(3, e._remaining(deadline)))
                # Winsock IP_UNICAST_IF expects a network-order DWORD.
                stream.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", idx))
                stream.bind((source, 0))
                stream.connect((TARGET, e.DNS if kind == "dnsWire" else e.ECHO))
                sample = flows[kind] = e._exchange(stream, kind, source, deadline)
                if sample["peerSaw"] != sample["client"]:
                    raise ValueError("pre-VPN path translated the source IP or port")


def _read_responses(stream, responses):
    try:
        for line in stream:
            responses.put(line)
    finally:
        responses.put(None)


@contextmanager
def network(args, report):
    """The helper owns rollback even when the parent closes its pipe unexpectedly."""
    script = e.OBSERVER.with_name("network.ps1")
    proc = subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(script)],
        env=e.powershell_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    responses = queue.Queue()
    reader = threading.Thread(
        target=_read_responses, args=(proc.stdout, responses), daemon=True
    )
    reader.start()
    history = report["actions"] = []
    report["networkRestored"] = False
    healthy = True

    def control(action, **fields):
        nonlocal healthy
        healthy = False
        row = {"action": action, "requestedNs": time.time_ns()}
        history.append(row)
        proc.stdin.write(json.dumps({"action": action, **fields}) + "\n")
        proc.stdin.flush()
        try:
            # A failed unplug step can include a second prompt during rollback.
            line = responses.get(timeout=220 if action == "cable-out" else 150)
        except queue.Empty as error:
            raise TimeoutError("network helper did not respond") from error
        if not line:
            raise RuntimeError("network helper stopped unexpectedly")
        result = json.loads(line)
        row.update(result)
        if result.get("ok") is not True:
            report["networkRestored"] = result.get("restored") is True
            raise RuntimeError(f"network helper failed at {action}")
        healthy = True
        if action == "init":
            if result["wifi"] != args.uplink_b:
                raise ValueError("unexpected initial Wi-Fi index")
            args.lab = Lab(args, result)
        elif hasattr(args, "lab"):
            args.lab.update(result)
        return result

    try:
        control(
            "init",
            ethernet=args.uplink_a,
            wifi=args.uplink_b,
            via=args.via,
            profile=args.wifi_profile,
            tunIP=args.tun_ip,
            manualCable=getattr(args, "manual_cable", False),
        )
        yield control
    finally:
        try:
            if healthy:
                if control("restore").get("restored") is not True:
                    raise RuntimeError("network helper did not confirm rollback")
                report["networkRestored"] = True
        finally:
            # An unread response cannot be used to acknowledge restore. The
            # controller restores on EOF before it exits, never terminate it.
            try:
                proc.stdin.close()
            finally:
                proc.wait(timeout=180)
                reader.join()
                proc.stdout.close()
            if proc.returncode and healthy:
                report["networkRestored"] = False
                raise RuntimeError("network helper failed during rollback")
