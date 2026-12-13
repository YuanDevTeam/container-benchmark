"""One isolated OpenWrt LAN. Only the router owns a TUN and WAN sockets."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import subprocess
import time
from pathlib import Path

from .mac_full_plan import OPENWRT_PACKET_PATH
from .tcp_options import MPTCP_PROFILE

LAN = "ow-lan"
NS = "ow-client"
TUN = "vole0"
CLIENT = "198.18.0.2"
GATEWAY = "172.31.252.1"
CONTROL = "172.31.252.2"
TABLE = "2022"


def _ip(*args):
    return subprocess.check_output(
        ["ip", *args], text=True, stderr=subprocess.STDOUT, timeout=10
    ).strip()


def _read(field):
    return int((Path("/sys/class/net") / TUN / field).read_text().strip(), 0)


def _routes():
    return {
        "rules": _ip("-4", "rule"),
        "routes": _ip("-4", "route", "show", "table", "main"),
    }


class RouterLAN:
    pass_fds = ()
    name = NS

    def __init__(self, manifest):
        self.manifest = manifest
        self.final = {"kind": OPENWRT_PACKET_PATH, "cleanup": False}
        self.management = []
        self.initial = None
        self.forward = None
        self.priority = []

    def __enter__(self):
        if (
            os.environ.get("BENCHMARK_ISOLATED") != "1"
            or not Path("/etc/vole-benchmark-router.json").is_file()
        ):
            raise ValueError("OpenWrt LAN must run in its own router guest")
        if (
            "table inet fw4"
            in subprocess.check_output(["nft", "list", "tables"], text=True)
            or "ow-" in _ip("link")
            or TUN in _ip("link")
            or _ip("netns", "list")
        ):
            raise ValueError("router guest already has a test path")
        self.initial = _routes()
        self.forward = Path("/proc/sys/net/ipv4/ip_forward")
        self.old_forward = self.forward.read_text()
        try:
            self._start()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _forwarding(self, value):
        if self.forward.read_text().strip() == value.strip():
            return
        # The guest's OCI proc/sys bind mount is read-only by default.
        readonly = os.statvfs("/proc/sys").f_flag & os.ST_RDONLY
        if readonly:
            subprocess.run(["mount", "-o", "remount,rw,bind", "/proc/sys"], check=True)
        try:
            self.forward.write_text(value)
        finally:
            if readonly:
                subprocess.run(
                    ["mount", "-o", "remount,ro,bind", "/proc/sys"], check=True
                )

    def _start(self):
        _ip("netns", "add", NS)
        _ip("link", "add", LAN, "type", "veth", "peer", "name", "client0", "netns", NS)
        _ip("addr", "add", GATEWAY + "/30", "dev", LAN)
        _ip("link", "set", LAN, "up", "txqueuelen", "4096")
        _ip("link", "set", "eth0", "txqueuelen", "4096")

        def client(*args):
            return _ip("-n", NS, *args)

        client("link", "set", "lo", "up")
        client("addr", "add", CLIENT + "/32", "dev", "lo")
        client("addr", "add", CONTROL + "/30", "dev", "client0")
        client("link", "set", "client0", "up", "txqueuelen", "4096")
        via = ("via", GATEWAY, "dev", "client0", "src")
        client("route", "add", "default", *via, CLIENT)
        client("route", "add", "default", *via, CONTROL, "table", "100")
        _ip("route", "add", CLIENT + "/32", "via", CONTROL, "dev", LAN)
        self._forwarding("1\n")
        # The owned origins sit on a connected WAN subnet. The earlier input
        # rule keeps those exact LAN flows from taking main's on-link route.
        rules = []
        for i, origin in enumerate(self.manifest["origins"]):
            address, _, port = origin["controlAddress"].rpartition(":")
            if (
                str(ipaddress.IPv4Address(address)) != origin["ipv4"]
                or not ipaddress.ip_address(address).is_private
                or not 1024 <= int(port) <= 65535
            ):
                raise ValueError("invalid LAN control destination")
            match = ("to", address + "/32", "ipproto", "tcp", "dport", port)
            client("rule", "add", "priority", str(100 + i), *match, "lookup", "100")
            self._rule(8000 + i, *match, "lookup", "main")
            self._rule(8010 + i, "to", address + "/32", "lookup", TABLE)
            self.management.append({"ipv4": address, "tcpPort": int(port)})
            rules.append(
                f'iifname "{LAN}" oifname "eth0" ip saddr {CONTROL} '
                f"ip daddr {address} tcp dport {int(port)} counter accept"
            )
        self._firewall(rules)

    def _firewall(self, rules):
        # No procd/netifd in this container. Use explicit devices and a private
        # ubus daemon while fw4 renders the policy. One extra base chain
        # restricts the WAN bypass to the two origin control tuples.
        firewall = Path("/etc/config/firewall")
        original = firewall.read_bytes()
        fw = "\n".join(rules)
        config = f"""
config defaults
 option input 'ACCEPT'
 option output 'ACCEPT'
 option forward 'DROP'
 option auto_helper '0'
 option auto_includes '0'
config zone
 option name 'lan'
 list device '{LAN}'
config zone
 option name 'tun'
 list device '{TUN}'
config zone
 option name 'wan'
 list device 'eth0'
 option masq '1'
config forwarding
 option src 'lan'
 option dest 'tun'
config forwarding
 option src 'lan'
 option dest 'wan'
"""
        Path("/var/run/ubus").mkdir(parents=True, exist_ok=True)
        with subprocess.Popen(["/sbin/ubusd"]) as bus:
            try:
                for _ in range(100):
                    if Path("/var/run/ubus/ubus.sock").is_socket():
                        break
                    time.sleep(0.01)
                firewall.write_text(config)
                policy = subprocess.check_output(
                    ["/sbin/fw4", "print"], text=True, timeout=5
                )
            finally:
                firewall.write_bytes(original)
                bus.terminate()
        if not all(x in policy for x in ("table inet fw4", LAN, TUN, "eth0")):
            raise ValueError("fw4 did not render the isolated forwarding policy")
        policy += f"""
table inet bench_lan {{
 chain forward {{
  type filter hook forward priority filter + 1; policy drop;
  {fw}
  iifname "eth0" oifname "{LAN}" ct state established,related accept
  iifname "{LAN}" oifname "{TUN}" ip saddr {CLIENT} counter accept
  iifname "{TUN}" oifname "{LAN}" ip daddr {CLIENT} counter accept
 }}
}}
"""
        subprocess.run(
            ["nft", "-f", "-"], input=policy, text=True, check=True, timeout=10
        )
        self.final["fw4SHA256"] = hashlib.sha256(policy.encode()).hexdigest()
        self.nft_tables = ("bench_lan", "fw4")

    def _rule(self, priority, *matches):
        _ip("rule", "add", "priority", str(priority), "iif", LAN, *matches)
        self.priority.append(str(priority))

    def configure(self, config):
        config["tun"].update(
            {
                "device": TUN,
                "auto-route": True,
                # A bound interface forces TCP fallback for kernel-created subflows.
                # Keep LAN capture and the auto-route SO_MARK escape on this window.
                "auto-detect-interface": self.manifest["profileID"] != MPTCP_PROFILE,
                "include-interface": [LAN],
                "iproute2-table-index": int(TABLE),
            }
        )
        config["dns"].setdefault("fake-ip-range", "198.19.254.1/29")
        return config

    def ready(self, pid):
        _ip("link", "set", TUN, "txqueuelen", "4096")
        fdinfo = Path(f"/proc/{pid}/fdinfo")

        def owns(fd):
            try:
                return any(
                    line.split() == ["iff:", TUN]
                    for line in fd.read_text().splitlines()
                )
            except FileNotFoundError:
                return False

        fds = [int(fd.name) for fd in fdinfo.iterdir() if owns(fd)]
        flags = _read("tun_flags")
        routes = {}
        for addr in [item["ipv4"] for item in self.management] + ["198.18.0.1"]:
            routes[addr] = _ip(
                "route", "get", addr, "from", CLIENT, "iif", LAN
            ).splitlines()[0]
        verified = (
            bool(fds)
            and flags & 0x110F == 0x1001
            and all(f"dev {TUN} " in route + " " for route in routes.values())
        )
        self.final.update(
            routerPID=pid,
            tunFDs=fds,
            lan=LAN,
            lanRoutes=routes,
            tunFlags=flags,
            verification=verified,
            startedNS=time.monotonic_ns(),
        )
        if not verified:
            raise RuntimeError("Core-owned TUN, raw IP flags or LAN route missing")
        self.before = self._stats()
        return {"verified": True, "pid": pid, "interface": TUN, "fds": fds}

    def _stats(self):
        return {
            key: _read("statistics/" + key)
            for key in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")
        }

    def seal(self):
        if not hasattr(self, "before"):
            return
        counters = {k: v - self.before[k] for k, v in self._stats().items()}
        rules = json.loads(
            subprocess.check_output(
                ["nft", "-j", "list", "chain", "inet", "bench_lan", "forward"],
                timeout=10,
            )
        )["nftables"]
        forwarded = [
            expr["counter"]["packets"]
            for row in rules
            for expr in row.get("rule", {}).get("expr", [])
            if "counter" in expr
        ]
        self.final.update(
            packet_deltas=counters,
            fwForwardPackets=forwarded,
            traffic_seen=all(v > 0 for v in counters.values())
            and len(forwarded) == len(self.management) + 2
            and all(v > 0 for v in forwarded),
        )

    def __exit__(self, *_):
        for table in getattr(self, "nft_tables", ()):
            subprocess.run(
                ["nft", "delete", "table", "inet", table], check=True, timeout=10
            )
        for priority in self.priority:
            _ip("rule", "del", "priority", priority, "iif", LAN)
        if Path("/sys/class/net", LAN).exists():
            _ip("link", "del", LAN)
        if NS in _ip("netns", "list"):
            _ip("netns", "del", NS)
        self._forwarding(self.old_forward)
        restored = self.initial == _routes()
        cleaned = not Path("/sys/class/net", TUN).exists()
        self.final.update(
            routes_preserved=restored,
            host_tun_preserved=cleaned,
            cleanup=restored and cleaned,
        )
