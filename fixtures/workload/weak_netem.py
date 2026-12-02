#!/usr/bin/env python3
"""Shape exact synthetic IPv4 tuples in one disposable Linux guest."""

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

CHAIN = "7"
GATE = "10"
LIMIT = 1024
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(block)
    for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
MANAGEMENT = frozenset((22, 53, 123, 853, 24004, 28200, 29090))
CONFIG_FIELDS = frozenset(
    (
        "runID",
        "windowID",
        "role",
        "interface",
        "clientIPv4",
        "destinationIPv4",
        "tcpPorts",
        "udpPorts",
        "excludedPorts",
        "ratesMbps",
    )
)


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not any(address in net for net in PRIVATE_NETWORKS):
        raise ValueError("weak-network endpoints require private IPv4")
    return value


def ports(value, limit):
    if (
        not isinstance(value, list)
        or len(value) > limit
        or any(type(port) is not int or not 1 <= port <= 65535 for port in value)
        or value != sorted(set(value))
    ):
        raise ValueError("weak-network port selection must be a bounded sorted set")
    return value


def configuration(value):
    if not isinstance(value, dict) or set(value) != CONFIG_FIELDS:
        raise ValueError("weak-network configuration fields differ")
    if any(
        not isinstance(value[key], str)
        or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value[key]) is None
        for key in ("runID", "windowID")
    ):
        raise ValueError("weak-network window identity is invalid")
    role, interface = value["role"], value["interface"]
    if role not in ("hit", "miss", "peer") or interface != "eth0":
        raise ValueError("weak-network requires an owned Linux business interface")
    source = private_ipv4(value["clientIPv4"])
    target = private_ipv4(value["destinationIPv4"])
    if source == target:
        raise ValueError("weak-network requires distinct client and guest addresses")
    selected = set(ports(value["tcpPorts"], 64)) | set(ports(value["udpPorts"], 64))
    limit = 50 if role == "peer" else 67
    if not 0 < len(selected) <= limit or selected.intersection(
        MANAGEMENT | set(ports(value["excludedPorts"], 64))
    ):
        raise ValueError(
            "weak-network tuples overlap management or exceed the port bound"
        )
    expected_rates = (
        {"up": 30, "down": 60} if role == "peer" else {"up": 15, "down": 30}
    )
    if value["ratesMbps"] != expected_rates:
        raise ValueError("weak-network rates differ from the frozen topology")
    return value


def execute(*argv, input_text=None):
    result = subprocess.run(
        argv, input=input_text, text=True, capture_output=True, check=False, timeout=8
    )
    if result.returncode:
        raise RuntimeError(f"weak-network {argv[0]}: {result.stderr.strip()[:1000]}")
    return result.stdout


def batch(commands):
    execute(
        "tc",
        "-batch",
        "-",
        input_text="".join(" ".join(line) + "\n" for line in commands),
    )


def read_json(*argv):
    return json.loads(execute(*argv))


class Netem:
    def __init__(self, config, *, state_root=Path("/run")):
        self.config = config
        material = json.dumps(config, sort_keys=True).encode()
        digest = hashlib.sha256(material).hexdigest()
        self.identity = digest
        self.state = state_root / ("vole-weak-netem-" + digest[:16] + ".json")
        self.interface = config["interface"]
        self.devices = {"up": "wnu" + digest[:10], "down": "wnd" + digest[:10]}
        self.directions = {"up": "ingress", "down": "egress"}
        self.seeds = {
            direction: int.from_bytes(
                hashlib.sha256(
                    f"vole-weak-netem-v1/{config['role']}/{direction}".encode()
                ).digest()[:4],
                "big",
            )
            for direction in self.directions
        }

    def command(self, direction):
        delay, jitter = "40ms", "10ms"
        rate = self.config["ratesMbps"][direction]
        return [
            "qdisc",
            "add",
            "dev",
            self.devices[direction],
            "root",
            "handle",
            "1:",
            "netem",
            "limit",
            str(LIMIT),
            "delay",
            delay,
            jitter,
            "loss",
            "random",
            "0.5%",
            "rate",
            f"{rate}mbit",
            "seed",
            str(self.seeds[direction]),
        ]

    def selector(self, direction):
        source, target = self.config["clientIPv4"], self.config["destinationIPv4"]
        if direction == "down":
            source, target = target, source
        return ["src_ip", source + "/32", "dst_ip", target + "/32"]

    def classifiers(self, direction):
        port_field = "dst_port" if direction == "up" else "src_port"
        for index, (protocol, port) in enumerate(
            (transport, port)
            for transport in ("tcp", "udp")
            for port in self.config[f"{transport}Ports"]
        ):
            yield [
                "filter",
                "add",
                "dev",
                self.interface,
                self.directions[direction],
                "chain",
                CHAIN,
                "protocol",
                "ip",
                "pref",
                str(100 + index),
                "flower",
                "skip_hw",
                *self.selector(direction),
                "ip_proto",
                protocol,
                port_field,
                str(port),
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                self.devices[direction],
            ]

    def gate(self, direction, *, enable):
        base = [
            "filter",
            "add" if enable else "del",
            "dev",
            self.interface,
            self.directions[direction],
            "protocol",
            "ip",
            "pref",
            GATE,
            "flower",
        ]
        if enable:
            base += [
                "skip_hw",
                *self.selector(direction),
                "action",
                "goto",
                "chain",
                CHAIN,
            ]
        return base

    def interface_qdiscs(self):
        return [
            {
                key: row[key]
                for key in ("kind", "handle", "parent", "root")
                if key in row
            }
            for row in read_json("tc", "-j", "qdisc", "show", "dev", self.interface)
        ]

    def check_path(self):
        edge = read_json("ip", "-j", "-4", "addr", "show", "dev", self.interface)
        target = self.config["destinationIPv4"]
        if len(edge) != 1 or not any(
            row.get("local") == target for row in edge[0]["addr_info"]
        ):
            raise RuntimeError(
                "weak-network target is not owned by the guest interface"
            )
        route = read_json(
            "ip", "-j", "-4", "route", "get", self.config["clientIPv4"], "from", target
        )
        if len(route) != 1 or route[0].get("dev") != self.interface:
            raise RuntimeError(
                "weak-network client return route differs from the guest interface"
            )

    def snapshot(self):
        result = {}
        for direction, device in self.devices.items():
            rows = read_json("tc", "-s", "-d", "-j", "qdisc", "show", "dev", device)
            roots = [
                row for row in rows if row.get("kind") == "netem" and row.get("root")
            ]
            if len(roots) != 1:
                raise RuntimeError("weak-network IFB netem is missing or ambiguous")
            row = roots[0]
            counters = {
                key: row.get(key)
                for key in (
                    "bytes",
                    "packets",
                    "drops",
                    "overlimits",
                    "requeues",
                    "backlog",
                    "qlen",
                )
            }
            if any(
                type(counters[key]) is not int or counters[key] < 0
                for key in ("bytes", "packets", "drops")
            ):
                raise RuntimeError("weak-network netem counter readback is incomplete")
            result[direction] = {
                "device": device,
                "handle": row.get("handle"),
                "parameters": row.get("options"),
                **counters,
            }
        return result

    def gates(self):
        return {
            direction: any(
                row.get("pref") == int(GATE) and row.get("kind") == "flower"
                for row in read_json(
                    "tc",
                    "-j",
                    "filter",
                    "show",
                    "dev",
                    self.interface,
                    hook,
                    "chain",
                    "0",
                )
            )
            for direction, hook in self.directions.items()
        }

    def save_state(self, value):
        temporary = self.state.with_suffix(".new")
        with temporary.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream)
        temporary.replace(self.state)

    def owned_state(self):
        if self.state.is_symlink():
            raise RuntimeError("weak-network ownership marker is a symlink")
        if not self.state.exists():
            return None
        state = json.loads(self.state.read_text())
        if state.get("identity") != self.identity:
            raise RuntimeError("weak-network guest ownership marker differs")
        return state

    def prepare(self):
        self.check_path()
        baseline = self.interface_qdiscs()
        if any(item["kind"] in ("clsact", "ingress") for item in baseline):
            raise RuntimeError(
                "weak-network will not replace an existing ingress qdisc"
            )
        all_links = {info["ifname"] for info in read_json("ip", "-j", "link", "show")}
        if self.state.exists() or any(
            name in all_links for name in self.devices.values()
        ):
            raise RuntimeError("weak-network interfaces or scope already exist")
        self.save_state(
            {
                "identity": self.identity,
                "baselineQdiscs": baseline,
                "phase": "preparing",
            }
        )
        for direction, device in self.devices.items():
            execute("ip", "link", "add", device, "type", "ifb")
            execute("ip", "link", "set", "dev", device, "up")
            execute("tc", *self.command(direction))
        execute("tc", "qdisc", "add", "dev", self.interface, "clsact")
        batch(
            [
                line
                for direction in self.directions
                for line in self.classifiers(direction)
            ]
        )
        state = self.owned_state()
        state["phase"] = "prepared"
        self.save_state(state)
        return {"phase": "prepared", "qdiscs": self.snapshot(), "seeds": self.seeds}

    def transition(self, *, enable):
        state = self.owned_state()
        if not state or state["phase"] != ("prepared" if enable else "enabled"):
            raise RuntimeError("weak-network switch differs from its owned phase")
        gates_before = self.gates()
        qdiscs_before = self.snapshot()
        before = time.monotonic_ns()
        batch([self.gate(direction, enable=enable) for direction in self.directions])
        after = time.monotonic_ns()
        phase = "enabled" if enable else "disabled"
        state["phase"] = phase
        self.save_state(state)
        return {
            "phase": phase,
            "startedGuestMonotonicNS": before,
            "finishedGuestMonotonicNS": after,
            "gatesBefore": gates_before,
            "gatesAfter": self.gates(),
            "qdiscsBefore": qdiscs_before,
            "qdiscs": self.snapshot(),
        }

    def cleanup(self):
        state = self.owned_state()
        if state is None:
            return {"phase": "absent", "restored": True}
        qdiscs = self.interface_qdiscs()
        if any(item["kind"] == "clsact" for item in qdiscs):
            execute("tc", "qdisc", "del", "dev", self.interface, "clsact")
        links = {info["ifname"] for info in read_json("ip", "-j", "link", "show")}
        for device in self.devices.values():
            if device in links:
                execute("ip", "link", "del", device)
        links = {info["ifname"] for info in read_json("ip", "-j", "link", "show")}
        if (
            any(device in links for device in self.devices.values())
            or self.interface_qdiscs() != state["baselineQdiscs"]
        ):
            raise RuntimeError("weak-network owned qdiscs or links did not restore")
        self.state.unlink()
        return {"phase": "cleaned", "restored": True}


def main(argv):
    if (
        sys.platform != "linux"
        or os.environ.get("BENCHMARK_ISOLATED") != "1"
        or os.geteuid() != 0
    ):
        raise RuntimeError("weak-network shaping requires an owned Linux guest")
    if (
        len(argv) != 2
        or argv[0] not in ("prepare", "enable", "disable", "cleanup")
        or len(argv[1]) > 8192
    ):
        raise ValueError("expected a bounded weak-network operation and configuration")
    action, raw = argv
    shaper = Netem(configuration(json.loads(raw)))
    with Path("/run/vole-weak-netem.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "prepare":
            result = shaper.prepare()
        elif action == "cleanup":
            result = shaper.cleanup()
        else:
            result = shaper.transition(enable=action == "enable")
    fixture_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    print(
        json.dumps(
            {"owner": shaper.identity, "fixtureSHA256": fixture_digest, **result},
            separators=(",", ":"),
        )
    )


if __name__ == "__main__":
    main(sys.argv[1:])
