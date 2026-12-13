"""Observe a running DIRECT TUN through externally controlled uplink changes."""

import argparse
import ipaddress
import json
import os
import platform
import secrets
import socket
import struct
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

from .device_window import core_source
from .inputs import sha256, source_identity
from .paths import FIXTURE_ROOT

ECHO = 28091
DNS = 28092
OBSERVER = FIXTURE_ROOT / "windows_egress" / "observe.ps1"
SCENARIOS = {
    "single": ("current",),
    "priority": ("prefer-a", "prefer-b", "prefer-a"),
    "failover": ("prefer-a", "b-only", "prefer-a"),
    "recovery": ("prefer-a", "b-only", "offline", "a-only"),
}
PRIVATE = tuple(
    map(
        ipaddress.ip_network,
        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"),
    )
)


class Pending(Exception):
    """The expected path is not ready for this phase."""


def _target(value):
    address = ipaddress.ip_address(value)
    if "%" in value or not any(address in net for net in PRIVATE):
        raise argparse.ArgumentTypeError("use an owned RFC1918 or ULA address")
    return str(address)


def powershell_env(**values):
    # PowerShell 7 can export its own module directory ahead of Windows
    # PowerShell's. Let powershell.exe resolve its inbox security and CIM modules.
    return {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | values


def observation_query(args):
    return {
        "indices": [args.uplink_a, args.uplink_b],
        "topology": args.topology,
        "core": str(args.core_exe),
        "target": args.target,
        "tun": args.tun_ip,
        "family": "IPv6" if ":" in args.target else "IPv4",
        "bypass": args.bypass,
        "port": ECHO,
        "profile": args.profile_name,
        "managed": hasattr(args, "lab"),
        "via": getattr(args, "via", None),
    }


def _observe(args, remaining):
    query = observation_query(args)
    # Keep untrusted option values out of the script text.
    return json.loads(
        subprocess.check_output(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                OBSERVER.read_text(encoding="utf-8"),
            ],
            env=powershell_env(VOLE_EGRESS_OBSERVE=json.dumps(query)),
            stderr=subprocess.PIPE,
            timeout=min(remaining, 20),
            encoding="utf-8",
        )
    )


def _eligible(card):
    return card["online"] and card["addresses"] and card["defaults"]


def _uplink(args, phase, snap, identities):
    pair = (args.uplink_a, args.uplink_b)
    virtual = args.topology == "virtual"
    if virtual != snap["vmwareGuest"]:
        raise ValueError("select the topology matching the Windows host")
    cards = {nic["index"]: nic for nic in snap["uplinks"]}
    for index, kind in zip(pair, (6, 6 if virtual else 71), strict=True):
        if index not in cards:
            continue
        nic = cards[index]
        guid = uuid.UUID(nic["guid"])
        if (
            nic["kind"] != kind
            or not nic["external"]
            or not guid.int
            or identities.setdefault(index, guid) != guid
            or len(set(identities.values())) != len(identities)
        ):
            raise ValueError("uplink identity changed or invalid adapter or medium")
    live = {
        idx: min(path["metric"] for path in nic["defaults"])
        for idx, nic in cards.items()
        if _eligible(nic)
    }
    if set(live).difference(pair):
        raise ValueError("an unrelated default uplink is active")
    if phase == "offline":
        if (
            any(nic["online"] for nic in cards.values())
            or snap["tcp"]
            or (snap["capture"] and snap["capture"]["index"] not in snap["tunnel"])
        ):
            raise Pending("waiting for loss of both uplinks and old connections")
        return None
    if not live:
        raise Pending("no usable uplink default route")
    if any(
        ipaddress.ip_address(path["gateway"].split("%")[0]).is_unspecified
        for idx in live
        for path in cards[idx]["defaults"]
    ):
        raise ValueError("uplink requires an off-link route through a gateway")
    best = min(live, key=lambda i: (live[i], i))
    if phase.startswith("prefer-"):
        other = args.uplink_b if phase == "prefer-a" else args.uplink_a
        if len(live) != 2 or best == other or live[best] >= live[other]:
            raise Pending("waiting for both links and the requested priority")
    elif phase.endswith("-only"):
        selected = args.uplink_b if phase == "b-only" else args.uplink_a
        if set(live) != {selected} or any(
            idx != selected and nic["online"] for idx, nic in cards.items()
        ):
            raise Pending("waiting for the requested single uplink")
    if hasattr(args, "lab"):
        args.lab.validate(snap, cards, live, best)
    elif snap["conflicts"]:
        raise ValueError("target has a competing non-default route outside the TUN")
    return cards[args.uplink_a if args.fixed else best], cards, live


def _select(args, phase, snap, identities):
    if hasattr(args, "lab") and snap["unexpectedCapture"]:
        raise ValueError("unexpected VPN capture outside the lab prefixes")
    choice = _uplink(args, phase, snap, identities)
    if choice is None:
        return None
    nic, cards, live = choice
    route = snap["capture"]
    if (
        not route
        or route["source"] != args.tun_ip
        or route["index"] in cards
        or snap["tunnel"] != [route["index"]]
        or len(snap["owners"]) != 1
        or (args.backend == "uwp" and (not snap["vpn"] or not snap["package"]))
        or (args.backend == "wintun" and not snap["wintun"])
    ):
        raise Pending("waiting for a unique Core owner and active VPN capture")
    if hasattr(args, "lab"):
        # Capture can predate adapter enumeration in a startup snapshot.
        # Only interpret resolver evidence for a confirmed tunnel.
        if snap["dns"]:
            raise ValueError("unexpected VPN DNS assignment")
        if route["prefix"] != args.target + "/32":
            raise ValueError("expected narrow VPN capture without a system resolver")
    if args.bypass:
        bypass = snap["bypass"]
        if (
            not bypass
            or bypass["index"] not in live
            or bypass["source"] not in cards[bypass["index"]]["addresses"]
        ):
            raise Pending("exclusion has no confirmed physical route")
    return nic


def _query(kind, nonce):
    if kind != "dnsWire":
        return b"VE1 " + nonce + b"\n"
    return (
        bytes.fromhex(nonce[:4].decode("ascii"))
        + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
        + b"\x20"
        + nonce
        + b"\x06egress\x04test\x00\x00\x10\x00\x01"
    )


def _decode(kind, request, packet):
    if kind == "dnsWire":
        prefix = (
            request[:2]
            + struct.pack("!5H", 0x8500, 1, 1, 0, 0)
            + request[12:]
            + struct.pack("!HHHI", 0xC00C, 16, 1, 0)
        )
        identity = packet[len(prefix) + 3 :]
        if len(identity) > 60:
            raise ValueError("oversized synthetic TXT record")
        expected = (
            prefix + struct.pack("!HB", len(identity) + 1, len(identity)) + identity
        )
    else:
        identity = packet[len(request) : -1]
        expected = request[:-1] + b" " + identity + b"\n"
    if packet != expected:
        raise ValueError("malformed or stale response from synthetic origin")
    address, port = identity.decode("ascii").split(",")
    if not 0 < int(port) < 65536:
        raise ValueError("invalid origin source port")
    return {"ip": str(ipaddress.ip_address(address)), "port": int(port)}


def _exchange(stream, kind, source, deadline):
    ip, port = stream.getsockname()[:2]
    if ip != source:
        raise ValueError("unbound probe did not use the expected system route")
    nonce = secrets.token_hex(16).encode("ascii")
    request = _query(kind, nonce)
    stream.settimeout(min(3, _remaining(deadline)))
    request_ns = time.time_ns()
    stream.sendall(request)
    reply = bytearray()
    while len(reply) < 256:
        stream.settimeout(min(3, _remaining(deadline)))
        block = stream.recv(256 - len(reply))
        if not block:
            raise ConnectionError("premature end of probe response")
        reply.extend(block)
        if kind != "tcp" or reply.endswith(b"\n"):
            break
    return {
        "id": nonce.decode(),
        "client": {"ip": ip, "port": port},
        "peerSaw": _decode(kind, request, bytes(reply)),
        "requestTimeNs": request_ns,
        "responseTimeNs": time.time_ns(),
    }


def _open(stack, target, kind, source, deadline, guard=None):
    # No interface argument, explicit bind or system DNS lookup.
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    socktype = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    stream = stack.enter_context(socket.socket(family, socktype))
    stream.settimeout(min(_remaining(deadline), 3))
    if guard:
        guard()
    stream.connect((target, DNS if kind == "dnsWire" else ECHO))
    if guard:
        guard()
    return stream, _exchange(stream, kind, source, deadline)


def _attribute(args, nic, before, after, samples):
    if (
        before["owners"] != after["owners"]
        or before["capture"] != after["capture"]
        or before["package"] != after["package"]
    ):
        raise Pending("session changed in the middle of the sample")
    pid = after["owners"][0]["pid"]
    for kind in ("tcp", "udp", "dnsWire"):
        key = "tcp" if kind == "tcp" else "udp"
        peer = samples[kind]["peerSaw"]
        candidates = [
            endpoint
            for endpoint in after[key]
            if endpoint not in before[key]
            and endpoint["pid"] == pid
            and endpoint["port"] == peer["port"]
        ]
        if len(candidates) != 1:
            raise Pending("missing unique fresh Core socket matching origin port")
        endpoint = candidates[0]
        owners = [
            card["index"]
            for card in after["uplinks"]
            if endpoint["ip"] in card["addresses"]
        ]
        if owners != [nic["index"]] or endpoint["ip"] not in nic["addresses"]:
            raise Pending("new Core socket did not use the expected uplink")
        if peer["ip"] != (args.nat_ip or endpoint["ip"]):
            raise ValueError("unexpected peer-observed source")
        samples[kind]["coreSocket"] = endpoint
    if samples["udp"]["coreSocket"] == samples["dnsWire"]["coreSocket"]:
        raise ValueError("expected independent UDP and DNS source associations")
    if args.bypass:
        bypass = samples["bypass"]
        expected = bypass["client"] | {"ip": args.nat_ip or bypass["client"]["ip"]}
        if bypass["peerSaw"] != expected or before["bypass"] != after["bypass"]:
            raise ValueError("physical bypass receipt mismatch")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("stage deadline elapsed")
    return remaining


def _verify(
    args, phase, before, nic, identities, deadline, stack, held, observe, retire
):
    def guard():
        if hasattr(args, "lab"):
            args.lab.require_capture(before["capture"]["index"])

    stream, tcp = _open(stack, args.target, "tcp", args.tun_ip, deadline, guard)
    samples = {"tcp": tcp}
    with ExitStack() as probes:
        for kind in ("udp", "dnsWire"):
            _, samples[kind] = _open(
                probes, args.target, kind, args.tun_ip, deadline, guard
            )
        if args.bypass:
            _, samples["bypass"] = _open(
                probes, args.bypass, "tcp", before["bypass"]["source"], deadline
            )
        after = observe(args, _remaining(deadline))
    if _select(args, phase, after, identities) != nic:
        raise Pending("selected uplink changed during the sample")
    _attribute(args, nic, before, after, samples)
    if held:
        old, session, receipt = held
        if retire:
            if receipt["coreSocket"] in after["tcp"]:
                raise Pending("old uplink still owns an established Core socket")
            samples["retired"] = receipt["coreSocket"]
        elif after["owners"] == session:
            guard()
            samples["draining"] = _exchange(old, "tcp", args.tun_ip, deadline)
            if samples["draining"]["peerSaw"] != receipt["peerSaw"]:
                raise ValueError("live stream unexpectedly migrated")
            if receipt["coreSocket"] not in after["tcp"]:
                raise ValueError("original connection was not observed on its old leg")
        else:
            samples["draining"] = {"status": "SESSION_REPLACED"}
    return after, samples, (stream, after["owners"], tcp)


def _phase(
    args,
    phase,
    identities,
    session,
    held,
    observe,
    *,
    roll=False,
    lost=False,
    trace=None,
):
    print(json.dumps({"waitingFor": phase}), flush=True)
    start = time.monotonic()
    deadline = start + args.phase_timeout
    waiting = "no observation"
    attempts = 0
    observed = None
    while time.monotonic() < deadline:
        if trace is not None:
            attempt = {"startedNs": time.time_ns()}
            trace.append(attempt)
        try:
            before = observe(args, _remaining(deadline))
            if trace is not None:
                attempt["snapshotNs"] = time.time_ns()
            nic = _select(args, phase, before, identities)
            if observed is None:
                observed = time.monotonic()
            after, samples, new = before, {}, None
            with ExitStack() as stack:
                if nic:
                    attempts += 1
                    after, samples, new = _verify(
                        args,
                        phase,
                        before,
                        nic,
                        identities,
                        deadline,
                        stack,
                        held,
                        observe,
                        lost or phase == "b-only",
                    )
                    if roll:
                        # Preserve the immediately preceding path in both directions.
                        # Keep its client open until the Core has retired a lost leg.
                        session.callback(stack.pop_all().close)
                        if held:
                            held[0].close()
                        held = new
                    elif phase == "b-only" and held:
                        held = None
                    elif not held and phase == "prefer-a" and args.scenario != "single":
                        session.callback(stack.pop_all().close)
                        held = new
            elapsed = time.monotonic() - start
            if trace is not None:
                attempt["attributedNs"] = time.time_ns()
            return {
                "phase": phase,
                "status": "PASS",
                "sinceWaitMs": round(elapsed * 1000),
                "sinceObservedMs": round((time.monotonic() - observed) * 1000),
                "attemptedSamples": attempts,
                "selected": nic and nic["index"],
                "flows": samples,
                "network": {k: v for k, v in after.items() if k not in ("tcp", "udp")},
            }, held
        except (Pending, OSError) as error:
            waiting = str(error)
            if trace is not None:
                attempt["retryNs"] = time.time_ns()
                attempt["retry"] = (
                    waiting if isinstance(error, Pending) else type(error).__name__
                )
            time.sleep(max(0, min(0.5, deadline - time.monotonic())))
    raise TimeoutError(waiting)


def measure(args, report, *, observe=_observe):
    identities = {}
    held = None

    def observe_live(options, deadline):
        data = observe(options, deadline)
        if report["phases"]:
            online = {n["index"] for n in data["uplinks"] if n["online"]}
            if args.scenario == "priority" and not online.issuperset(
                (args.uplink_a, args.uplink_b)
            ):
                raise ValueError("priority reversal requires both links to stay up")
            if args.scenario == "failover" and args.uplink_b not in online:
                raise ValueError("single-link failover requires B to stay up")
        return data

    with ExitStack() as session:
        for phase in SCENARIOS[args.scenario]:
            report["pending"] = phase
            result, held = _phase(args, phase, identities, session, held, observe_live)
            if (
                args.backend == "wintun"
                and report["phases"]
                and result["network"]["owners"]
                != report["phases"][0]["network"]["owners"]
            ):
                raise ValueError("Wintun Core process did not remain active")
            if (
                args.backend == "uwp"
                and phase != "offline"
                and report["phases"]
                and result["network"]["package"]
                != report["phases"][0]["network"]["package"]
            ):
                raise ValueError("UWP package identity changed")
            report["phases"].append(result)
            print(json.dumps({"completed": phase}), flush=True)
    report.pop("pending")
    report["status"] = "PASS"


def _parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--backend", choices=("wintun", "uwp"))
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--source", type=core_source)
    parser.add_argument("--target", type=_target)
    parser.add_argument("--bypass", type=_target)
    parser.add_argument("--nat-ip", type=ipaddress.ip_address)
    parser.add_argument("--tun-ip", type=ipaddress.ip_address)
    parser.add_argument("--core-exe", type=Path)
    parser.add_argument(
        "--topology", choices=("physical", "virtual"), default="physical"
    )
    parser.add_argument("--uplink-a", "--ethernet", type=int)
    parser.add_argument("--uplink-b", "--wifi", type=int)
    parser.add_argument("--profile-name")
    parser.add_argument("--fixed", action="store_true")
    parser.add_argument("--phase-timeout", type=int, default=60)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.list:
        return args
    required = (
        "backend",
        "scenario",
        "source",
        "target",
        "tun_ip",
        "core_exe",
        "uplink_a",
        "uplink_b",
        "output",
    )
    for field in required:
        if not getattr(args, field):
            parser.error("supply --" + field.replace("_", "-"))
    if (args.backend == "uwp") != bool(args.profile_name):
        parser.error("--profile-name is required only for UWP")
    if args.fixed and args.scenario != "priority":
        parser.error("--fixed is a priority control pinned to uplink A")
    if not 1 <= args.phase_timeout <= 600:
        parser.error("phase timeout must be between 1 and 600 seconds")
    if args.uplink_a == args.uplink_b or min(args.uplink_a, args.uplink_b) <= 0:
        parser.error("specify distinct uplink interface indices")
    addresses = [args.target, args.tun_ip, args.bypass, args.nat_ip]
    ips = [ipaddress.ip_address(ip) for ip in addresses if ip]
    if len(set(ips)) != len(ips) or len({ip.version for ip in ips}) != 1:
        parser.error("specify distinct addresses in one family")
    args.tun_ip = str(args.tun_ip)
    args.nat_ip = str(args.nat_ip) if args.nat_ip else None
    args.core_exe = args.core_exe.resolve(strict=True)
    if args.backend == "uwp" and args.core_exe.name.lower() != (
        "vole-windows-session-host.exe"
    ):
        parser.error("supply the installed UWP session host executable")
    return args


def main(argv=None):
    args = _parse(argv)
    if args.list:
        print(
            json.dumps(
                {
                    "scenarios": SCENARIOS,
                    "topologies": {
                        "physical": "Ethernet and Wi-Fi",
                        "virtual": "VMware guest, two Ethernet NICs",
                    },
                    "status": "NOT RUN",
                },
                indent=2,
            )
        )
        return 0
    if sys.platform != "win32":
        raise SystemExit("the live observer requires native Windows")
    source = source_identity(args.source)
    report = {
        "schemaVersion": 1,
        "backend": args.backend,
        "scenario": args.scenario,
        "architecture": platform.machine(),
        "startedNs": time.time_ns(),
        "target": args.target,
        "bypass": args.bypass,
        "tunAddress": args.tun_ip,
        "natAddress": args.nat_ip,
        "fixed": args.fixed,
        "scope": "DIRECT path and replies, synthetic DNS wire only",
        "topology": args.topology,
        "uplinkA": args.uplink_a,
        "uplinkB": args.uplink_b,
        "phaseTimeoutSeconds": args.phase_timeout,
        "coreExeSHA256": sha256(args.core_exe),
        "source": {k: source[k] for k in ("commit", "tree", "dirty")},
        "status": "NOT RUN",
        "automaticRecovery": "NOT RUN",
        "dnsHijack": "NOT RUN",
        "phases": [],
    }
    with args.output.open("x", encoding="utf-8") as output:
        try:
            measure(args, report)
        except (TimeoutError, ValueError, OSError, subprocess.SubprocessError) as error:
            report["status"] = "FAIL"
            report["error"] = type(error).__name__
            if isinstance(error, (ValueError, TimeoutError)):
                report["reason"] = str(error)
        finally:
            report["finishedNs"] = time.time_ns()
            json.dump(report, output, indent=2)
    print(json.dumps({"status": report["status"], "output": str(args.output)}))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
