"""Run one controlled, low-rate Windows DIRECT handover against an owned Ubuntu VM."""

import argparse
import ipaddress
import json
import platform
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from . import windows_egress as e
from .device_window import core_source
from .egress_backend import PROFILE, AnchorUnavailable, backend, preflight
from .egress_continuity import monitor
from .egress_network import PREFIX, TARGET, direct_checks, network
from .egress_observer import observer
from .egress_timing import describe_handover
from .inputs import sha256, source_identity

OUTAGES = ("wifi-disconnect", "wifi-disable", "rapid-1", "rapid-3")
SCENARIOS = ("priority", *OUTAGES, "ethernet-start")


def steps(scenario, anchor):
    """First action prepares the desired transport *before* the only VPN start."""
    if scenario == "priority":
        return ["prefer-a"] + ["prefer-b", "prefer-a"] * 3
    if scenario == "ethernet-start":
        return ["disconnect", "reconnect"]
    sequence = ["prefer-a"] if anchor == "a" else []
    sequence.append("prefer-b")
    if scenario.startswith("rapid-"):
        return [*sequence, scenario]
    return [*sequence, scenario.removeprefix("wifi-"), "reconnect"]


def plan():
    return [
        {
            "backend": name,
            "scenario": scenario,
            "anchor": anchor,
            "actions": steps(scenario, anchor),
            "status": "NOT RUN",
        }
        for name in ("wintun", "uwp")
        for scenario in SCENARIOS
        for anchor in (("a", "b") if name == "uwp" and scenario in OUTAGES else (None,))
    ]


def _switch(control, action, *, await_wifi=False):
    if action.startswith("rapid-"):
        seconds = int(action[-1])
        response = control("rapid", seconds=seconds)
        events = response["events"]
        if [row["event"] for row in events] != [
            "disconnect-request",
            "offline",
            "reconnect-request",
            "online",
        ]:
            raise ValueError("missing rapid disconnect or reconnect evidence")
        times = [row["atMs"] for row in events]
        if times != sorted(times) or times[2] - times[1] < seconds * 1000:
            raise ValueError("invalid rapid switch timing")
        return "prefer-b"
    if await_wifi:
        control(action, awaitWifiTransport=True)
    else:
        control(action)
    if action in ("disconnect", "disable"):
        return "a-only"
    return "prefer-b" if action == "reconnect" else action


def _validate_links(args, snap):
    online = {c["index"] for c in snap["uplinks"] if e._eligible(c)}
    if args.uplink_a not in online:
        raise ValueError("Ethernet must remain available")
    if args.scenario == "priority" and args.uplink_b not in online:
        raise ValueError("priority reversal requires two live paths")
    return snap


def measure(args, report):
    sequence = steps(args.scenario, args.anchor)
    report["pending"] = "check backend"
    preflight(args)
    report["pending"] = "network setup"
    with network(args, report) as control, observer(args) as snapshot:

        def observe(options, timeout):
            return _validate_links(options, snapshot(options, timeout))

        report["pending"] = "pre-VPN connectivity"
        direct_checks(args, report, snapshot)
        report["pending"] = sequence[0]
        manual = getattr(args, "manual_cable", False)
        first = _switch(
            control, sequence[0], await_wifi=args.anchor == "b" and not manual
        )
        if manual:
            report["pending"] = "cable-out"
            control("cable-out")
            report["pending"] = "b-only"
        with (
            backend(args, report) as vpn,
            ExitStack() as streams,
            monitor(args, report) as timing,
        ):
            if manual:
                # Establish the actual wake transport before requesting Ethernet.
                # Keep these startup probes separate from outage acceptance.
                startup, _ = e._phase(args, "b-only", {}, streams, None, snapshot)
                report["wifiStartup"] = startup
                startup["status"] = "FAIL"
                vpn.verify(startup)
                startup["status"] = "PASS"
                report["pending"] = "cable-in"
                control("cable-in")
            held = None
            for pos, action in enumerate(sequence):
                report["pending"] = action
                if pos:
                    timing.mark(action)
                    phase = _switch(control, action)
                else:
                    phase = first
                lost = bool(pos) and (phase == "a-only" or action.startswith("rapid-"))
                # The lab validates the original GUID and address on every sample.
                # Re-enumeration may change the Wi-Fi index between phases.
                sample = {"action": action, "attempts": []}
                report.setdefault("sampling", []).append(sample)
                result, held = e._phase(
                    args,
                    phase,
                    {},
                    streams,
                    held,
                    observe,
                    roll=True,
                    lost=lost,
                    trace=sample["attempts"],
                )
                result["action"] = action
                try:
                    vpn.verify(result, lost_wifi=lost)
                except Exception as exc:
                    result["status"] = (
                        "NOT RUN" if isinstance(exc, AnchorUnavailable) else "FAIL"
                    )
                    report["phases"].append(result)
                    raise
                sample["verifiedNs"] = time.time_ns()
                report["phases"].append(result)
                timing.confirm(result["network"])
                print(json.dumps({"completed": action}), flush=True)
            report["pending"] = "cleanup"
    if not report["networkRestored"]:
        raise ValueError("missing network rollback receipt")
    if args.scenario in ("wifi-disconnect", "wifi-disable"):
        report["automaticRecovery"] = "PASS"
    if args.scenario in OUTAGES and "continuity" in report:
        report["handover"] = describe_handover(report)
    report.pop("pending")
    report["status"] = "PASS"


def _parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--list", action="store_true", help="offline scenarios only")
    parser.add_argument("--backend", choices=("wintun", "uwp"))
    parser.add_argument("--source", type=core_source)
    parser.add_argument(
        "--core-exe", type=Path, help="CLI or installed signed Session Host"
    )
    parser.add_argument("--ethernet", dest="uplink_a", type=int)
    parser.add_argument("--wifi", dest="uplink_b", type=int)
    parser.add_argument("--wifi-profile", help="currently connected saved WLAN profile")
    parser.add_argument(
        "--manual-cable",
        action="store_true",
        help="prompt for unplug and replug to start UWP on Wi-Fi only (--anchor b)",
    )
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument(
        "--anchor", choices=("a", "b"), help="expected UWP wake transport"
    )
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--via", type=e._target, help="bridged Ubuntu LAN IPv4 address")
    route.add_argument("--default-gateway", action="store_true", help="no added routes")
    parser.add_argument("--output", type=Path, help="new private JSON report")
    parser.add_argument("--phase-timeout", type=int, default=60)
    args = parser.parse_args(argv)
    if args.list:
        return args
    if not all((args.source, args.core_exe, args.backend, args.scenario, args.output)):
        parser.error("supply --source, --core-exe, --backend, --scenario and --output")
    if not args.wifi_profile or not args.wifi_profile.strip():
        parser.error("supply --wifi-profile for the active saved network")
    if (
        not args.uplink_a
        or not args.uplink_b
        or not (
            args.uplink_a != args.uplink_b and min(args.uplink_a, args.uplink_b) > 0
        )
    ):
        parser.error("supply distinct positive --ethernet and --wifi indices")
    if not 1 <= args.phase_timeout <= 120:
        parser.error("phase timeout must be between 1 and 120 seconds")
    if not args.default_gateway and (
        not args.via
        or ":" in args.via
        or ipaddress.ip_address(args.via) in ipaddress.ip_network(PREFIX)
    ):
        parser.error("select --via with a distinct LAN IPv4 or --default-gateway")
    uwp = args.backend == "uwp"
    if bool(args.anchor) != (uwp and args.scenario in OUTAGES):
        parser.error("use --anchor a|b only and always for UWP Wi-Fi outages")
    if args.manual_cable and args.anchor != "b":
        parser.error("--manual-cable requires a UWP outage with --anchor b")
    if not args.core_exe.is_file():
        parser.error("supply an existing Core executable")
    args.core_exe = args.core_exe.resolve(strict=True)
    if uwp and args.core_exe.name.lower() != "vole-windows-session-host.exe":
        parser.error("expected the signed Binding Probe Session Host")
    args.profile_name = PROFILE if uwp else None
    args.tun_ip = "198.18.0.2" if uwp else "198.18.0.1"
    args.target, args.topology = TARGET, "physical"
    args.fixed, args.bypass, args.nat_ip = False, None, None
    return args


def main(argv=None):
    args = _parse(argv)
    if args.list:
        print(json.dumps({"status": "NOT RUN", "scenarios": plan()}, indent=2))
        return 0
    if sys.platform != "win32":
        raise SystemExit("requires a native Windows administrator console")
    source = source_identity(args.source)
    report = {
        "schemaVersion": 1,
        "backend": args.backend,
        "scenario": args.scenario,
        "expectedAnchor": args.anchor,
        "manualCable": args.manual_cable,
        "target": args.target,
        "tunAddress": args.tun_ip,
        "path": "dedicated prefix" if args.via else "default gateway",
        "via": args.via,
        "architecture": platform.machine(),
        "startedNs": time.time_ns(),
        "scope": "IPv4 DIRECT TCP, UDP and synthetic TXT replies only",
        "source": {k: source[k] for k in ("commit", "tree", "dirty")},
        "coreExeSHA256": sha256(args.core_exe),
        "status": "FAIL",
        "automaticRecovery": "NOT RUN",
        "gatewayForwarding": "NOT RUN",
        "dnsHijack": "NOT RUN",
        "phases": [],
    }
    with args.output.open("x", encoding="utf-8") as output:
        try:
            measure(args, report)
        except AnchorUnavailable as exc:
            report.update(status="NOT RUN", reason=str(exc))
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            report["error"] = type(exc).__name__
            if isinstance(exc, (ValueError, RuntimeError, TimeoutError)):
                report["reason"] = str(exc)
        finally:
            report["finishedNs"] = time.time_ns()
            json.dump(report, output, indent=2)
    print(json.dumps({"status": report["status"], "output": str(args.output)}))
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
