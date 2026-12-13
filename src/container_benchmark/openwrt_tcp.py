"""Paired TCP option observations on the OpenWrt WAN and its owned listener."""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import tcp_options
from .inputs import save
from .mac_full_plan import ACTIVE_SECONDS, OPENWRT_PACKET_PATH

# Both clients and peer supervisors see this single-use window mount.
TRIGGER = Path("/run/benchmark/linux-client/openwrt-tcp.json")
OPTIONS = {
    tcp_options.MPTCP_PROFILE: "mptcp",
    tcp_options.BRUTAL_PROFILE: "brutal",
}


def option_for(path, profile):
    return OPTIONS.get(profile) if path == OPENWRT_PACKET_PATH else None


def _start(stack, pid, node, request):
    # Missing proof is an independent acceptance failure. Keep the original
    # workload and owner shutdown intact for attribution.
    observed = stack.enter_context(
        tcp_options.SocketEvidence(
            pid, node, expected_kind=request["option"], delay=0.05, required=False
        )
    )
    return {**request, "pid": pid, "sample": observed.record}


def start_client(stack, manifest, core_input, report, barrier=None):
    option = option_for(manifest["path"], manifest["profileID"])
    if not option:
        return
    (node,) = core_input["config"]["proxies"]
    if (
        tcp_options.kind(node) != option
        or manifest["serverBackend"] != "apple-container"
    ):
        raise ValueError("OpenWrt TCP profile differs from its staged node or peer")
    if barrier is not None:
        # The generator is a separate process. Leave its schedule untouched
        # and sample business sockets only after preparation has finished.
        active = barrier["record"]
        remaining = (
            active["activeStartUnixNS"] + active["uncertaintyNS"] - time.time_ns()
        ) / 1e9
        if abs(remaining) >= ACTIVE_SECONDS:
            return
        time.sleep(max(0.0, remaining))
    request = {
        "runID": manifest["runID"],
        "windowID": manifest["windowID"],
        "option": option,
        "client": manifest["dnsCarrier"]["sourceIPv4"],
        "port": node["port"],
    }
    save(TRIGGER, request)
    pid = report["execution"]["coreProcess"]["pid"]
    report["tcpOptions"] = _start(stack, pid, node, request)


def start_peer(stack, definition, process):
    """Only the listener supervisor selects the child PID and port."""
    if not TRIGGER.is_file():
        return False
    if TRIGGER.is_symlink() or TRIGGER.stat().st_size > 1024:
        raise ValueError("unexpected TCP observation request")
    request = json.loads(TRIGGER.read_text())
    (port,) = definition["ready_ports"]
    if request["option"] != definition["tcp_option"] or request["port"] != port:
        raise ValueError("TCP observation requested a different listener")
    node = {"server": request["client"], "port": port, "accepted": True}
    process["tcpOptions"] = _start(stack, process["pid"], node, request)
    return True


def collect(manifest, record):
    peer = record["peer"]
    cleanup = peer.get("environment", {}).get("server_cleanup") or {}
    listeners = [
        p["tcpOptions"] for p in cleanup.get("processes", []) if "tcpOptions" in p
    ]
    return {
        "runID": manifest["runID"],
        "windowID": manifest["windowID"],
        "client": manifest["dnsCarrier"]["sourceIPv4"],
        "server": peer.get("peerIPv4"),
        "ports": record["preparation"]["proxyPorts"]["actualCandidates"],
        "outgoing": record["linuxGuest"].get("tcpOptions"),
        "incoming": listeners[0] if len(listeners) == 1 else None,
    }


def verified(proof, option):
    """Recheck both readbacks and the reversed four-tuple, including v4-mapped v6."""
    if (
        not isinstance(proof, dict)
        or not proof.get("outgoing")
        or not proof.get("incoming")
    ):
        return None
    try:
        (port,) = proof["ports"]
        sources = []
        for direction in ("outgoing", "incoming"):
            receipt = proof[direction]
            sample = receipt["sample"]
            if (
                receipt["option"] != option
                or receipt["port"] != port
                or any(
                    receipt[key] != proof[key]
                    for key in ("runID", "windowID", "client")
                )
                or sample["status"] != "PASS"
                or not sample["sockets"]
            ):
                return False
            ports = set()
            for row in sample["sockets"]:
                src, dst = row["local"], row["remote"]
                if direction == "incoming":
                    src, dst = dst, src
                if (
                    not tcp_options.accepted(row, option)
                    or (
                        option == "mptcp"
                        and (row["tcp_is_mptcp"] != 1 or row["fallback"] is not False)
                    )
                    or str(tcp_options.matching_ip(src[0])) != proof["client"]
                    or str(tcp_options.matching_ip(dst[0])) != proof["server"]
                    or dst[1] != port
                ):
                    return False
                ports.add(src[1])
            sources.append(ports)
        return bool(sources[0] & sources[1])
    except (TypeError, KeyError, ValueError, IndexError, AttributeError):
        return False
