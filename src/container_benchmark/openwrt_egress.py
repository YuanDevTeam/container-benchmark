"""One live OpenWrt CLI, isolated dual WANs, and a bounded Ubuntu echo origin."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import select
import shutil
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import NamedTuple

from .inputs import save, sha256
from .linux_lan import (
    CLIENT,
    FAKE_IP_RANGE,
    LAN,
    NS,
    TUN,
    RouterLAN,
    _ip,
    _read,
    tun_config,
)
from .mac_full_linux_reference import (
    CONTROLLER,
    _controller_connections,
    _group_empty,
    _private_address,
)
from .mac_full_plan import OPENWRT_PACKET_PATH
from .native_process import NativeProcess
from .tcp_options import observe_socket

ROOT = Path("/run/benchmark")
TARGET, PORT = "203.0.113.49", 24003
A, B = "ow-wan-a", "ow-wan-b"
GW = {A: "172.31.250.1", B: "172.31.251.1"}
SRC = {A: "172.31.250.2", B: "172.31.251.2"}
RENEWED = "172.31.251.3"
PHASES = (
    ("prefer-a", A, SRC[A]),
    ("prefer-b", B, SRC[B]),
    ("unrelated", B, SRC[B]),
    ("renumber-b", B, RENEWED),
    ("no-default", None, None),
    ("recover-a", A, SRC[A]),
)


REUSE = {"prefer-b": (A,), "unrelated": (A, B)}
REVOKE = {"renumber-b": B, "no-default": A}


class Flow(NamedTuple):
    client: socket.socket
    upstream: socket.socket
    lane: str
    peer: tuple[str, int]


def _read_exact(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError("incomplete egress origin exchange")
        data.extend(chunk)
    return bytes(data)


def _origin(address, router):
    # The guest WAN receivers forward the accepted source and the LAN nonce
    # over a separate, connected eth0 link. Never infer the pre-NAT source
    # from the Ubuntu-side TCP peer.
    with socket.create_server((_private_address(address), PORT)) as server:
        (ROOT / "origin.ready").touch(exist_ok=False)
        server.settimeout(20)
        (stream, peer) = server.accept()
        with stream:
            if peer[0] != _private_address(router):
                raise ValueError("unexpected router peer")
            stream.settimeout(25)
            observed = []
            for phase, _, expected in PHASES:
                if not expected:
                    continue
                for address in [expected, *(SRC[old] for old in REUSE.get(phase, ()))]:
                    message = _read_exact(stream, 20)
                    actual = socket.inet_ntoa(message[:4])
                    if actual != address:
                        raise ValueError(f"unexpected {phase} WAN source {actual}")
                    observed.append([phase, actual])
                    stream.sendall(hashlib.sha256(message).digest())
            save(ROOT / "origin.json", {"router": peer[0], "observed": observed})


@contextmanager
def _namespace(name):
    # setns is per calling thread. Sockets keep their network namespace
    # after returning. The CLI and process observer stay in the router.
    with (
        open("/proc/thread-self/ns/net", "rb") as original,
        open("/run/netns/" + name, "rb") as target,
    ):
        os.setns(target.fileno())
        try:
            yield
        finally:
            os.setns(original.fileno())


def _default(lane, metric):
    _ip("route", "add", "default", "via", GW[lane], "dev", lane, "metric", str(metric))


def _wans(stack, origin):
    routes = _ip("-4", "route", "show", "default").splitlines()
    if (
        len(routes) != 1
        or "dev eth0" not in routes[0]
        or "dev eth0" not in _ip("route", "get", origin)
    ):
        raise ValueError("expected one disposable guest WAN and on-link origin")
    _ip("route", "del", "default", "dev", "eth0")
    stack.callback(_ip, "route", "add", *routes[0].split())
    listeners = {}
    for lane, gateway in GW.items():
        _ip("netns", "add", lane)
        stack.callback(_ip, "netns", "del", lane)
        _ip("link", "add", lane, "type", "veth", "peer", "name", "gw", "netns", lane)
        stack.callback(_ip, "link", "del", lane)
        _ip("addr", "add", SRC[lane] + "/29", "dev", lane)
        _ip("link", "set", lane, "up", "txqueuelen", "4096")
        _ip("-n", lane, "addr", "add", gateway + "/29", "dev", "gw")
        _ip("-n", lane, "link", "set", "gw", "up")
        _ip("-n", lane, "link", "set", "lo", "up")
        _ip("-n", lane, "addr", "add", TARGET + "/32", "dev", "lo")
        with _namespace(lane):
            listener = stack.enter_context(socket.create_server((TARGET, PORT)))
        listeners[listener] = lane
    _default(A, 100)
    _default(B, 200)
    return listeners


def _transition(phase):
    if phase == "prefer-b":
        _default(B, 50)
        _ip("route", "del", "default", "dev", B, "metric", "200")
    elif phase == "unrelated":
        _ip("route", "add", "203.0.113.233/32", "via", GW[A], "dev", A)
    elif phase == "renumber-b":
        _ip("addr", "del", SRC[B] + "/29", "dev", B)
        _ip("addr", "add", RENEWED + "/29", "dev", B)
        # Removing the only primary address can also remove gateway routes.
        _ip("route", "replace", "default", "via", GW[B], "dev", B, "metric", "50")
    elif phase == "no-default":
        for lane in (A, B):
            _ip("route", "del", "default", "dev", lane)
        # Losing the default must also revoke remote flows when the link
        # and source address are still up.
    elif phase == "recover-a":
        _default(A, 100)


def _socket_proof(rows, lane, peer):
    matches = [
        r
        for r in rows
        if r["local"] == list(peer)
        and r["remote"] == [TARGET, PORT]
        and r["boundDevice"] == lane
        and r["mark"] != 0
    ]
    if len(matches) != 1:
        raise ValueError("WAN connection does not match a bound Core socket")
    return matches[0]


def _sockets(pid):
    return observe_socket(
        pid, dict(server=TARGET, port=PORT, observeEgress=True), "tcp"
    )["sockets"]


def _reply(pid, origin, flow, nonce):
    client, upstream, lane, peer = flow
    if _read_exact(upstream, 16) != nonce:
        raise ValueError("unexpected LAN challenge")
    proof = _socket_proof(_sockets(pid), lane, peer)
    msg = socket.inet_aton(peer[0]) + nonce
    origin.sendall(msg)
    upstream.sendall(_read_exact(origin, 32))
    if _read_exact(client, 32) != hashlib.sha256(msg).digest():
        raise ValueError("origin reply did not return through TUN")
    return {
        "wan": lane,
        "accepted": list(peer),
        "socket": proof,
        "replyNS": time.monotonic_ns(),
    }


def _fresh(stack, pid, listeners, origin, lane, source):
    with _namespace(NS):
        client = stack.enter_context(socket.socket())
    client.settimeout(3)
    client.bind((CLIENT, 0))
    nonce = secrets.token_bytes(16)
    offline_result = "eof"
    try:
        client.connect((TARGET, PORT))
        client.sendall(nonce)
        if not lane and client.recv(1):
            raise ValueError("unexpected data while offline")
    except (ConnectionError, TimeoutError) as exc:
        if lane:
            raise
        offline_result = type(exc).__name__
    available, _, _ = select.select(list(listeners), [], [], 3 if lane else 0.2)
    if not lane:
        if available:
            raise ValueError("Core connected despite missing WAN routes")
        return None, {"offline": True, "clientResult": offline_result}
    if len(available) != 1 or listeners[available[0]] != lane:
        selected = [listeners[sock] for sock in available]
        raise ValueError(f"expected new connection on {lane}, observed {selected}")
    upstream, peer = available[0].accept()
    stack.enter_context(upstream)
    upstream.settimeout(3)
    if peer[0] != source:
        raise ValueError(f"unexpected {lane} source {peer[0]}")
    flow = Flow(client, upstream, lane, peer)
    return flow, _reply(pid, origin, flow, nonce)


def _closed(pid, flow):
    peer = list(flow.peer)
    try:
        if flow.client.recv(1):
            raise ValueError("invalidated LAN flow received unexpected data")
    except ConnectionResetError:
        pass
    # The old upstream cannot deliver FIN over a lost link. Check the CLI's
    # actual descriptors instead of requiring the WAN socket to receive FIN.
    if any(row["local"] == peer for row in _sockets(pid)):
        raise ValueError("invalidated upstream still owned by the Core")
    return {"wan": flow.lane, "peer": peer, "closedNS": time.monotonic_ns()}


def _run(stack, core, listeners, origin):
    results = []
    active = {}
    pid = core.child.pid
    for phase, lane, address in PHASES:
        row = {"phase": phase, "eventNS": time.monotonic_ns()}
        _transition(phase)
        row["appliedNS"] = time.monotonic_ns()
        # Give the asynchronous monitor one settling interval. Record the
        # first fresh connection; never retry a stale selection.
        time.sleep(0.25)
        defaults = _ip("-4", "route", "show", "default").splitlines()
        route = _ip("route", "get", TARGET, "from", CLIENT, "iif", LAN).splitlines()[0]
        if (
            bool(defaults) != bool(lane)
            or (lane and f"dev {lane}" not in defaults[0])
            or f"dev {TUN} " not in route + " "
        ):
            raise ValueError("unexpected WAN or LAN route")
        row.update(defaults=defaults, route=route)
        if phase in REVOKE:
            row["revoked"] = _closed(pid, active.pop(REVOKE[phase]))
        tx = _read("statistics/tx_packets")
        row["dialNS"] = time.monotonic_ns()
        with ExitStack() as fresh:
            flow, row["fresh"] = _fresh(fresh, pid, listeners, origin, lane, address)
            if phase in ("prefer-a", "prefer-b"):
                active[lane] = flow
                stack.enter_context(fresh.pop_all())
        row["tunTx"] = _read("statistics/tx_packets") - tx
        if row["tunTx"] <= 0:
            raise ValueError("test TCP flow did not reach the real TUN")
        for old in REUSE.get(phase, ()):
            nonce = secrets.token_bytes(16)
            active[old].client.sendall(nonce)
            row.setdefault("draining", []).append(
                _reply(pid, origin, active[old], nonce)
            )
        _controller_connections()
        results.append(row)
        save(ROOT / "phases.json", results)
    return results


def _router(address, digest):
    from .linux_compound_guest import _controller_ready, _process_image

    if not hasattr(os, "setns"):
        raise RuntimeError("OpenWrt guest requires the Ubuntu Python setns helper")
    binary = ROOT / "vole"
    if sha256(binary) != digest:
        raise ValueError("OpenWrt CLI digest changed")
    config = {
        "ipv6": False,
        "tun": tun_config("direct"),
        "rules": ["MATCH,DIRECT"],
        "external-controller": CONTROLLER,
        "dns": {"enable": False, "fake-ip-range": FAKE_IP_RANGE},
    }
    save(ROOT / "config.json", config)
    data = ROOT / "data"
    data.mkdir()
    args = [str(binary), "-d", str(data), "-f", str(ROOT / "config.json")]
    with RouterLAN(OPENWRT_PACKET_PATH, []) as lan, ExitStack() as stack:
        listeners = _wans(stack, _private_address(address))
        deadline = time.monotonic() + 8
        while not (ROOT / "origin.ready").is_file():
            if time.monotonic() > deadline:
                raise TimeoutError("Ubuntu origin did not become ready")
            time.sleep(0.05)
        origin = stack.enter_context(
            socket.create_connection((address, PORT), timeout=4)
        )
        core = NativeProcess(args, ROOT / "process")
        try:
            _controller_ready(core, _controller_connections)
            process = _process_image(core.child.pid, binary.stat())
            if not process:
                raise RuntimeError("unexpected Core image")
            lan.ready(core.child.pid)
            with ExitStack() as sessions:
                rows = _run(sessions, core, listeners, origin)
            lan.seal()
        finally:
            status = core.close()
        if (
            status["status"] != "PASS"
            or status["exit_code"] != 0
            or not status["sigint_requested"]
            or not _group_empty(core.child.pid)
        ):
            raise RuntimeError("CLI did not exit normally")
    if (
        not lan.final["traffic_seen"]
        or not lan.final["cleanup"]
        or _ip("netns", "list")
        or any(Path("/sys/class/net", w).exists() for w in GW)
    ):
        raise RuntimeError("missing forwarding evidence or guest network cleanup")
    save(
        ROOT / "router.json",
        dict(
            tun=lan.final, core=process, phases=rows, cleanExit=True, python=sys.version
        ),
    )


def check(root, image, router_image, binary, core, benchmark):
    from .linux_builder import LinuxGuest

    root.mkdir(mode=0o700)
    shutil.copyfile(binary, root / "vole").chmod(0o700)
    with (
        LinuxGuest(root, image, role="full-origin") as sink,
        LinuxGuest(root, router_image, role="openwrt-client") as router,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        pending = pool.submit(
            sink.python,
            "origin",
            sink.ipv4,
            root / "origin.log",
            router.ipv4,
            module=__name__,
            timeout=50,
        )
        router.python(
            "router",
            sink.ipv4,
            root / "router.log",
            core["binarySHA256"],
            module=__name__,
            timeout=45,
        )
        pending.result()
    if not (router.record.get("joined") and sink.record.get("joined")):
        raise RuntimeError("egress guests did not join")
    save(
        root / "result.json",
        dict(
            status="PASS",
            kind="openwrt-25-egress-switch",
            coreSHA256=core["binarySHA256"],
            source=core["source"],
            benchmark=benchmark,
            origin=json.loads((root / "origin.json").read_text()),
            receipt=json.loads((root / "router.json").read_text()),
            router=router.record,
            sink=sink.record,
        ),
    )


if __name__ == "__main__":
    if (
        os.getenv("BENCHMARK_ISOLATED") != "1"
        or sys.platform != "linux"
        or Path(os.environ["BENCHMARK_WORK_DIR"]) != ROOT
    ):
        raise SystemExit("requires an owned guest")
    {"origin": _origin, "router": _router}[sys.argv[1]](*sys.argv[2:])
