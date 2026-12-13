"""Bounded LAN forwarding check before starting the actual router client."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from .inputs import save
from .openwrt_lan import NS, RouterLAN

PORT = 24003
SIZE = 256 * 1024 * 1024
BLOCK = bytes(256 * 1024)


def _send(conn):
    for _ in range(SIZE // len(BLOCK)):
        conn.sendall(BLOCK)


def _receive(conn):
    buf = bytearray(len(BLOCK))
    start = time.monotonic_ns()
    remaining = SIZE
    while remaining:
        count = conn.recv_into(buf)
        if not count:
            raise EOFError("incomplete LAN control transfer")
        remaining -= count
    return 8 * SIZE * 1000 / (time.monotonic_ns() - start)


def _server(address, router):
    with socket.create_server((address, PORT)) as listener:
        listener.settimeout(20)
        conn, endpoint = listener.accept()
        with conn:
            if endpoint[0] != router:
                raise ValueError("control transfer escaped the isolated OpenWrt router")
            conn.settimeout(10)
            upload = _receive(conn)
            conn.sendall(f"{upload:016.6f}".encode())
            _send(conn)


def _client(address):
    for _ in range(50):
        try:
            conn = socket.create_connection((address, PORT), timeout=10)
            break
        except ConnectionRefusedError:
            time.sleep(0.1)
    else:
        raise TimeoutError("LAN control receiver not ready")
    with conn:
        _send(conn)
        upload = float(conn.recv(16, socket.MSG_WAITALL))
        print(
            json.dumps(
                {"upMbps": upload, "downMbps": _receive(conn), "bytesEach": SIZE}
            )
        )


def _router(address):
    origin = {"ipv4": address, "controlAddress": f"{address}:{PORT}"}
    with RouterLAN({"origins": [origin]}) as lan:
        data = subprocess.check_output(
            [
                "ip",
                "netns",
                "exec",
                NS,
                sys.executable,
                "-m",
                __spec__.name,
                "client",
                address,
            ],
            timeout=35,
        )
    print(json.dumps(json.loads(data) | {"lan": lan.final}))


def probe(root, image, router_image):
    from .linux_builder import LinuxGuest

    root.mkdir(mode=0o700, parents=True)
    with (
        LinuxGuest(root, image, role="full-origin") as sink,
        LinuxGuest(root, router_image, role="openwrt-client") as router,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        pending = pool.submit(
            sink.python,
            "server",
            sink.ipv4,
            root / "sink.log",
            router.ipv4,
            module=__name__,
            timeout=45,
        )
        router.python(
            "router", sink.ipv4, root / "link.log", module=__name__, timeout=45
        )
        pending.result()
    result = json.loads((root / "link.log").read_text().splitlines()[-1])
    result.update(router=router.record, sink=sink.record)
    save(root / "link.json", result)
    if not all(
        (
            sink.record.get("joined"),
            router.record.get("joined"),
            result["lan"]["cleanup"],
            min(result["upMbps"], result["downMbps"]) >= 1000,
        )
    ):
        raise ValueError("insufficient OpenWrt LAN headroom or incomplete cleanup")
    return result


if __name__ == "__main__":
    if os.getenv("BENCHMARK_ISOLATED") != "1":
        raise SystemExit("only run in the owned lab")
    {"server": _server, "client": _client, "router": _router}[sys.argv[1]](
        *sys.argv[2:]
    )
