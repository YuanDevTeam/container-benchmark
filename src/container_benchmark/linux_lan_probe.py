"""Bounded LAN forwarding check before starting the actual router client."""

from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

from .inputs import save
from .linux_lan import NS, RouterLAN
from .mac_full_linux_reference import _private_address
from .mac_full_plan import LINUX_PACKET_PATH, OPENWRT_PACKET_PATH

PORT = 24003
STREAMS = 8
SIZE = 32 * 1024 * 1024
BLOCK = bytes(256 * 1024)


def _send(conn):
    for _ in range(SIZE // len(BLOCK)):
        conn.sendall(BLOCK)


def _receive(conn):
    buf = bytearray(len(BLOCK))
    remaining = SIZE
    while remaining:
        count = conn.recv_into(buf)
        if not count:
            raise EOFError("incomplete LAN control transfer")
        remaining -= count


def _transfer(sockets, action):
    with ThreadPoolExecutor(max_workers=STREAMS) as pool:
        start = time.monotonic_ns()
        list(pool.map(action, sockets))
        return 8 * SIZE * STREAMS * 1000 / (time.monotonic_ns() - start)


def _server(address, router):
    with socket.create_server((address, PORT)) as listener, ExitStack() as stack:
        listener.settimeout(20)
        # Virtio can hand the router oversized segments without GSO metadata.
        # Keep the calibration server on 1500-byte wire frames. Formal clients
        # and their separate origin guests retain normal offload settings.
        from .interop.quic_socket import ethtool_bytes, offload_features

        ethtool_bytes(listener, struct.pack("=II", 0x1F, 0))
        if any(
            x["active"] and x["name"] == "tx-tcp-segmentation"
            for x in offload_features(listener)["features"]
        ):
            raise RuntimeError(
                "LAN calibration peer could not disable TCP segmentation"
            )
        sockets = []
        for _ in range(STREAMS):
            conn, endpoint = listener.accept()
            stack.enter_context(conn)
            if endpoint[0] != router:
                raise ValueError("control transfer escaped the isolated LAN gateway")
            conn.settimeout(12)
            sockets.append(conn)
        sockets[0].sendall(b"!")
        upload = _transfer(sockets, _receive)
        print("upload Mbps", upload, flush=True)
        sockets[0].sendall(f"{upload:016.6f}".encode())
        if sockets[0].recv(1) != b"!":
            raise ValueError("LAN direction handoff failed")
        _transfer(sockets, _send)


def _client(address):
    with ExitStack() as stack:
        sockets = []
        for _ in range(STREAMS):
            conn = socket.create_connection((address, PORT), timeout=12)
            sockets.append(stack.enter_context(conn))
        if sockets[0].recv(1) != b"!":
            raise ValueError("incomplete LAN probe")
        _transfer(sockets, _send)
        upload = float(sockets[0].recv(16, socket.MSG_WAITALL))
        sockets[0].sendall(b"!")
        down = _transfer(sockets, _receive)
        print(
            json.dumps(
                {
                    "upMbps": upload,
                    "downMbps": down,
                    "streams": STREAMS,
                    "calibrationPeerTSO": False,
                    "bytesEach": SIZE * STREAMS,
                }
            )
        )


def _router(address, packet_path):
    origin = {"ipv4": _private_address(address), "tcpPort": PORT}
    with RouterLAN(packet_path, [origin]) as lan:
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
        LinuxGuest(
            root,
            router_image or image,
            role="openwrt-client" if router_image else "full-vole-compound",
        ) as router,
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
            "router",
            sink.ipv4,
            root / "link.log",
            OPENWRT_PACKET_PATH if router_image else LINUX_PACKET_PATH,
            module=__name__,
            timeout=45,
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
        raise ValueError("insufficient LAN headroom or incomplete cleanup")
    return result


if __name__ == "__main__":
    if os.getenv("BENCHMARK_ISOLATED") != "1":
        raise SystemExit("only run in the owned lab")
    {"server": _server, "client": _client, "router": _router}[sys.argv[1]](
        *sys.argv[2:]
    )
