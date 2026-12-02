"""Observe the unchanged client's wire source at each owned VM origin."""

import ipaddress
import json
import secrets
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_RECEIVER = """
import json, socket, sys, time

address, nonce = sys.argv[1], bytes.fromhex(sys.argv[2])
family = socket.AF_INET6 if ":" in address else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as receiver:
    receiver.bind((address, 0))
    print(json.dumps({"port": receiver.getsockname()[1]}), flush=True)
    deadline = time.monotonic() + 8
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("VM source witness did not receive its nonce")
        receiver.settimeout(remaining)
        data, sender = receiver.recvfrom(len(nonce) + 1)
        if data == nonce:
            receiver.sendto(nonce, sender)
            print(json.dumps({"source": sender[0]}), flush=True)
            break
"""

_SENDER = """
import socket, sys

address, port, nonce = sys.argv[1], int(sys.argv[2]), bytes.fromhex(sys.argv[3])
family = socket.AF_INET6 if ":" in address else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sender:
    sender.settimeout(5)
    sender.connect((address, port))
    sender.send(nonce)
    if sender.recv(len(nonce) + 1) != nonce:
        raise ValueError("VM source witness returned a different nonce")
"""


def _private_address(value, family):
    address = ipaddress.ip_address(value)
    if (
        address.version != family
        or not address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or getattr(address, "scope_id", None) is not None
    ):
        raise ValueError("VM source witness requires a private unicast address")
    return str(address)


def _receiver_port(log, receiver):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            with log.open("rb") as stream:
                line = next(
                    (
                        row
                        for row in stream.read(512).splitlines(keepends=True)
                        if row.strip()
                    ),
                    b"",
                )
        except FileNotFoundError:
            line = b""
        if line.endswith(b"\n"):
            row = json.loads(line)
            port = row.get("port") if isinstance(row, dict) else None
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("VM source witness returned an invalid port")
            return port
        if receiver.done():
            receiver.result()
            raise RuntimeError("VM source witness exited before publishing its port")
        time.sleep(0.02)
    raise TimeoutError("VM source witness did not publish its port")


def _observe(consumer, origin, family):
    address = _private_address(getattr(origin, f"ipv{family}"), family)
    nonce = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="vole-vm-source-") as directory:
        log = Path(directory) / "receiver.log"
        with ThreadPoolExecutor(max_workers=1) as executor:
            receiver = executor.submit(
                origin.execute,
                ["python3", "-I", "-B", "-c", _RECEIVER, address, nonce],
                log,
                timeout=35,
            )
            port = _receiver_port(log, receiver)
            consumer.execute(
                ["python3", "-I", "-B", "-c", _SENDER, address, str(port), nonce],
                Path(directory) / "sender.log",
                timeout=8,
            )
            receiver.result()
        with log.open("rb") as stream:
            rows = [row for row in stream.read(512).splitlines() if row.strip()]
        if len(rows) != 2 or len(rows[1]) >= 256:
            raise ValueError("VM source witness did not return one receipt")
        receipt = json.loads(rows[1])
    if not isinstance(receipt, dict) or not isinstance(receipt.get("source"), str):
        raise ValueError("VM source witness returned an invalid receipt")
    return {"origin": address, "source": _private_address(receipt["source"], family)}


def direct_source(consumer, origins, *, family=4):
    """Resolve the source oracle before starting normal client/TUN workloads."""
    if family not in (4, 6):
        raise ValueError("VM source witness requires IPv4 or IPv6")
    vm_roles = ["serverVM" in getattr(origin, "record", {}) for origin in origins]
    if not any(vm_roles):
        return getattr(consumer, f"ipv{family}"), None
    if not all(vm_roles):
        raise ValueError("DIRECT source proof requires all origins on the VM path")
    receipts = [_observe(consumer, origin, family) for origin in origins]
    sources = {receipt["source"] for receipt in receipts}
    if len(sources) != 1:
        raise RuntimeError("DIRECT source differs across VM origins")
    return sources.pop(), {"method": "owned-vm-udp-receipt", "receipts": receipts}


def interop_source(consumer, origin, report, *, family=4):
    address, proof = direct_source(consumer, (origin,), family=family)
    if proof is not None:
        report.setdefault("direct_source_proofs", {})[f"ipv{family}"] = proof
    return address
