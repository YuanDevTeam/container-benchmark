"""Exact controlled names and opt-in pressure answers; never a public resolver."""

import ipaddress
import json
import os
import re
import signal
import socket
import struct
import sys
import tempfile
from pathlib import Path

DNS_PORT = 24004
PRESSURE_QUERIES = 60000
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _reply(query, qtype, address):
    address = ipaddress.ip_address(address)
    data = address.packed if qtype == (1 if address.version == 4 else 28) else b""
    reply = bytearray(query)
    reply[2:4] = b"\x81\x80"
    reply[6:8] = struct.pack("!H", bool(data))
    if data:
        reply += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(data)) + data
    return bytes(reply)


def answer(query, names, pressure_address=None):
    if len(query) < 17 or len(query) > 512:
        raise ValueError("DNS query size")
    _, flags, qd, an, ns, ar = struct.unpack("!6H", query[:12])
    if flags & 0xF800 or (qd, an, ns, ar) != (1, 0, 0, 0):
        raise ValueError("DNS query header")
    index, labels = 12, []
    while index < len(query) and query[index]:
        length = query[index]
        if length > 63 or index + length + 1 >= len(query):
            raise ValueError("DNS label")
        labels.append(query[index + 1 : index + 1 + length].decode("ascii"))
        index += length + 1
    if index + 5 != len(query):
        raise ValueError("DNS question")
    name = ".".join(labels).lower()
    qtype, qclass = struct.unpack("!HH", query[index + 1 :])
    if qtype not in (1, 28) or qclass != 1:
        raise ValueError("DNS name/type")
    if name in names:
        address = names[name]
    elif (
        pressure_address is not None
        and len(labels) == 3
        and [label.lower() for label in labels[1:]] == ["load", "test"]
        and labels[0][0].isalnum()
        and labels[0][-1].isalnum()
        and all(character.isalnum() or character == "-" for character in labels[0])
    ):
        address = pressure_address
    else:
        raise ValueError("DNS name/type")
    return _reply(query, qtype, address)


def _private_ipv4(value):
    if not isinstance(value, str):
        raise ValueError("owned DNS requires an explicit RFC1918 IPv4 address")
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise ValueError("owned DNS requires an explicit RFC1918 IPv4 address")
    return str(address)


class PressureReceipt:
    def __init__(self, config, config_path, listen, *, reference=False):
        field = "reference_pressure_receipt" if reference else "pressure_receipt"
        receipt = config[field]
        if not isinstance(receipt, dict) or set(receipt) != {
            "run_id",
            "nonce",
            "source_ipv4",
            "result_path",
        }:
            raise ValueError("invalid owned DNS receipt configuration")
        run_id, self.nonce = receipt["run_id"], receipt["nonce"]
        if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
            raise ValueError("invalid DNS run identity")
        if (
            not isinstance(self.nonce, str)
            or re.fullmatch(r"[0-9a-f]{16}", self.nonce) is None
        ):
            raise ValueError("invalid DNS nonce")
        self.source = _private_ipv4(receipt["source_ipv4"])
        self.result = Path(receipt["result_path"])
        filename = (
            "dns-reference-result.json" if reference else "dns-origin-result.json"
        )
        if (
            self.result != config_path.resolve(strict=True).parent.parent / filename
            or self.result.exists()
            or self.result.is_symlink()
        ):
            raise ValueError("DNS receipt must use the fresh owned window result path")
        self.names = config["names"]
        self.pressure_address = config.get("pressure_address")
        if (
            not isinstance(self.names, dict)
            or len(self.names) != 2
            or any(name.lower().endswith(".load.test") for name in self.names)
            or self.pressure_address != "192.0.2.254"
        ):
            raise ValueError("invalid compound DNS test answers")
        self.seen = bytearray((PRESSURE_QUERIES + 7) // 8)
        self.stats = dict.fromkeys(
            (
                "pressureReceived",
                "pressureUnique",
                "pressureReplied",
                "pressurePreflightReceived",
                "pressurePreflightReplied",
                "duplicatePressureQueries",
                "wrongSourceQueries",
                "invalidQueries",
                "socketErrors",
                "shortSends",
                "businessReceived",
                "businessReplied",
            ),
            0,
        )
        self.identity = {
            "schemaVersion": 1,
            "kind": "linux-owned-dns-origin-v1",
            "runID": run_id,
            "nonce": self.nonce,
            "sourceIPv4": self.source,
            "listenIPv4": _private_ipv4(listen),
            "listenPort": DNS_PORT,
        }

    def reply(self, packet, source, send, question_bytes):
        if source[0] != self.source:
            self.stats["wrongSourceQueries"] += 1
            return
        try:
            question = question_bytes(packet, self.nonce)
        except (ValueError, UnicodeError, IndexError, struct.error):
            try:
                response = answer(packet, self.names)
            except (ValueError, UnicodeError, IndexError, struct.error):
                self.stats["invalidQueries"] += 1
                return
            self.stats["businessReceived"] += 1
            reply_counter = "businessReplied"
        else:
            # The shared parser validated the nonce and decimal sequence.
            sequence = int(question[len(self.nonce) + 2 : question[0] + 1])
            if sequence == PRESSURE_QUERIES:
                repeated = self.stats["pressurePreflightReceived"] > 0
                self.stats["pressurePreflightReceived"] += 1
                reply_counter = "pressurePreflightReplied"
            else:
                index, bit = divmod(sequence, 8)
                mask = 1 << bit
                repeated = bool(self.seen[index] & mask)
                self.seen[index] |= mask
                self.stats["pressureReceived"] += 1
                self.stats["pressureUnique"] += not repeated
                reply_counter = "pressureReplied"
            self.stats["duplicatePressureQueries"] += repeated
            response = _reply(packet, 1, self.pressure_address)
        try:
            written = send(response, source)
        except OSError:
            self.stats["socketErrors"] += 1
        else:
            if written == len(response):
                self.stats[reply_counter] += 1
            else:
                self.stats["shortSends"] += 1

    def seal(self):
        raw = (
            json.dumps(
                self.identity
                | self.stats
                | {"stoppedByOwner": True, "normalExit": True},
                sort_keys=True,
            ).encode()
            + b"\n"
        )
        if len(raw) > 4096:
            raise ValueError("DNS receipt exceeds the scalar output bound")
        descriptor, name = tempfile.mkstemp(
            prefix=".dns-origin-result-", dir=self.result.parent
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            if self.result.exists() or self.result.is_symlink():
                raise FileExistsError("DNS receipt path is already occupied")
            temporary.replace(self.result)
        finally:
            temporary.unlink(missing_ok=True)


def _bind(dns, config, listen):
    if "socket_priority" in config:
        priority = config["socket_priority"]
        if type(priority) is not int or not 0 <= priority <= 6:
            raise ValueError("invalid DNS socket priority")
        dns.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, priority)
        if dns.getsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY) != priority:
            raise RuntimeError("DNS socket priority differs from its configuration")
    dns.bind((listen, DNS_PORT))
    if config.get("ready_file"):
        Path(config["ready_file"]).touch()


def _pressure_receipts(config, config_path, listen):
    primary = PressureReceipt(config, config_path, listen)
    if "reference_pressure_receipt" not in config:
        return (primary,)
    reference = PressureReceipt(config, config_path, listen, reference=True)
    if (
        reference.nonce == primary.nonce
        or reference.identity["runID"] == primary.identity["runID"]
        or reference.source == primary.source
    ):
        raise ValueError("each DNS scope needs an independent run, nonce and source")
    return primary, reference


def _pressure_owner(receipts, packet, source):
    if len(receipts) == 1:
        return receipts[0]
    # This prefix only selects the independent ledger. The chosen owner still
    # validates the complete DNS question and the source before answering.
    if len(packet) >= 30 and packet[12] >= 18 and packet[29:30] == b"-":
        nonce = packet[13:29]
        for receipt in receipts:
            if nonce == receipt.nonce.encode("ascii"):
                return receipt
    return next(
        (receipt for receipt in receipts if source[0] == receipt.source), receipts[0]
    )


def _serve_pressure(config, config_path, listen):
    # The origin is also copied as a standalone fixture for the legacy path.
    from dns_relay import question_bytes

    receipts = _pressure_receipts(config, config_path, listen)
    stopped = False

    def stop(_signum, _frame):
        nonlocal stopped
        stopped = True

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as dns:
            dns.settimeout(0.1)
            _bind(dns, config, listen)
            if dns.getsockname() != (receipts[0].identity["listenIPv4"], DNS_PORT):
                raise RuntimeError("owned DNS socket bound to a different endpoint")
            while not stopped:
                try:
                    packet, source = dns.recvfrom(513)
                except TimeoutError:
                    continue
                owner = _pressure_owner(receipts, packet, source)
                owner.reply(packet, source, dns.sendto, question_bytes)
        for receipt in receipts:
            receipt.seal()
    finally:
        signal.signal(signal.SIGTERM, previous)


def main():
    if os.environ.get("BENCHMARK_ISOLATED") != "1":
        raise SystemExit("requires an owned isolated container")
    config_path = Path(sys.argv[1])
    config = json.loads(config_path.read_text())
    listen = os.environ.get("BENCHMARK_ORIGIN_IPV4", "0.0.0.0")
    if "pressure_receipt" in config:
        return _serve_pressure(config, config_path, listen)
    names = config["names"]
    pressure_address = config.get("pressure_address")
    with socket.socket(type=socket.SOCK_DGRAM) as dns:
        _bind(dns, config, listen)
        while True:
            packet, source = dns.recvfrom(513)
            try:
                dns.sendto(answer(packet, names, pressure_address), source)
            except (ValueError, UnicodeError, IndexError):
                continue


if __name__ == "__main__":
    main()
