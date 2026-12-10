"""Owned node-DNS oracle: a reserved A answer, TCP/UDP, and public counts only."""

import ipaddress
import json
import os
import re
import signal
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path

PORT = 24553
DOMAIN = b"masque-origin.test"
WINDOWS_PEER = "172.24.63.250"
WINDOWS_ORIGINS = {"172.24.63.248", "172.24.63.249"}
PRESSURE_COUNTS = (
    "a_queries",
    "a_answers",
    "aaaa_queries",
    "aaaa_nodata",
    "source_matches",
)


def _question(packet):
    if not 17 <= len(packet) <= 512 or struct.unpack("!H", packet[4:6])[0] != 1:
        return None
    index, labels = 12, []
    while index < len(packet) and packet[index]:
        size = packet[index]
        if not 1 <= size <= 63 or index + size >= len(packet):
            return None
        labels.append(packet[index + 1 : index + size + 1])
        index += size + 1
    if index + 5 > len(packet):
        return None
    kind, klass = struct.unpack("!HH", packet[index + 1 : index + 5])
    if klass != 1 or kind not in (1, 28):
        return None
    return b".".join(labels).lower(), kind, index + 5


def _answer(packet, address, kind, end):
    answer = (
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
        if kind == 1
        else b""
    )
    return (
        packet[:2]
        + struct.pack("!5H", 0x8180, 1, int(bool(answer)), 0, 0)
        + packet[12:end]
        + answer
    )


def answer_packet(packet, address):
    question = _question(packet)
    if question is None or question[0] != DOMAIN:
        return None
    return _answer(packet, address, *question[1:])


def _snapshot(path, counters):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(counters))
    temporary.chmod(0o600)
    temporary.replace(path)


class Oracle:
    def __init__(self, config):
        self.config = config
        self.lock = threading.Lock()
        self.counters = dict.fromkeys(
            ("tcp_queries", "udp_queries", "peer_source_matches", "rejected_queries"),
            0,
        )
        self.snapshot()

    def snapshot(self):
        _snapshot(Path(self.config["witness"]), self.counters)

    def respond(self, packet, source, transport):
        answer = answer_packet(packet, self.config["answer"])
        with self.lock:
            if answer is None or source != self.config["expected_peer"]:
                self.counters["rejected_queries"] += 1
                self.snapshot()
                return None
            self.counters[transport + "_queries"] += 1
            self.counters["peer_source_matches"] += 1
            self.snapshot()
        return answer


class AndroidPressureOracle:
    def __init__(self, config):
        names = {"hit.masque-witness.invalid", "miss.masque-witness.invalid"}
        self.path = Path(config["witness"])
        answers = config["answers"]
        listen = str(ipaddress.IPv4Address(config["listen"]))
        self.source = str(ipaddress.IPv4Address(config["expected_peer"]))
        self.transport = config["transport"]
        if (
            self.path != Path("/work/peer/android-node-dns-witness.json")
            or set(answers) != names
            or len(set(answers.values())) != 2
            or listen in answers.values()
            or self.transport not in ("udp", "tcp")
            or self.source != (listen if self.transport == "tcp" else "192.0.2.2")
            or any(
                not ipaddress.IPv4Address(ip).is_private
                or ipaddress.IPv4Address(ip).is_loopback
                for ip in (listen, *answers.values())
            )
        ):
            raise ValueError("invalid scoped Android node DNS endpoints")
        self.lock = threading.Lock()
        self.counters = {
            "schema_version": 1,
            "transport": self.transport,
            "endpoint": f"{listen}:{config['port']}",
            "expected_source_ipv4": self.source,
            "rejected_queries": 0,
            "names": {
                name: {"ipv4": address, **dict.fromkeys(PRESSURE_COUNTS, 0)}
                for name, address in answers.items()
            },
        }
        _snapshot(self.path, self.counters)

    def respond(self, packet, source, transport):
        question = _question(packet)
        with self.lock:
            label = question[0].decode("ascii", errors="replace") if question else ""
            row = self.counters["names"].get(label)
            if (
                not question
                or packet[2] & 0xF8
                or source != self.source
                or transport != self.transport
                or not row
            ):
                self.counters["rejected_queries"] += 1
                _snapshot(self.path, self.counters)
                return None
            _, kind, end = question
            row["a_queries" if kind == 1 else "aaaa_queries"] += 1
            row["source_matches"] += 1
            _snapshot(self.path, self.counters)
            return _answer(packet, row["ipv4"], kind, end)

    def delivered(self, packet):
        # Count only answers accepted by this peer's socket.
        name, kind, _ = _question(packet)
        with self.lock:
            row = self.counters["names"][name.decode("ascii")]
            row["a_answers" if kind == 1 else "aaaa_nodata"] += 1
            _snapshot(self.path, self.counters)


def exact(stream, size):
    output = bytearray()
    while len(output) < size:
        part = stream.recv(size - len(output))
        if not part:
            raise EOFError
        output.extend(part)
    return bytes(output)


class PressureOracle:
    def __init__(self, config, witness):
        answers = config.get("answers")
        if (
            config.keys() != {"listen", "answers", "witness"}
            or config["listen"] != f"{WINDOWS_PEER}:{PORT}"
            or config["witness"] != str(witness)
            or not isinstance(answers, dict)
            or len(answers) != len(WINDOWS_ORIGINS)
            or set(answers.values()) != WINDOWS_ORIGINS
            or any(
                len(name) > 253
                or not re.fullmatch(r"[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+", name)
                for name in answers
            )
        ):
            raise ValueError("pressure oracle requires the two exact Windows origins")
        self.path = witness
        self.lock = threading.Lock()
        self.witness = {
            "schema_version": 1,
            "transport": "tcp",
            "endpoint": config["listen"],
            "expected_source_ipv4": WINDOWS_PEER,
            "rejected_connections": 0,
            "rejected_queries": 0,
            "names": {
                name: {"ipv4": address, **dict.fromkeys(PRESSURE_COUNTS, 0)}
                for name, address in answers.items()
            },
        }
        self.snapshot()

    def snapshot(self):
        _snapshot(self.path, self.witness)

    def reject(self, counter):
        with self.lock:
            self.witness[counter] += 1
            self.snapshot()
        return False

    def send(self, packet, source, write):
        question = _question(packet)
        if question is None or packet[2] & 0xF8 or source != WINDOWS_PEER:
            return self.reject("rejected_queries")
        name, kind, end = question
        row = self.witness["names"].get(name.decode("ascii", errors="replace"))
        if row is None:
            return self.reject("rejected_queries")
        query, answer = (
            ("a_queries", "a_answers") if kind == 1 else ("aaaa_queries", "aaaa_nodata")
        )
        with self.lock:
            row[query] += 1
            row["source_matches"] += 1
            self.snapshot()
        response = _answer(packet, row["ipv4"], kind, end)
        write(struct.pack("!H", len(response)) + response)
        with self.lock:
            row[answer] += 1
            self.snapshot()
        return True


def _windows_pressure(path):
    if os.geteuid() == 0:
        raise RuntimeError("pressure DNS must run under the owned unprivileged user")
    config = json.loads(path.read_bytes())
    oracle = PressureOracle(config, path.with_name("masque-oracle-witness.json"))
    stop = threading.Event()
    active = threading.BoundedSemaphore(8)

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            try:
                for _ in range(32):
                    if stop.is_set():
                        return
                    size = struct.unpack("!H", exact(self.request, 2))[0]
                    if not 17 <= size <= 512:
                        oracle.reject("rejected_queries")
                        return
                    if not oracle.send(
                        exact(self.request, size),
                        self.client_address[0],
                        self.request.sendall,
                    ):
                        return
            except (OSError, EOFError):
                return

    class Server(socketserver.ThreadingTCPServer):
        timeout = 0.1

        def verify_request(self, request, address):
            if address[0] != WINDOWS_PEER or not active.acquire(blocking=False):
                return oracle.reject("rejected_connections")
            return True

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                active.release()

    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with Server((WINDOWS_PEER, PORT), TCP) as server:
        while not stop.is_set():
            server.handle_request()


def main():
    if (
        sys.platform == "linux"
        and len(sys.argv) == 3
        and sys.argv[1] == "--windows-pressure"
    ):
        return _windows_pressure(Path(sys.argv[2]))
    if sys.platform != "linux" or os.environ.get("VOLE_INTEROP_ISOLATED") != "1":
        raise RuntimeError("owned DNS origin required")
    config = json.loads(Path(sys.argv[1]).read_text())
    if config.get("scope") == "android-physical-node-dns":
        oracle = AndroidPressureOracle(config)
        address = config["listen"]
        port = config["port"]
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError("invalid owned DNS port")
    else:
        oracle = Oracle(config)
        address = os.environ.get("BENCHMARK_ORIGIN_IPV4", "0.0.0.0")
        port = PORT

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                while True:
                    size = struct.unpack("!H", exact(self.request, 2))[0]
                    if not 17 <= size <= 512:
                        return
                    packet = exact(self.request, size)
                    answer = oracle.respond(packet, self.client_address[0], "tcp")
                    if answer is None:
                        return
                    self.request.sendall(struct.pack("!H", len(answer)) + answer)
                    if isinstance(oracle, AndroidPressureOracle):
                        oracle.delivered(packet)
            except (OSError, EOFError):
                return

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            packet, stream = self.request
            answer = oracle.respond(packet, self.client_address[0], "udp")
            if answer is not None:
                sent = stream.sendto(answer, self.client_address)
                if sent == len(answer) and isinstance(oracle, AndroidPressureOracle):
                    oracle.delivered(packet)

    with (
        socketserver.ThreadingTCPServer((address, port), TCP) as tcp,
        socketserver.UDPServer((address, port), UDP) as udp,
    ):
        tcp.daemon_threads = True
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        udp.serve_forever()


if __name__ == "__main__":
    main()
