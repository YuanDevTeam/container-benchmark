"""Exercise the opt-in DNS origin with mock I/O and signal ownership."""

import importlib.util
import json
import signal
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from test_dns_relay import NONCE, query, relay

SCRIPT = Path(__file__).resolve().parents[1] / "fixtures/workload/dns_origin.py"
SPEC = importlib.util.spec_from_file_location("owned_dns_origin", SCRIPT)
origin = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(origin)
LISTEN = "192.168.64.2"
SOURCE = ("192.168.64.3", 40002)
RUN = "a" * 32


def business_query(name):
    result = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        result += bytes([len(label)]) + label.encode()
    return result + b"\0\0\1\0\1"


class DNSOriginReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(directory).resolve()
        self.result = root / "dns-origin-result.json"
        self.config = root / "inputs/dns-origin.json"
        self.config.parent.mkdir()
        self.inputs = {
            "names": {"cn.test": LISTEN, "other.test": "192.168.64.4"},
            "pressure_address": "192.0.2.254",
            "pressure_receipt": {
                "run_id": RUN,
                "nonce": NONCE,
                "source_ipv4": SOURCE[0],
                "result_path": str(self.result),
            },
        }
        self.config.write_text(json.dumps(self.inputs))
        self.wire = MagicMock()
        self.wire.__enter__.return_value = self.wire
        self.wire.getsockname.return_value = (LISTEN, origin.DNS_PORT)
        self.wire.sendto.side_effect = lambda packet, _: len(packet)
        self.enterContext(patch.dict(sys.modules, {"dns_relay": relay}))
        self.enterContext(patch.object(origin.socket, "socket", return_value=self.wire))
        self.owner = self.enterContext(patch.object(origin.signal, "signal"))

    def test_only_owner_stop_seals_exact_source_sequence_and_reply_counters(self):
        packets = iter(
            [
                (query(0), SOURCE),
                (query(0, identity=8), SOURCE),
                (query(59999), SOURCE),
                (query(60000), SOURCE),
                (query(1), ("192.168.64.5", SOURCE[1])),
                (query(60001), SOURCE),
                (query(2, nonce="f" * 16), SOURCE),
                (business_query("cn.test"), SOURCE),
                (business_query("other.test"), SOURCE),
            ]
        )

        def receive(_):
            response = next(packets, None)
            if response is not None:
                return response
            callback = self.owner.call_args_list[0].args[1]
            callback(signal.SIGTERM, None)
            raise TimeoutError

        self.wire.recvfrom.side_effect = receive
        self.wire.__exit__.side_effect = lambda *_: self.assertFalse(
            self.result.exists()
        )
        origin._serve_pressure(self.inputs, self.config, LISTEN)
        self.wire.bind.assert_called_once_with((LISTEN, origin.DNS_PORT))
        self.assertEqual(self.wire.sendto.call_count, 6)
        report = json.loads(self.result.read_text())
        self.assertEqual(
            report,
            {
                "schemaVersion": 1,
                "kind": "linux-owned-dns-origin-v1",
                "runID": RUN,
                "nonce": NONCE,
                "sourceIPv4": SOURCE[0],
                "listenIPv4": LISTEN,
                "listenPort": origin.DNS_PORT,
                "pressureReceived": 3,
                "pressureUnique": 2,
                "pressureReplied": 3,
                "pressurePreflightReceived": 1,
                "pressurePreflightReplied": 1,
                "duplicatePressureQueries": 1,
                "wrongSourceQueries": 1,
                "invalidQueries": 2,
                "socketErrors": 0,
                "shortSends": 0,
                "businessReceived": 2,
                "businessReplied": 2,
                "stoppedByOwner": True,
                "normalExit": True,
            },
        )
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o600)

    def test_abnormal_exit_and_unowned_paths_do_not_publish_receipts(self):
        with self.assertRaises(ValueError):
            origin._serve_pressure(self.inputs, self.config, "0.0.0.0")
        self.wire.recvfrom.side_effect = OSError("synthetic receive failure")
        with self.assertRaises(OSError):
            origin._serve_pressure(self.inputs, self.config, LISTEN)
        self.assertFalse(self.result.exists())
        self.inputs["pressure_receipt"]["result_path"] = str(
            self.config.parent / self.result.name
        )
        with self.assertRaises(ValueError):
            origin._serve_pressure(self.inputs, self.config, LISTEN)
        self.assertFalse(self.result.exists())


if __name__ == "__main__":
    unittest.main()
