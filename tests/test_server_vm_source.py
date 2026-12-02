import json
import threading
import unittest
from types import SimpleNamespace

from container_benchmark.server_vm_source import direct_source


class ServerVmSourceTests(unittest.TestCase):
    def test_direct_source_uses_both_vm_receipts(self):
        send = threading.Event()
        expected_destination = []

        def execute_receiver(argv, log, *, timeout):
            self.assertLessEqual(timeout, 35)
            expected_destination[:] = [argv[-2], "28000", argv[-1]]
            log.write_text('\n{"port": 28000}\n')
            self.assertTrue(send.wait(timeout=2))
            with log.open("a") as output:
                output.write(json.dumps({"source": "192.168.8.243"}) + "\n")
            send.clear()

        def execute_sender(argv, _log, *, timeout):
            self.assertLessEqual(timeout, 8)
            self.assertEqual(argv[-3:], expected_destination)
            send.set()

        origins = [
            SimpleNamespace(
                ipv4=address, record={"serverVM": {}}, execute=execute_receiver
            )
            for address in ("192.168.8.251", "192.168.8.252")
        ]
        client = SimpleNamespace(ipv4="192.168.65.4", execute=execute_sender)
        source, proof = direct_source(client, origins)
        self.assertEqual(source, "192.168.8.243")
        self.assertEqual(
            proof["receipts"],
            [{"origin": row.ipv4, "source": source} for row in origins],
        )

    def test_previous_same_network_source_is_preserved(self):
        origin = SimpleNamespace(ipv4="192.168.65.5")
        client = SimpleNamespace(ipv4="192.168.65.4")
        self.assertEqual(direct_source(client, [origin]), (client.ipv4, None))
