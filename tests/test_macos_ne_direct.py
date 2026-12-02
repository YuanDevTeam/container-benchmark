import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from container_benchmark import macos_ne_direct as direct


class NativeIsolationTests(unittest.TestCase):
    def test_isolation_failure_stops_owned_provider_without_starting_generator(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            window = root / "owned"
            window.mkdir(mode=0o700)
            receipt = window / "receipt.json"
            receipt.write_text("{}")
            epoch = {
                "pid": 87,
                "processStartSeconds": 100,
                "processStartMicroseconds": 1,
            }
            manifest = {
                "runID": "owned",
                "businessOriginIPv4": {"hit": "192.168.8.31", "miss": "192.168.8.32"},
            }
            replies = [
                epoch
                | {"runID": "owned", "interfaceName": "utun7", "freshWindow": True},
                {
                    "runID": "owned",
                    "receiptFile": str(receipt),
                    "networkExtension": epoch | {"disconnected": True},
                    "tun": {},
                    "coreLifecycle": {},
                },
                {"discarded": True},
            ]
            guard = Mock()
            guard.check_active.side_effect = RuntimeError("DNS policy changed")
            guard.check_restored.return_value = {"phase": "restored"}
            record = {"isolation": {"checks": 0}}
            with (
                patch.object(
                    direct,
                    "_provider_inputs",
                    return_value=(window, window / "launch.json", receipt),
                ),
                patch.object(direct, "_command", side_effect=replies) as host,
                patch.object(direct, "_execute_generator") as generator,
                self.assertRaisesRegex(RuntimeError, "DNS policy changed"),
            ):
                direct._run_tunnel(
                    root,
                    "host",
                    manifest,
                    "generator",
                    "en7",
                    guard,
                    "baseline",
                    record,
                    set(),
                )
            generator.assert_not_called()
            host.assert_any_call("host", "stop")
            guard.check_restored.assert_called_once_with("baseline", "utun7")
            self.assertTrue(record["isolation"]["restored"])
            self.assertTrue(record["driver"]["networkExtension"]["disconnected"])
            host.assert_any_call("host", "discard", window / "launch.json")
            self.assertNotIn("providerScratch", record)
