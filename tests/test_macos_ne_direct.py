import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from container_benchmark import macos_ne_direct as direct
from container_benchmark import macos_ne_proxy as proxy
from container_benchmark.mac_full_plan import build_plan
from container_benchmark.pressure_catalog import catalogue


class NativeProxyQueueTests(unittest.TestCase):
    def test_all_rounds_keep_exact_plan_and_preflight_once_per_proxy_group(self):
        queue, skipped = direct._planned_proxy_queue(
            ("js", "mixed"), None, preflight_only=False
        )
        self.assertEqual(skipped, [])
        plan = build_plan()
        self.assertEqual(
            [
                (profile + "::" + mode, group, wave)
                for p, profile, mode, group, wave in queue
                if not p
            ],
            [
                (row["windowID"], row["groupID"], row["executionRound"])
                for row in plan["windows"]
                if row["profileID"] != "direct"
            ],
        )
        self.assertEqual(
            [group for p, _, _, group, _ in queue if p],
            [
                group["groupID"]
                for group in plan["groups"]
                if group["profileIDs"] != ["direct"]
            ],
        )
        for index, row in enumerate(queue):
            if row[0]:
                self.assertEqual(queue[index + 1], (False, *row[1:]))

    def test_single_later_round_can_select_only_a_processing_mode(self):
        queue, _ = direct._planned_proxy_queue(("mixed",), 2, preflight_only=True)
        self.assertEqual({row[2] for row in queue}, {"mixed"})
        self.assertEqual({row[4] for row in queue}, {2})
        self.assertTrue(all(row[0] for row in queue))
        self.assertEqual(len(queue), 5)
        with self.assertRaisesRegex(ValueError, "--round"):
            direct._planned_proxy_queue(("js",), 0, preflight_only=False)

    def test_start_at_preserves_only_the_selected_canonical_suffix(self):
        queue, skipped = direct._planned_proxy_queue(
            ("js", "mixed"),
            1,
            preflight_only=False,
            start_at="vless-xhttp-reality::mixed",
        )
        self.assertEqual(skipped, ["vless-xhttp-reality::js"])
        self.assertEqual(
            queue[:2],
            [
                (True, "vless-xhttp-reality", "mixed", 2, 1),
                (False, "vless-xhttp-reality", "mixed", 2, 1),
            ],
        )
        self.assertFalse(
            any(row[1:3] == ("vless-xhttp-reality", "js") for row in queue)
        )
        with self.assertRaisesRegex(ValueError, "--start-at"):
            direct._planned_proxy_queue(
                ("js",), 1, preflight_only=False, start_at="vless-xhttp-reality::mixed"
            )

    def test_resume_preserves_only_passes_with_exact_coordinates(self):
        queue, _ = direct._planned_proxy_queue(("js",), 1, preflight_only=False)
        first_preflight, first_pass, first_failure = queue[:3]

        def summary(coordinate):
            preflight, profile, mode, group, round_ = coordinate
            return {
                "preflight": preflight,
                "windowID": profile + "::" + mode,
                "groupID": group,
                "executionRound": round_,
                "isolationRestored": True,
            }

        preflight = summary(first_preflight) | {"diagnosticCheck": {"passed": True}}
        passed = summary(first_pass) | {
            "measurementComplete": True,
            "formalGatePassed": True,
        }
        failed = summary(first_failure) | {
            "measurementComplete": True,
            "formalGatePassed": False,
            "httpPrematureTerminations": 1,
        }
        self.assertEqual(
            direct._resume_passes([preflight, passed, failed], queue),
            [preflight, passed],
        )
        with self.assertRaisesRegex(ValueError, "exact saved queue"):
            direct._resume_passes([failed | {"executionRound": 2}], queue)

    def test_http_early_termination_uses_typed_incomplete_exchange_only(self):
        incomplete = {"protocolComplete": False}
        flows = [
            {"terminalErrorCount": 2, "lastTerminalObservation": incomplete},
            {"terminalErrorCount": True, "lastTerminalObservation": incomplete},
            {
                "terminalErrorCount": 1,
                "lastTerminalObservation": {"protocolComplete": True},
            },
            {"semanticErrorCount": 1},
            {"terminalErrorCount": 1, "lastTerminalObservation": None},
        ]
        record = {
            "driver": {"client": {"httpFlows": flows}},
            "referenceExecution": {"driver": {"client": {"httpFlows": flows}}},
        }
        self.assertEqual(direct._http_premature_terminations(record), 2)
        self.assertEqual(
            direct._http_premature_terminations(
                {"referenceExecution": record["referenceExecution"]}
            ),
            0,
        )

    def test_native_peer_artifacts_include_the_exact_backend_and_frontend(self):
        profiles = catalogue()
        caddy_profile = profiles["vless-caddy-xhttp-h3-mtls"]
        inventory = {"mihomo": "m", "xray": "x"}
        with self.assertRaisesRegex(ValueError, "missing frozen official.*caddy"):
            proxy.required_executables(caddy_profile, inventory)
        self.assertEqual(
            proxy.required_executables(caddy_profile, inventory | {"caddy": "c"}),
            {
                "/work/artifacts/mihomo": "m",
                "/work/artifacts/xray": "x",
                "/work/artifacts/caddy": "c",
            },
        )
        with self.assertRaisesRegex(ValueError, "tuic-server"):
            proxy.required_executables(profiles["tuic"], inventory)
        with self.assertRaisesRegex(ValueError, "VM peer adapter"):
            proxy.required_executables(profiles["wireguard"], inventory)

    def test_vm_peer_attests_the_selected_binary_under_its_frozen_path(self):
        mihomo = "/work/artifacts/mihomo"
        xray = "/work/artifacts/xray"
        frozen = {mihomo: "a" * 64, xray: "b" * 64}
        identity = {
            "serverArtifactSHA256": frozen[xray],
            "processes": [
                {
                    "executablePath": "/usr/bin/openssl",
                    "executableSHA256": "c" * 64,
                    "executableProvenance": "vm-system-canonical-prelaunch",
                },
                {
                    "executablePath": xray,
                    "executableSHA256": frozen[xray],
                    "executableProvenance": "host-frozen-peer-artifact",
                },
            ],
        }
        self.assertTrue(proxy.verify_frozen_peer(identity, frozen))
        identity["processes"][1]["executablePath"] = mihomo
        self.assertFalse(proxy.verify_frozen_peer(identity, frozen))
        identity["processes"].pop()
        self.assertFalse(proxy.verify_frozen_peer(identity, frozen))

    def test_staging_cannot_replace_a_frozen_peer_executable(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "official"
            source.mkdir()
            binary = source / "mihomo"
            binary.write_text("original synthetic artifact")
            inventory = proxy.artifact_inventory(source)
            binary.write_text("changed synthetic artifact")
            with self.assertRaisesRegex(ValueError, "changed while staging"):
                direct.mac_full_runtime.stage_peer_artifacts(
                    source, root / "staged", expected_inventory=inventory
                )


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
