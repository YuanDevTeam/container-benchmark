import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, call, patch

from container_benchmark import macos_ne_direct as direct
from container_benchmark import macos_ne_proxy as proxy
from container_benchmark.mac_full_plan import build_plan
from container_benchmark.pressure_catalog import catalogue


class ServerArtifactTests(unittest.TestCase):
    @staticmethod
    def binary(path, elf_machine):
        path.parent.mkdir(parents=True, exist_ok=True)
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[16:18] = b"\x02\x00"
        header[18:20] = elf_machine.to_bytes(2, "little")
        path.write_bytes(header)
        return path

    def test_selects_remote_machine_from_platform_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            origins, peers = root / "origins", root / "peers"
            origin = self.binary(origins / "linux-amd64/mac-full-origin", 62)
            peer = self.binary(peers / "linux-amd64/mihomo", 62)
            self.binary(origins / "linux-arm64/mac-full-origin", 183)
            self.binary(peers / "linux-arm64/mihomo", 183)
            self.assertEqual(
                direct._server_artifacts(origins, peers, "x86_64"),
                (origin.resolve(), peer.parent),
            )

    def test_rejects_linux_binary_for_other_machine(self):
        with tempfile.TemporaryDirectory() as temporary:
            origin = self.binary(Path(temporary) / "mac-full-origin", 183)
            with self.assertRaisesRegex(ValueError, "linux-amd64 ELF"):
                direct._server_artifacts(origin, None, "x86_64")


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

    def test_window_selection_runs_only_requested_coordinates_with_preflights(self):
        windows = [
            row
            for row in build_plan()["windows"]
            if row["profileID"] != "direct" and row["executionRound"] == 1
        ]
        first = windows[1]
        second = next(row for row in windows if row["groupID"] != first["groupID"])
        selected = direct._window_ids([second["windowID"], first["windowID"]])
        queue, skipped = direct._planned_proxy_queue(
            ("js", "mixed"), 1, preflight_only=False, window_ids=selected
        )
        self.assertEqual(skipped, [])
        self.assertEqual(
            queue,
            [
                (preflight, row["profileID"], row["processingMode"], row["groupID"], 1)
                for row in (first, second)
                for preflight in (True, False)
            ],
        )

    def test_window_selection_rejects_ambiguous_or_retired_windows(self):
        for invalid in (None, {}, [], [42], ["direct::js"] * 2):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(ValueError, "--window-selection"),
            ):
                direct._window_ids(invalid)
        for invalid in ("direct::js", "vless-v2ray-h2-plain::js", "vless::mixed"):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(ValueError, "outside the selected plan"),
            ):
                direct._planned_proxy_queue(
                    ("js",), 1, preflight_only=False, window_ids={invalid}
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

    def test_staging_only_materializes_explicit_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "official"
            source.mkdir()
            names = {"caddy", "mihomo", "xray", "peer-build.json", "tuic-server"}
            for name in names:
                (source / name).write_text(name)
            inventory = proxy.artifact_inventory(source)
            staged = root / "staged"
            selected_names = names - {"tuic-server"}
            direct.mac_full_runtime.stage_peer_artifacts(
                source,
                staged,
                expected_inventory=inventory,
                selected_names=selected_names,
            )
            self.assertEqual(
                proxy.artifact_inventory(staged),
                {name: inventory[name] for name in selected_names},
            )

            full = root / "full"
            direct.mac_full_runtime.stage_peer_artifacts(
                source, full, expected_inventory=inventory
            )
            self.assertEqual(proxy.artifact_inventory(full), inventory)

    def test_staging_still_checks_unselected_artifacts(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "official"
            source.mkdir()
            (source / "mihomo").write_text("selected")
            unused = source / "tuic-server"
            unused.write_text("unselected")
            inventory = proxy.artifact_inventory(source)

            def stage(destination):
                direct.mac_full_runtime.stage_peer_artifacts(
                    source,
                    destination,
                    expected_inventory=inventory,
                    selected_names={"mihomo"},
                )

            (source / "additional").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "inventory changed"):
                stage(root / "extra")
            (source / "additional").unlink()

            unused.unlink()
            unused.mkdir()
            with self.assertRaisesRegex(ValueError, "regular input files"):
                stage(root / "shape")
            unused.rmdir()
            unused.touch()
            with self.assertRaisesRegex(ValueError, "bounded executable input size"):
                stage(root / "size")

            unused.write_text("changed digest")
            with self.assertRaisesRegex(ValueError, "changed while staging"):
                stage(root / "digest")


class NativeHttpRetryTests(unittest.TestCase):
    js = (False, "test-proxy", "js", 2, 1)
    mixed = (False, "test-proxy", "mixed", 2, 1)
    later = (False, "later-proxy", "js", 7, 2)

    @staticmethod
    def measurement(*, terminal=False, performance_passed=True, valid=True):
        gates = {
            name: {"status": "PASS"}
            for name in ("input", "identity", "lifecycle", "cleanup")
        }
        if not valid:
            gates["input"]["status"] = "FAIL"
        gates["tcpIntegrity"] = {"status": "FAIL" if terminal else "PASS"}
        gates["performance"] = {"status": "PASS" if performance_passed else "FAIL"}
        passed = all(gate["status"] == "PASS" for gate in gates.values())
        return {
            "preflightOnly": False,
            "executionStatus": "MEASURED",
            "formalGatePassed": passed,
            "acceptance": {"status": "PASS" if passed else "FAIL", "gates": gates},
            "isolation": {"restored": True},
            "driver": {
                "client": {
                    "httpFlows": [
                        {
                            "terminalErrorCount": int(terminal),
                            "lastTerminalObservation": {
                                "protocolComplete": not terminal,
                            },
                        },
                    ],
                },
            },
        }

    def test_clean_retry_keeps_original_failure_and_applies_performance_gate(self):
        for performance_passed in (True, False):
            with self.subTest(performance_passed=performance_passed):
                self.assert_clean_retry(performance_passed)

    def assert_clean_retry(self, performance_passed):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("builtins.print"),
        ):
            root = Path(directory)
            first = self.measurement(terminal=True)
            retry = self.measurement(performance_passed=performance_passed)
            pending = [
                (self.js, first),
                (self.js, retry),
                (self.mixed, self.measurement()),
            ]

            def execute(path, coordinate):
                expected, result = pending.pop(0)
                self.assertEqual(coordinate, expected)
                path.mkdir()
                (path / "run-report.json").write_text(json.dumps(result))
                if path.name.endswith("-http-retry"):
                    saved = json.loads((root / "summary.json").read_text())
                    self.assertEqual(len(saved), 1)
                    self.assertFalse(saved[0]["formalGatePassed"])
                    self.assertEqual(saved[0]["httpPrematureTerminations"], 1)
                return result

            rows = []
            self.assertEqual(
                direct._run_queue(root, [self.js, self.mixed], rows, execute),
                0 if performance_passed else 1,
            )
            self.assertEqual(pending, [])
            self.assertEqual(len(rows), 2)
            self.assertTrue(rows[0]["window"].endswith("-http-retry"))
            self.assertEqual(rows[0]["formalGatePassed"], performance_passed)
            self.assertIs(rows[0]["httpRetry"]["repeated"], False)
            first_summary = rows[0]["httpRetry"]["firstAttempt"]
            self.assertFalse(first_summary["formalGatePassed"])
            self.assertTrue(
                (root / first_summary["window"] / "run-report.json").is_file()
            )
            self.assertEqual(
                direct._resume_passes(rows, [self.js, self.mixed]),
                rows if performance_passed else [rows[1]],
            )

    def test_repeated_termination_stops_before_the_next_window(self):
        with tempfile.TemporaryDirectory() as directory, patch("builtins.print"):
            root = Path(directory)
            execute = Mock(
                side_effect=[
                    self.measurement(terminal=True),
                    self.measurement(terminal=True),
                ]
            )
            rows = []
            queue = [self.js, self.mixed, self.later]
            self.assertEqual(direct._run_queue(root, queue, rows, execute), 1)
            self.assertEqual(
                [call.args[1] for call in execute.call_args_list],
                [self.js, self.js],
            )
            self.assertIs(rows[0]["httpRetry"]["repeated"], True)
            self.assertFalse(rows[0]["formalGatePassed"])
            self.assertEqual(len(rows), 1)
            next_execute = Mock(return_value=self.measurement())
            resumed = direct._resume_passes(rows, queue)
            resumed_root = root / "resumed"
            resumed_root.mkdir()
            self.assertEqual(
                direct._run_queue(resumed_root, queue, resumed, next_execute), 0
            )
            self.assertEqual(
                [call.args[1] for call in next_execute.call_args_list],
                [self.js, self.mixed, self.later],
            )

    def test_invalid_attempt_stops_without_more_retries_or_windows(self):
        for failure_on_retry in (False, True):
            with (
                self.subTest(failure_on_retry=failure_on_retry),
                tempfile.TemporaryDirectory() as directory,
                patch("builtins.print"),
            ):
                rows = []
                invalid = self.measurement(terminal=True, valid=False)
                execute = Mock(
                    side_effect=[self.measurement(terminal=True), invalid]
                    if failure_on_retry
                    else [invalid]
                )
                self.assertEqual(
                    direct._run_queue(
                        Path(directory), [self.js, self.mixed], rows, execute
                    ),
                    1,
                )
                self.assertEqual(execute.call_count, 2 if failure_on_retry else 1)
                self.assertFalse(rows[0]["measurementComplete"])
                if failure_on_retry:
                    self.assertIsNone(rows[0]["httpRetry"]["repeated"])
                else:
                    self.assertNotIn("httpRetry", rows[0])


class OriginClockForwardTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("unused-window")
        self.manifest = {
            "runID": "clock-forward-test",
            "businessOriginIPv4": {"hit": "192.0.2.31", "miss": "192.0.2.32"},
            "origins": [
                {
                    "cnBranch": "miss",
                    "controlAddress": "192.0.2.32:28201",
                    "controlToken": "miss-fixture",
                },
                {
                    "cnBranch": "hit",
                    "controlAddress": "192.0.2.31:28200",
                    "controlToken": "hit-fixture",
                },
            ],
        }
        self.vm_config = {
            "management": {"ipv4": "198.51.100.20"},
            "ssh": "test-vm",
        }
        self.reservations = [MagicMock(), MagicMock()]
        self.connections = [Mock(), Mock()]
        for reservation, port, connection in zip(
            self.reservations, (41001, 41002), self.connections, strict=True
        ):
            reservation.__enter__.return_value.getsockname.return_value = (
                "127.0.0.1",
                port,
            )
            response = connection.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"run_id":"clock-forward-test"}'
        self.enterContext(
            patch.object(direct.socket, "socket", side_effect=self.reservations)
        )
        self.http = self.enterContext(
            patch.object(
                direct.http.client, "HTTPConnection", side_effect=self.connections
            )
        )
        self.owned_process = self.enterContext(patch.object(direct, "OwnedProcess"))
        self.record = {}

    def forwards(self):
        return direct._origin_clock_forwards(
            self.root, self.manifest, self.vm_config, self.record
        )

    def test_uses_two_owned_loopbacks_in_branch_order_and_cleans_up(self):
        owner = self.owned_process.return_value
        with self.forwards() as endpoints:
            self.assertEqual(endpoints, ("127.0.0.1:41001", "127.0.0.1:41002"))
            argv, log, record = self.owned_process.call_args.args
            self.assertEqual(argv[:3], ["ssh", "-T", "-N"])
            self.assertIn("HostName=198.51.100.20", argv)
            self.assertEqual(argv[-1], "test-vm")
            self.assertEqual(
                [argv[i + 1] for i, arg in enumerate(argv) if arg == "-L"],
                [
                    "127.0.0.1:41001:192.0.2.31:28200",
                    "127.0.0.1:41002:192.0.2.32:28201",
                ],
            )
            self.assertEqual(log, self.root / "clock-forward.log")
            self.assertIs(record, self.record)
            self.assertTrue(record["ready"])
            self.assertEqual(
                self.http.call_args_list,
                [call(endpoint, timeout=0.5) for endpoint in endpoints],
            )
            for branch, reservation, connection in zip(
                ("hit", "miss"), self.reservations, self.connections, strict=True
            ):
                reservation.__enter__.return_value.bind.assert_called_once_with(
                    ("127.0.0.1", 0)
                )
                reservation.__exit__.assert_called_once_with(None, None, None)
                connection.request.assert_called_once_with(
                    "GET",
                    "/v1/clock",
                    headers={
                        "Authorization": f"Bearer {branch}-fixture",
                        "Connection": "close",
                    },
                )
                connection.close.assert_called_once_with()
            owner.__exit__.assert_not_called()
        owner.__exit__.assert_called_once_with(None, None, None)

    def test_rejects_unexpected_origin_and_cleans_up_before_yielding(self):
        self.connections[
            1
        ].getresponse.return_value.read.return_value = b'{"run_id":"another-run"}'
        with self.assertRaisesRegex(ValueError, "expected origin"), self.forwards():
            self.fail("unexpected origin must prevent readiness")
        self.assertNotIn("ready", self.record)
        self.owned_process.return_value.__exit__.assert_called_once()
        for connection in self.connections:
            connection.close.assert_called_once_with()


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
