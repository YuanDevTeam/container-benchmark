"""Synthetic Windows candidate receipts. No device, Docker or network access."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from container_benchmark import mac_full_collect, mac_full_runtime, matrix
from container_benchmark import windows_uwp_compound as windows
from container_benchmark.mac_full_plan import WINDOWS_PACKET_PATH, digest

if __package__:
    from . import test_mac_full_acceptance as fixtures
else:
    import test_mac_full_acceptance as fixtures


class WindowsStageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "stage.json"
        self.bound = fixtures.example_manifest(packet_path=WINDOWS_PACKET_PATH)
        self.bound["comparisonContext"]["environmentIdentity"] = "c" * 64
        self.bound["actualExecutionContext"] = {}
        self.stage = fixtures.closed_relative_stage(self.bound)
        self.path.write_text(json.dumps(self.stage))

    def test_stage_is_one_formal_supported_window(self):
        for options in (
            ["--profile", "direct"],
            ["--profile", "direct", "--mode", "js", "--preflight-only"],
            ["--profile", "direct", "--mode", "js", "--build-generator"],
            ["--profile", "vless-tcp-plain-mptcp", "--mode", "mixed"],
        ):
            with (
                self.subTest(options=options),
                redirect_stderr(StringIO()),
                patch.object(matrix, "device") as run,
                self.assertRaises(SystemExit),
            ):
                matrix.main(
                    ["--platform", "windows-uwp", "--stage", str(self.path), *options]
                )
            run.assert_not_called()
        with self.assertRaises(ValueError):
            windows.read_stage(
                self.path, self.bound | {"windowID": "vless-test::mixed"}
            )

    def test_stage_needs_independent_closed_production_receipts(self):
        cases = (
            {"auditSHA256": "0" * 64},
            {"optimizationCandidateCount": 10},
            fixtures.closed_relative_stage(self.bound, 9, close_early=False),
        )
        for changes in cases:
            self.path.write_text(json.dumps(self.stage | changes))
            with self.assertRaises(ValueError):
                windows.read_stage(self.path, self.bound)
        for target, changes in (
            ("candidate", {"targetWindowID": "other::js"}),
            ("candidate", {"runKind": "repeat"}),
            ("candidate", {"parentBuildIdentity": ""}),
            ("proof", {"ownersClosed": False}),
            (
                "proof",
                {
                    "reportSHA256": self.stage["attempts"][1]["closedWindow"][
                        "reportSHA256"
                    ]
                },
            ),
        ):
            stage = fixtures.closed_relative_stage(self.bound)
            row = stage["attempts"][0]
            (row if target == "candidate" else row["closedWindow"]).update(changes)
            stage["auditSHA256"] = digest(
                {
                    k: stage[k]
                    for k in (
                        "schemaVersion",
                        "workloadVersion",
                        "windowID",
                        "scopeSHA256",
                        "attempts",
                        "closure",
                    )
                }
            )
            self.path.write_text(json.dumps(stage))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                windows.read_stage(self.path, self.bound)

    def finalize(self, root, stage, *, high_loss=False, environment="c" * 64):
        evidence = fixtures.closed_evidence(
            self.bound, http_cell_bytes=140625000 if high_loss else 87500000
        )
        evidence["identity"].update(
            platform="Windows",
            packetPath=WINDOWS_PACKET_PATH,
            freshProvider=True,
            freshSessionHost=True,
            vpnSessionContinuous=True,
            nativeExecutionVerified=True,
        )
        evidence["lifecycle"]["coreExited"] = True
        if high_loss:
            for cell in evidence["udpCells"]:
                cell.update(
                    uniqueValidReceivedPackets=156250,
                    activeUniqueValidReceivedPackets=156250,
                    activeUniqueValidBytes=156250 * 1200,
                )
        record = {
            "executionStatus": "MEASURED",
            "preflightOnly": False,
            "isolation": {"restored": True},
            "environment": {"environmentIdentity": environment},
            "origins": {
                "hit": {"joined": True, "serverCleanup": {"joined": True}},
                "miss": {"joined": True},
            },
            "build": {},
            "driverProcess": {"joined": True, "processGroupEmpty": True},
            "driver": {
                "packetPath": WINDOWS_PACKET_PATH,
                "deviceLifecycle": evidence["lifecycle"],
            },
            "peer": {"joined": True},
            "reference": fixtures.reference_for(self.bound),
        }
        (root / "inputs").mkdir(parents=True)
        with (
            patch.object(
                mac_full_collect, "bind_window", return_value=deepcopy(self.bound)
            ),
            patch.object(mac_full_collect, "collect", return_value=evidence),
        ):
            mac_full_runtime.finalize_window(
                root,
                {"runID": "new", "path": WINDOWS_PACKET_PATH},
                {
                    "acceptanceManifest": self.bound,
                    "workloadVersion": self.bound["workloadVersion"],
                },
                record,
                "a" * 64,
                stage=stage,
            )
        return record

    def test_final_verdict_and_public_receipt_use_the_same_stage(self):
        for count, high_loss, minimum, loss in (
            (2, False, 390, 0.028),
            (9, False, 390, 0.028),
            (10, True, 325, None),
        ):
            root = self.root / str(count)
            stage = fixtures.closed_relative_stage(self.bound, count)
            record = self.finalize(root, stage, high_loss=high_loss)
            self.assertTrue(record["formalGatePassed"])
            report = json.loads((root / "public-report.json").read_text())
            self.assertEqual(windows.report_stage_digest(report), digest(stage))
            with self.assertRaises(ValueError):
                windows.report_stage_digest(report | {"executionStatus": "ERROR"})
            self.assertEqual(report["acceptance"]["status"], "PASS_RELATIVE")
            relative = report["acceptance"]["performance"]["relative"]
            self.assertEqual(relative["minimumEffectiveMbps"], minimum)
            self.assertEqual(relative["maximumWeightedUDPLoss"], loss)
        strict = self.finalize(self.root / "strict", None)
        self.assertFalse(strict["formalGatePassed"])
        self.assertIsNone(windows.report_stage_digest(strict))

    def test_changed_environment_or_scope_rejects_after_private_cleanup(self):
        for change in ("environment", "inputs"):
            root = self.root / change
            if change == "inputs":
                self.bound["identity"]["inputsSHA256"] = "e" * 64
            with self.assertRaisesRegex(ValueError, "measured Windows scope"):
                self.finalize(
                    root,
                    self.stage,
                    environment=("d" if change == "environment" else "c") * 64,
                )
            self.assertFalse((root / "inputs").exists())
            report = json.loads((root / "public-report.json").read_text())
            self.assertFalse(report["acceptance"]["accepted"])
            self.assertEqual(report["acceptance"]["status"], "INVALID_STAGE")

    def test_dispatch_and_resume_bind_content_without_repeating_preflight(self):
        (self.root / "conclusions").mkdir()
        calls = []
        plan = {
            "windows": [self.bound],
            "rounds": [],
            "workloadVersion": self.bound["workloadVersion"],
            "scheduleVersion": 1,
        }

        def run(args):
            calls.append((args.preflight_only, args.stage))
            args.output.mkdir()
            if args.preflight_only:
                record = {
                    "windowID": self.bound["windowID"],
                    "preflightOnly": True,
                    "executionStatus": "DIAGNOSTIC",
                    "diagnosticCheck": {"passed": True},
                }
                (args.output / "public-report.json").write_text(json.dumps(record))
                return record
            return self.finalize(args.output, args.stage)

        def launch(name, previous=None):
            args = [
                "--platform",
                "windows-uwp",
                "--profile",
                self.bound["profileID"],
                "--mode",
                "js",
                "--root",
                str(self.root / name),
                "--stage",
                str(self.path),
            ]
            for field in (
                "source",
                "image",
                "origin-build",
                "generator-build",
                "geodata",
                "revision",
                "lab-root",
                "package-version",
                "system-dns",
            ):
                args += ["--" + field, "fixture"]
            if previous:
                args += ["--resume", str(previous)]
            self.assertEqual(matrix.main(args), 0)
            return self.root / "conclusions" / name / "checkpoint.json"

        with (
            patch.object(matrix, "BENCHMARK_ROOT", self.root),
            patch.object(matrix, "build_plan", return_value=plan),
            patch.object(windows, "build_plan", return_value=plan),
            patch(
                "container_benchmark.windows_private.private_windows_path",
                side_effect=Path,
            ),
            patch.object(windows.device_window, "core_source", side_effect=Path),
            patch.object(
                windows.device_window,
                "device_binding",
                return_value=lambda w: {
                    "inputs": "stage-fixture",
                    "coreCommit": "a" * 40,
                    "coreSHA256": "b" * 64,
                    "benchmarkCommit": "c" * 40,
                },
            ),
            patch.object(windows.device_window, "device_summary", return_value={}),
            patch.object(windows, "run_window", side_effect=run),
            redirect_stdout(StringIO()),
        ):
            first = launch("first")
            self.assertEqual(calls, [(True, None), (False, self.stage)])
            second = launch("same", first)
            self.assertEqual(len(calls), 2)
            newer = fixtures.closed_relative_stage(self.bound, 10)
            self.path.write_text(json.dumps(newer))
            last = launch("changed", second)
            self.assertEqual(calls[2:], [(False, newer)])
            state = json.loads(last.read_text())
            state["windows"][self.bound["windowID"]]["stageSHA256"] = digest(self.stage)
            last.write_text(json.dumps(state))
            with self.assertRaisesRegex(ValueError, "checkpoint candidate stage"):
                launch("wrong", last)
