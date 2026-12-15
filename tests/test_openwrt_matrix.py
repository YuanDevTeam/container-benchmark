"""OpenWrt matrix selection, packet path and restart boundaries."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark import (
    linux_compound,
    linux_matrix_tcp,
    mac_full_runtime,
    matrix,
    openwrt_egress,
    tcp_options,
)
from container_benchmark.inputs import save, sha256
from container_benchmark.linux_lan import tun_config
from container_benchmark.mac_full_acceptance import automatic_relative_min_candidates
from container_benchmark.mac_full_collect import _linux_tun_verified
from container_benchmark.mac_full_linux_reference import shared_sources
from container_benchmark.mac_full_plan import (
    LINUX_PATHS,
    OPENWRT_PACKET_PATH,
    build_plan,
    digest,
    scope_digest,
    validate_manifest,
)
from container_benchmark.matrix import _checkpoint, execute_queue
from container_benchmark.paths import FIXTURE_ROOT
from container_benchmark.peer_binary_cache import source_files
from container_benchmark.port_budget import validate_profile_ports
from container_benchmark.pressure_catalog import catalogue

if __package__:
    from . import test_mac_full_acceptance as acceptance_fixtures
else:
    import test_mac_full_acceptance as acceptance_fixtures


class RouterMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = build_plan(packet_path=OPENWRT_PACKET_PATH)

    def test_all_profiles_including_mptcp_and_brutal(self):
        rows = self.plan["windows"]
        profiles = catalogue()
        self.assertEqual(len(rows), 350)
        self.assertEqual(len(self.plan["rounds"]), 15)
        self.assertEqual(len(self.plan["groups"]), 37)
        self.assertEqual(
            {row["windowID"] for row in rows},
            {f"{key}::{mode}" for key in profiles for mode in ("js", "mixed")},
        )
        self.assertTrue(all(r["readiness"] == "runnable" for r in self.plan["rounds"]))
        self.assertEqual(len(self.plan["rounds"][12]["windowIDs"]), 4)
        for row in rows:
            validate_manifest(row)
            self.assertLessEqual(
                len(validate_profile_ports(profiles[row["profileID"]])), 50
            )
            self.assertEqual(automatic_relative_min_candidates(row), 10)
            self.assertEqual(row["workload"]["rateMbps"], 1000)
            self.assertEqual(row["workload"]["dns"]["qps"], 1000)
            self.assertEqual(row["policy"]["minimumEffectiveMbps"], 800)
            self.assertEqual(row["policy"]["maximumWeightedUDPLoss"], 0.01)

    def test_tun_requires_both_forwarding_directions_and_owner(self):
        tun = dict(
            kind=OPENWRT_PACKET_PATH,
            tunFlags=0x1001,
            autoRoute=True,
            autoDetectInterface=True,
            tunFDs=[7],
            routerPID=45,
            verification=True,
            fwForwardPackets=[1, 1, 10, 8],
            host_tun_preserved=True,
            routes_preserved=True,
            traffic_seen=True,
            packet_deltas=dict(
                rx_packets=8, tx_packets=10, rx_bytes=1024, tx_bytes=1278
            ),
        )
        run = dict(
            packetPath=OPENWRT_PACKET_PATH,
            routerTunVerified=True,
            routerTun=dict(verified=True, fds=[7], pid=45),
        )
        self.assertTrue(_linux_tun_verified(tun, run, 45, "direct"))
        self.assertFalse(_linux_tun_verified(tun, run, 46, "direct"))
        self.assertFalse(
            _linux_tun_verified(
                tun | {"fwForwardPackets": [1, 1, 10, 0]}, run, 45, "direct"
            )
        )

    def test_switch_requires_the_new_bound_socket_not_a_prior_flow(self):
        peer = ("172.31.251.3", 40622)
        row = {
            "remote": [openwrt_egress.TARGET, openwrt_egress.PORT],
            "local": list(peer),
            "mark": 1,
            "boundDevice": openwrt_egress.B,
        }
        prior = row | {"local": ["172.31.251.2", peer[1]]}
        verify = openwrt_egress._socket_proof
        self.assertEqual(verify([prior, row], openwrt_egress.B, peer), row)
        for wrong in (prior, row | {"mark": 0}, row | {"boundDevice": ""}):
            with self.assertRaises(ValueError):
                verify([wrong], openwrt_egress.B, peer)

    def test_only_mptcp_uses_mark_only_routing_on_both_cli_clients(self):
        for path in LINUX_PATHS:
            for profile in catalogue():
                tun = tun_config(profile)
                self.assertTrue(tun["auto-route"])
                if profile == tcp_options.MPTCP_PROFILE:
                    self.assertFalse(tun["auto-detect-interface"])
                    self.assertEqual(
                        linux_matrix_tcp.option_for(path, profile), "mptcp"
                    )
                else:
                    self.assertTrue(tun["auto-detect-interface"])
            self.assertEqual(
                linux_matrix_tcp.option_for(path, tcp_options.BRUTAL_PROFILE), "brutal"
            )

    def test_tcp_proof_correlates_the_owned_wan_socket_with_the_accepted_fd(self):
        for option, readback in (
            (
                "mptcp",
                dict(protocol=262, tcp_is_mptcp=1, negotiated=True, fallback=False),
            ),
            (
                "brutal",
                dict(
                    protocol=6,
                    algorithm="brutal",
                    tcp_info={"bytes_sent": 1000},
                    brutal={
                        "version": 0x020001,
                        "rate_bytes_per_second": tcp_options.BRUTAL_BPS,
                    },
                ),
            ),
        ):
            client, server = "192.168.65.10", "192.168.65.11"
            observed = dict(
                runID="run", windowID="window", client=client, port=24500, option=option
            )
            outgoing = readback | dict(local=[client, 34900], remote=[server, 24500])
            incoming = readback | dict(
                local=["::ffff:" + server, 24500], remote=["::ffff:" + client, 34900]
            )
            proof = dict(
                runID="run",
                windowID="window",
                client=client,
                server=server,
                ports=[24500],
                outgoing=observed
                | dict(sample={"status": "PASS", "sockets": [outgoing]}),
                incoming=observed
                | dict(sample={"status": "PASS", "sockets": [incoming]}),
            )
            self.assertTrue(linux_matrix_tcp.verified(proof, option))
            incoming["remote"][1] += 1
            self.assertFalse(linux_matrix_tcp.verified(proof, option))
            incoming["remote"][1] -= 1
            if option == "mptcp":
                incoming["fallback"] = True
            else:
                incoming["tcp_info"] = {"bytes_sent": 0}
            self.assertFalse(linux_matrix_tcp.verified(proof, option))

    def test_resume_only_keeps_unmodified_passed_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            args = SimpleNamespace(
                platform="openwrt-25",
                weak=False,
                stage=None,
                resume=None,
                conclusions=out,
                preflight_only=False,
                retest_passed=False,
            )
            calls = []

            def run(row, label, check):
                calls.append(label)
                report = {
                    "windowID": row["windowID"],
                    "preflightOnly": check,
                    "executionStatus": "PREFLIGHT_PASSED" if check else "MEASURED",
                    "diagnosticCheck": {"passed": check},
                    "acceptance": {"accepted": not check},
                }
                path = out / (label + ".json")
                save(path, report)
                return report, path

            binding = {"inputs": "base", "coreCommit": "a", "benchmarkCommit": "b"}

            def run_next():
                return execute_queue(
                    args,
                    self.plan,
                    self.plan["windows"][:2],
                    run,
                    lambda w: binding.copy(),
                )

            self.assertEqual(run_next(), 0)
            args.resume = out / "checkpoint.json"
            self.assertEqual(run_next(), 0)
            self.assertEqual(len(calls), 3)
            binding["coreCommit"] = "next"
            key = self.plan["windows"][0]["windowID"]
            args.impact_review = out / "scope.json"
            save(
                args.impact_review,
                {
                    "coreCommit": "next",
                    "benchmarkCommit": "b",
                    "checkpointSHA256": sha256(args.resume),
                    "reason": "Only the mixed rule path changed",
                    "unaffectedWindowIDs": [key],
                },
            )
            binding["inputs"] = "different-peer"
            with self.assertRaises(ValueError):
                run_next()
            binding["inputs"] = "base"
            self.assertEqual(run_next(), 0)
            self.assertEqual(
                [name for name in calls[3:] if not name.endswith("-check")], [calls[2]]
            )
            args.impact_review = None
            self.assertEqual(run_next(), 0)
            self.assertEqual(len(calls), 5)
            save(out / (calls[-1] + ".json"), {})
            with self.assertRaises(ValueError):
                _checkpoint(args, self.plan)

    def test_linux_resume_binds_stage_and_verifies_geodata_content(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        bench = root / "benchmark"
        (bench / "conclusions").mkdir(parents=True)
        core_src = root / "Vole"
        core_src.mkdir()
        core_id = {"path": str(core_src), "commit": "a" * 40, "dirty": False}
        bench_id = {"path": str(bench), "commit": "b" * 40, "dirty": False}

        def fake_identity(path):
            return core_id if Path(path).resolve() == core_src else bench_id

        core_bin = root / "vole-cli"
        core_bin.write_bytes(b"vole-v1")
        driver_bin = root / "driver"
        driver_bin.write_bytes(b"driver-v1")
        origin_bin = root / "origin"
        origin_bin.write_bytes(b"origin-v1")
        ref_bin = root / "ref"
        ref_bin.write_bytes(b"ref-v1")
        core_build = root / "core-build.json"
        driver_build = root / "driver-build.json"
        origin_build = root / "origin-build.json"
        ref_build = root / "ref-build.json"
        image = "localhost/vole-benchmark/ubuntu:img"
        router_image = "localhost/vole-benchmark/openwrt:img"
        save(
            core_build,
            {
                "kind": "openwrt-musl-vole-cli",
                "source": core_id,
                "image": image,
                "binaryPath": str(core_bin),
                "binarySHA256": sha256(core_bin),
                "builderJoinedBeforeLoad": True,
            },
        )
        save(
            driver_build,
            {
                "source": core_id,
                "executionDriver": "linux-vole",
                "binaryPath": str(driver_bin),
                "binarySHA256": sha256(driver_bin),
                "sharedSources": shared_sources(
                    FIXTURE_ROOT / "native_load_generator/src"
                ),
                "fixtureSources": source_files(FIXTURE_ROOT / "native_load_generator"),
                "builderJoinedBeforeLoad": True,
            },
        )
        save(
            origin_build,
            {
                "binaryPath": str(origin_bin),
                "binarySHA256": sha256(origin_bin),
                "sources": source_files(FIXTURE_ROOT / "mac_full_origin"),
                "builderJoinedBeforeLoad": True,
            },
        )
        save(
            ref_build,
            {
                "binaryPath": str(ref_bin),
                "binarySHA256": sha256(ref_bin),
                "builderJoinedBeforeLoad": True,
            },
        )
        assets = root / "assets"
        assets.mkdir()
        (assets / "geoip.dat").write_bytes(b"geoip-v1")
        (assets / "geosite.dat").write_bytes(b"geosite-v1")

        window = self.plan["windows"][0]
        bound = dict(window)
        bound["identity"] = {"inputsSHA256": "c" * 64}
        stage_a = acceptance_fixtures.closed_relative_stage(bound, 2)
        stage_b = acceptance_fixtures.closed_relative_stage(bound, 10)
        stage_path = root / "stage.json"
        save(stage_path, stage_a)

        calls = []

        def fake_run_window(run_root, launch, profile, mode, **kwargs):
            calls.append((launch.preflight_only, launch.stage))
            if launch.preflight_only:
                record = {
                    "windowID": window["windowID"],
                    "preflightOnly": True,
                    "executionStatus": "PREFLIGHT_PASSED",
                    "diagnosticCheck": {"passed": True},
                }
            else:
                stage = launch.stage
                record = {
                    "windowID": window["windowID"],
                    "preflightOnly": False,
                    "executionStatus": "MEASURED",
                    "acceptanceManifest": bound,
                    "acceptance": {
                        "accepted": True,
                        "status": "PASS_RELATIVE" if stage else "PASS_DEFAULT",
                        "windowID": window["windowID"],
                        "scopeSHA256": scope_digest(bound),
                        "stage": stage,
                    },
                }
            save(launch.conclusions / (run_root.name + ".json"), record)
            return record

        common = [
            "--platform",
            "openwrt-25",
            "--profile",
            "direct",
            "--mode",
            "js",
            "--source",
            f"vole={core_src}",
            "--image",
            image,
            "--router-image",
            router_image,
            "--assets",
            str(assets),
            "--revision",
            "rev-1",
            "--core-build",
            str(core_build),
            "--driver-build",
            str(driver_build),
            "--origin-build",
            str(origin_build),
            "--reference-build",
            str(ref_build),
        ]

        with (
            patch.object(matrix, "BENCHMARK_ROOT", bench),
            patch.object(linux_compound, "BENCHMARK_ROOT", bench),
            patch.object(linux_compound, "source_identity", side_effect=fake_identity),
            patch.object(mac_full_runtime, "_run_root", side_effect=Path),
            patch.object(linux_compound.ownership, "initialize"),
            patch.object(linux_compound.ownership, "cleanup", return_value=[]),
            patch.object(linux_compound, "run_window", side_effect=fake_run_window),
            redirect_stdout(StringIO()),
        ):

            def launch(name, *, resume=None, stage=None):
                argv = [*common, "--root", str(root / name)]
                if resume is not None:
                    argv += ["--resume", str(resume)]
                if stage is not None:
                    argv += ["--stage", str(stage)]
                self.assertEqual(matrix.main(argv), 0)
                return bench / "conclusions" / name / "checkpoint.json"

            # Run 1 with stage A -> preflight + formal(stage A).
            cp1 = launch("run1", stage=stage_path)
            self.assertEqual(calls, [(True, None), (False, stage_a)])
            state = json.loads(cp1.read_text())
            self.assertEqual(
                state["windows"][window["windowID"]]["stageSHA256"], digest(stage_a)
            )

            # Run 2 with identical stage A & GeoData -> skips both preflight and formal.
            cp2 = launch("run2", resume=cp1, stage=stage_path)
            self.assertEqual(len(calls), 2)

            # Run 3 removes --stage -> must rerun formal, reuse preflight.
            cp3 = launch("run3", resume=cp2)
            self.assertEqual(calls[2:], [(False, None)])

            # Run 4 switches to stage B -> must rerun formal, reuse preflight.
            save(stage_path, stage_b)
            cp4 = launch("run4", resume=cp3, stage=stage_path)
            self.assertEqual(calls[3:], [(False, stage_b)])

            # Mutating GeoData content while keeping --revision unchanged forces rerun.
            (assets / "geoip.dat").write_bytes(b"geoip-v2")
            cp5 = launch("run5", resume=cp4, stage=stage_path)
            self.assertEqual(calls[4:], [(True, None), (False, stage_b)])

            # Corrupted (empty) GeoData fails closed before reusing passes.
            (assets / "geosite.dat").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "geosite.dat and geoip.dat"):
                launch("run6", resume=cp5, stage=stage_path)
            self.assertEqual(len(calls), 6)

            # Unsupported platforms reject --stage instead of silently ignoring it.
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                matrix.main(
                    [
                        "--platform",
                        "macos",
                        "--profile",
                        "direct",
                        "--mode",
                        "js",
                        "--stage",
                        str(stage_path),
                    ]
                )
