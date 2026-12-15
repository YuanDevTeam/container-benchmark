"""Offline regressions for device checkpoint binding, weak namespaces and retries."""

from __future__ import annotations

import hashlib
import json
import platform as host_platform
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from container_benchmark import (
    android_matrix,
    device_window,
    mac_full_runtime,
    macos_ne_direct,
    matrix,
    windows_uwp_lab,
)
from container_benchmark.inputs import save, sha256
from container_benchmark.mac_full_plan import (
    ANDROID_PACKET_PATH,
    PACKET_PATH,
    WINDOWS_PACKET_PATH,
    build_plan,
)
from container_benchmark.native_load_generator_build import COMMON, shared_sources
from container_benchmark.paths import FIXTURE_ROOT
from container_benchmark.peer_binary_cache import source_files


def _arm64_elf(payload: bytes) -> bytes:
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = (183).to_bytes(2, "little")
    return bytes(header) + payload


def _clean_identity(path: Path, commit: str, *, dirty: bool = False) -> dict:
    return {
        "path": str(path),
        "commit": commit,
        "dirty": dirty,
        "lockfile_sha256": "1" * 64,
    }


def _write_geo(root: Path, version: bytes = b"v1") -> Path:
    geo = root / "geodata"
    geo.mkdir(exist_ok=True)
    (geo / "geoip.dat").write_bytes(b"geoip-" + version)
    (geo / "geosite.dat").write_bytes(b"geosite-" + version)
    return geo


def _write_origin_build(root: Path, payload: bytes = b"origin-v1") -> Path:
    binary = root / "mac-full-origin"
    binary.write_bytes(payload)
    record = root / "origin-build.json"
    save(
        record,
        {
            "binaryPath": str(binary),
            "binarySHA256": sha256(binary),
            "sources": source_files(FIXTURE_ROOT / "mac_full_origin"),
            "builderJoinedBeforeLoad": True,
        },
    )
    return record


def _write_reference_build(root: Path, payload: bytes = b"ref-v1") -> Path:
    binary = root / "vole-load-generator-linux"
    binary.write_bytes(payload)
    record = root / "reference-build.json"
    save(
        record,
        {
            "binaryPath": str(binary),
            "binarySHA256": sha256(binary),
            "builderJoinedBeforeLoad": True,
        },
    )
    return record


def _write_peers(root: Path, payload: bytes = b"v1") -> Path:
    peers = root / "peers"
    peers.mkdir(exist_ok=True)
    for name in ("mihomo", "xray"):
        (peers / name).write_bytes(_arm64_elf(name.encode() + payload))
    return peers


def _write_msix(
    lab_root: Path,
    version: str,
    core_commit: str,
    dll_bytes: bytes = b"vole-dll-v1",
) -> tuple[Path, Path]:
    packages = lab_root / "packages"
    packages.mkdir(parents=True, exist_ok=True)
    archive = packages / f"{windows_uwp_lab.PACKAGE_NAME}_{version}_x64.msix"
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
        f'<Identity Name="{windows_uwp_lab.PACKAGE_NAME}" '
        f'Version="{version}" ProcessorArchitecture="x64" />'
        "</Package>"
    )
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("AppxManifest.xml", manifest)
        bundle.writestr("vole.dll", dll_bytes)
    receipt = packages / f"{windows_uwp_lab.PACKAGE_NAME}_{version}_x64.msix.json"
    save(
        receipt,
        {
            "coreSHA256": hashlib.sha256(dll_bytes).hexdigest(),
            "packageSHA256": sha256(archive),
            "coreCommit": core_commit,
            "target": "x86_64-pc-windows-msvc",
            "features": "ffi,windows-uwp,interop-test,interop-test-hy2-hop",
        },
    )
    return archive, receipt


def _http_report(
    window: dict,
    *,
    preflight: bool = False,
    passed: bool = True,
    terminal_errors: int = 0,
) -> dict:
    gates = {
        name: {"status": "PASS"}
        for name in ("input", "identity", "lifecycle", "cleanup", "performance")
    }
    gates["tcpIntegrity"] = {"status": "FAIL" if terminal_errors else "PASS"}
    if not passed and not terminal_errors:
        gates["performance"]["status"] = "FAIL"
    return {
        "windowID": window["windowID"],
        "preflightOnly": preflight,
        "executionStatus": "DIAGNOSTIC" if preflight else "MEASURED",
        "formalGatePassed": passed,
        "diagnosticCheck": {"passed": passed} if preflight else None,
        "isolation": {"restored": True},
        "acceptance": {
            "accepted": passed,
            "status": "PASS_DEFAULT" if passed else "FAIL",
            "measurementComplete": True,
            "gates": gates,
        },
        "driver": {
            "client": {
                "httpFlows": [
                    {
                        "terminalErrorCount": terminal_errors,
                        "lastTerminalObservation": {
                            "protocolComplete": terminal_errors == 0
                        },
                    }
                ]
            }
        },
    }


class DeviceBindingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.core = self.root / "Vole"
        self.core.mkdir()
        self.benchmark = self.root / "benchmark"
        self.benchmark.mkdir()
        (self.benchmark / "conclusions").mkdir()
        self.core_commit = "a" * 40
        self.bench_commit = "b" * 40
        self.core_dirty = False
        self.shared = shared_sources(COMMON)
        self.fixture_sources = {"src/" + k: v for k, v in self.shared.items()}

    def _source_identity(self, path):
        resolved = Path(path).resolve()
        if resolved == self.core:
            return _clean_identity(self.core, self.core_commit, dirty=self.core_dirty)
        return _clean_identity(self.benchmark, self.bench_commit)

    def _android_fixture(self):
        apk = self.root / "app.apk"
        apk.write_bytes(b"apk-v1")
        udp = self.root / "udp-pub"
        udp.write_bytes(b"udp-v1")
        realm = self.root / "realm-pub"
        realm.write_bytes(b"realm-v1")
        app_build = self.root / "app-build.json"

        def write_app(core_sha="c" * 64):
            save(
                app_build,
                {
                    "kind": "android-matrix",
                    "profile": "release",
                    "source": self._source_identity(self.core),
                    "benchmarkSource": self._source_identity(self.benchmark),
                    "builderJoinedBeforeLoad": True,
                    "binaryPath": str(apk),
                    "binarySHA256": sha256(apk),
                    "coreSHA256": core_sha,
                    "generatorSHA256": "d" * 64,
                    "sharedSources": self.shared,
                    "fixtureSources": self.fixture_sources,
                    "udpPublisher": {"binary": str(udp), "binarySHA256": sha256(udp)},
                    "realmPublisher": {
                        "binary": str(realm),
                        "binarySHA256": sha256(realm),
                    },
                },
            )

        write_app()
        origin_build = _write_origin_build(self.root)
        ref_build = _write_reference_build(self.root)
        geo = _write_geo(self.root)
        peers = _write_peers(self.root)
        options = [
            "--source",
            f"vole={self.core}",
            "--image",
            "localhost/vole-benchmark/ubuntu:img",
            "--revision",
            "rev1",
            "--serial",
            "dev1",
            "--lan",
            "192.168.10.1",
            "--phone",
            "192.168.10.2",
            "--app-build",
            str(app_build),
            "--origin-build",
            str(origin_build),
            "--geodata",
            str(geo),
            "--peer-artifacts",
            str(peers),
            "--linux-reference-build",
            str(ref_build),
        ]
        return options, write_app, apk, geo, peers, origin_build

    def test_android_resume_invalidates_same_path_input_and_build_changes(self):
        options, write_app, apk, geo, peers, _ = self._android_fixture()
        plan = build_plan(packet_path=ANDROID_PACKET_PATH)
        window = next(w for w in plan["windows"] if w["windowID"] == "vless::js")
        calls = []

        def fake_android(argv):
            out = Path(argv[argv.index("--output") + 1])
            preflight = "--preflight-only" in argv
            calls.append((preflight, out.name))
            out.mkdir(parents=True, exist_ok=True)
            save(
                out / "public-report.json",
                _http_report(window, preflight=preflight, passed=True),
            )
            return 0

        with (
            patch.object(device_window, "BENCHMARK_ROOT", self.benchmark),
            patch.object(matrix, "BENCHMARK_ROOT", self.benchmark),
            patch.object(
                device_window, "source_identity", side_effect=self._source_identity
            ),
            patch.object(mac_full_runtime, "_run_root", side_effect=Path),
            patch.object(android_matrix, "main", side_effect=fake_android),
            redirect_stdout(StringIO()),
        ):

            def run_campaign(name, resume=None, opts=None):
                argv = [
                    "--platform",
                    "android",
                    "--profile",
                    "vless",
                    "--mode",
                    "js",
                    "--root",
                    str(self.root / name),
                    *(opts if opts is not None else options),
                ]
                if resume is not None:
                    argv += ["--resume", str(resume)]
                self.assertEqual(matrix.main(argv), 0)
                return self.benchmark / "conclusions" / name / "checkpoint.json"

            cp1 = run_campaign("run1")
            self.assertEqual(len(calls), 2)

            # Reordered flags with unchanged contents reuse the passed window.
            reordered = options[2:] + options[:2]
            cp2 = run_campaign("run2", resume=cp1, opts=reordered)
            self.assertEqual(len(calls), 2)

            # Updating GeoData at the same path forces a rerun (never skips).
            (geo / "geoip.dat").write_bytes(b"geoip-v2")
            cp3 = run_campaign("run3", resume=cp2)
            self.assertEqual(len(calls), 4)

            # Updating peer artifact at the same path forces a rerun.
            (peers / "mihomo").write_bytes(_arm64_elf(b"mihomo-v2"))
            cp4 = run_campaign("run4", resume=cp3)
            self.assertEqual(len(calls), 6)

            # Rebuilding at the same path for a new Core commit forces a rerun.
            self.core_commit = "e" * 40
            apk.write_bytes(b"apk-v2")
            write_app(core_sha="f" * 64)
            cp5 = run_campaign("run5", resume=cp4)
            self.assertEqual(len(calls), 8)

            # Mutating the APK without updating its record fails before skipping.
            apk.write_bytes(b"apk-tampered")
            with self.assertRaisesRegex(ValueError, "device build does not match"):
                run_campaign("run6", resume=cp5)
            self.assertEqual(len(calls), 8)

    def test_windows_binding_checks_msix_receipt_and_payload_at_same_path(self):
        gen_bin = self.root / "vole-load-generator.exe"
        gen_bin.write_bytes(b"gen-v1")
        gen_build = self.root / "generator-build.json"
        save(
            gen_build,
            {
                "kind": "windows-uwp-native-generator",
                "profile": "release",
                "source": self._source_identity(self.core),
                "benchmarkSource": self._source_identity(self.benchmark),
                "builderJoinedBeforeLoad": True,
                "binaryPath": str(gen_bin),
                "binarySHA256": sha256(gen_bin),
                "sharedSources": self.shared,
                "fixtureSources": self.fixture_sources,
            },
        )
        lab_root = self.root / "lab"
        archive, _ = _write_msix(lab_root, "1.0.1.0", self.core_commit, b"dll-v1")
        origin_build = _write_origin_build(self.root)
        geo = _write_geo(self.root)
        options = [
            "--source",
            f"vole={self.core}",
            "--image",
            "localhost/vole-benchmark/ubuntu:img",
            "--revision",
            "rev1",
            "--package-version",
            "1.0.1.0",
            "--system-dns",
            "192.168.1.1",
            "--origin-build",
            str(origin_build),
            "--generator-build",
            str(gen_build),
            "--geodata",
            str(geo),
            "--lab-root",
            str(lab_root),
        ]
        direct_window = build_plan(packet_path=WINDOWS_PACKET_PATH)["windows"][0]

        with (
            patch.object(device_window, "BENCHMARK_ROOT", self.benchmark),
            patch.object(
                device_window, "source_identity", side_effect=self._source_identity
            ),
            patch.object(host_platform, "system", return_value="Darwin"),
        ):
            bind_v1 = device_window.device_binding("windows-uwp", options)(
                direct_window
            )
            # Updating the MSIX + receipt in place at the same path changes the binding.
            _write_msix(lab_root, "1.0.1.0", self.core_commit, b"dll-v2")
            bind_v2 = device_window.device_binding("windows-uwp", options)(
                direct_window
            )
            self.assertNotEqual(bind_v1["coreSHA256"], bind_v2["coreSHA256"])
            self.assertNotEqual(bind_v1["inputs"], bind_v2["inputs"])

            # Tampering the MSIX without updating its receipt fails closed.
            archive.write_bytes(b"corrupt")
            with self.assertRaises((ValueError, zipfile.BadZipFile)):
                device_window.device_binding("windows-uwp", options)

    def test_macos_binding_checks_ne_generator_origin_geo_and_weak_kernel(self):
        host = self.root / "VoleMacNETest"
        host.write_bytes(b"host-v1")
        ext = self.root / "VoleMacNEProvider"
        ext.write_bytes(b"ext-v1")
        gen = self.root / "vole-load-generator"
        gen.write_bytes(b"gen-v1")
        origin = self.root / "mac-full-origin"
        origin.write_bytes(_arm64_elf(b"origin-v1"))
        geo = _write_geo(self.root)
        weak_kernel = self.root / "kernel.json"
        weak_kernel.write_text('{"release":"7.3.8"}')
        ne_build = self.root / "ne-build.json"
        gen_build = self.root / "gen-build.json"
        save(
            ne_build,
            {
                "kind": "macos-ne-test-app",
                "unsigned": False,
                "joined": True,
                "httpDiagnostics": False,
                "diagnosticSymbols": False,
                "source": self._source_identity(self.core),
                "benchmarkSource": self._source_identity(self.benchmark),
                "binaryPath": str(ext),
                "binarySHA256": sha256(ext),
                "hostPath": str(host),
                "hostSHA256": sha256(host),
            },
        )
        save(
            gen_build,
            {
                "profile": "release",
                "builderJoinedBeforeLoad": True,
                "source": self._source_identity(self.core),
                "benchmarkSource": self._source_identity(self.benchmark),
                "h2Source": "h2-v1",
                "binaryPath": str(gen),
                "binarySHA256": sha256(gen),
            },
        )
        options = [
            "--source",
            str(self.core),
            "--host",
            str(host),
            "--ne-build",
            str(ne_build),
            "--generator-build",
            str(gen_build),
            "--origin",
            str(origin),
            "--assets",
            str(geo),
            "--apple-container-image",
            "localhost/vole-benchmark/ubuntu:" + "0" * 64,
            "--revision",
            "rev1",
            "--weak-kernel",
            str(weak_kernel),
        ]
        direct_window = build_plan(packet_path=PACKET_PATH, weak_network=True)[
            "windows"
        ][0]
        with (
            patch.object(device_window, "BENCHMARK_ROOT", self.benchmark),
            patch.object(macos_ne_direct, "BENCHMARK_ROOT", self.benchmark),
            patch.object(
                device_window, "source_identity", side_effect=self._source_identity
            ),
            patch.object(
                macos_ne_direct, "source_identity", side_effect=self._source_identity
            ),
            patch.object(macos_ne_direct, "h2_source", return_value="h2-v1"),
        ):
            bind_v1 = device_window.device_binding("macos", options, weak=True)(
                direct_window
            )
            weak_kernel.write_text('{"release":"7.3.9"}')
            bind_v2 = device_window.device_binding("macos", options, weak=True)(
                direct_window
            )
            self.assertNotEqual(bind_v1["inputs"], bind_v2["inputs"])

            # Mutating the NE binary fails closed before resume can skip anything.
            ext.write_bytes(b"ext-tampered")
            with self.assertRaisesRegex(ValueError, "differs from its build record"):
                device_window.device_binding("macos", options, weak=True)


class MacOSMatrixWeakAndRetryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.bench = self.root / "benchmark"
        (self.bench / "conclusions").mkdir(parents=True)
        self.binding = {
            "inputs": "i" * 64,
            "coreCommit": "a" * 40,
            "coreSHA256": "b" * 64,
            "benchmarkCommit": "c" * 40,
        }

    def test_weak_campaigns_namespace_outputs_and_allow_second_run_and_resume(self):
        plan = build_plan(packet_path=PACKET_PATH, weak_network=True)
        outcomes = [False, True, True]
        seen_weak_dirs = []

        def fake_macos(argv, *, scheduled=None, weak_conclusions=None):
            inner_root = Path(argv[argv.index("--root") + 1])
            inner_root.mkdir(parents=True)
            mode = argv[argv.index("--mode") + 1]
            profile = argv[argv.index("--profile") + 1]
            self.assertIsNotNone(weak_conclusions)
            weak_dir = Path(weak_conclusions)
            weak_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
            seen_weak_dirs.append(weak_dir)
            coord = (
                False,
                profile,
                mode,
                scheduled["groupID"],
                scheduled["executionRound"],
            )
            window = next(
                w for w in plan["windows"] if w["windowID"] == f"{profile}::{mode}"
            )
            passed = outcomes.pop(0)

            def execute(path, _coord):
                path.mkdir(parents=True)
                report = _http_report(window, preflight=False, passed=passed)
                save(path / "public-report.json", report)
                return report

            return macos_ne_direct._run_queue(
                inner_root,
                [coord],
                [],
                execute,
                weak_conclusions=weak_dir,
                allow_http_retry=scheduled is None,
            )

        with (
            patch.object(matrix, "BENCHMARK_ROOT", self.bench),
            patch.object(mac_full_runtime, "_run_root", side_effect=Path),
            patch.object(
                device_window,
                "device_binding",
                return_value=lambda w: self.binding.copy(),
            ),
            patch.object(macos_ne_direct, "main", side_effect=fake_macos),
            redirect_stdout(StringIO()),
        ):

            def launch(name, resume=None):
                argv = [
                    "--platform",
                    "macos",
                    "--weak",
                    "--profile",
                    "direct",
                    "--mode",
                    "js",
                    "--root",
                    str(self.root / name),
                    "--weak-kernel",
                    str(self.root / "kernel.json"),
                ]
                if resume is not None:
                    argv += ["--resume", str(resume)]
                return matrix.main(argv)

            # Campaign 1 fails; campaign 2 resumes and reruns the failed weak window;
            # campaign 3 runs a fresh campaign for the same window. None collide.
            self.assertEqual(launch("camp1"), 1)
            cp1 = self.bench / "conclusions" / "camp1" / "checkpoint.json"
            self.assertEqual(launch("camp2", resume=cp1), 0)
            self.assertEqual(launch("camp3"), 0)

        self.assertFalse((self.bench / "conclusions" / "r01-g01-direct-js").exists())
        self.assertEqual(
            seen_weak_dirs,
            [
                self.bench / "conclusions" / camp / "weak" / "r01-g01-direct-js"
                for camp in ("camp1", "camp2", "camp3")
            ],
        )
        for camp in ("camp1", "camp2", "camp3"):
            self.assertTrue(
                (self.bench / "conclusions" / camp / "r01-g01-direct-js.json").is_file()
            )

    def test_scheduled_macos_http_termination_retries_only_once(self):
        plan = build_plan(packet_path=PACKET_PATH)
        window = next(w for w in plan["windows"] if w["windowID"] == "direct::js")

        def run_sequence(formal_outcomes, campaign_name):
            formal_calls = []

            def fake_macos(argv, *, scheduled=None, weak_conclusions=None):
                inner_root = Path(argv[argv.index("--root") + 1])
                inner_root.mkdir(parents=True)
                preflight = "--preflight-only" in argv
                mode = argv[argv.index("--mode") + 1]
                profile = argv[argv.index("--profile") + 1]
                coord = (
                    preflight,
                    profile,
                    mode,
                    scheduled["groupID"],
                    scheduled["executionRound"],
                )

                def execute(path, coordinate):
                    path.mkdir(parents=True)
                    if coordinate[0]:
                        report = _http_report(window, preflight=True, passed=True)
                    else:
                        terminal, passed = formal_outcomes.pop(0)
                        formal_calls.append(path.name)
                        report = _http_report(
                            window,
                            preflight=False,
                            passed=passed,
                            terminal_errors=terminal,
                        )
                    save(path / "public-report.json", report)
                    return report

                return macos_ne_direct._run_queue(
                    inner_root,
                    [coord],
                    [],
                    execute,
                    weak_conclusions=weak_conclusions,
                    allow_http_retry=scheduled is None,
                )

            with (
                patch.object(matrix, "BENCHMARK_ROOT", self.bench),
                patch.object(mac_full_runtime, "_run_root", side_effect=Path),
                patch.object(
                    device_window,
                    "device_binding",
                    return_value=lambda w: self.binding.copy(),
                ),
                patch.object(macos_ne_direct, "main", side_effect=fake_macos),
                redirect_stdout(StringIO()),
            ):
                rc = matrix.main(
                    [
                        "--platform",
                        "macos",
                        "--profile",
                        "direct",
                        "--mode",
                        "js",
                        "--root",
                        str(self.root / campaign_name),
                    ]
                )
            return rc, formal_calls

        # Two consecutive HTTP early terminations followed by a clean 3rd outcome must
        # stop after the 2nd attempt and NOT execute the 3rd or credit a pass.
        repeated_outcomes = [(1, False), (1, False), (0, True)]
        rc, calls = run_sequence(repeated_outcomes, "repeated")
        self.assertEqual(rc, 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(repeated_outcomes), 1)
        checkpoint = json.loads(
            (self.bench / "conclusions" / "repeated" / "checkpoint.json").read_text()
        )
        self.assertFalse(checkpoint["windows"]["direct::js"]["passed"])

        # One HTTP early termination followed by a clean retry passes on attempt 2.
        recovered_outcomes = [(1, False), (0, True)]
        rc, calls = run_sequence(recovered_outcomes, "recovered")
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 2)
        checkpoint = json.loads(
            (self.bench / "conclusions" / "recovered" / "checkpoint.json").read_text()
        )
        self.assertTrue(checkpoint["windows"]["direct::js"]["passed"])
