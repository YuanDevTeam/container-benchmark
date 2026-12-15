"""Production CLI builds use the selected source and isolated native cache."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

from container_benchmark import core_vole_adapter as vole
from container_benchmark import guest_architecture as arch
from container_benchmark import linux_builder


class VoleAdapterTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def prepare_build(self):
        root = self.root / "build"
        release = root / "vole-target/release"
        release.mkdir(parents=True)
        (root / "artifacts").mkdir()
        header = bytearray(20)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = arch.elf_machine().to_bytes(2, "little")
        identity = b"Vole;engine=rust;coreVersion=0.1.0"
        (root / "artifacts/vole").write_bytes(header + identity)
        (root / "vole-version.log").write_text("Vole 0.1.0\n" + identity.decode())
        (release / "libvole.rlib").write_bytes(b"builder-only Rust library")
        source = self.root / "source"
        source.mkdir()
        (source / "Cargo.toml").write_text('[package]\nversion = "0.1.0"\n')
        (source / "Cargo.lock").write_text("locked dependencies")
        return root, Mock(sources={"vole": source})

    def test_build_records_cli_identity_and_builder_only_rlib(self):
        root, guest = self.prepare_build()
        identity = vole.build(guest, root)

        self.assertEqual(guest.execute.call_count, 2)
        self.assertEqual(
            guest.execute.call_args_list[0].args[0],
            [
                "env",
                "PYTHONPATH=/src/benchmark/src",
                "python3",
                "-B",
                "-m",
                "container_benchmark.core_vole_adapter",
            ],
        )
        self.assertEqual(identity["library_name"], "libvole.rlib")
        self.assertEqual(identity["features"], ["cli"])
        self.assertEqual(identity["library_format"], "rlib")
        self.assertEqual(identity["binary_format"], arch.binary_format())
        self.assertEqual(
            identity["build_identity"], "Vole;engine=rust;coreVersion=0.1.0"
        )
        self.assertEqual(
            identity["library_sha256"],
            hashlib.sha256(b"builder-only Rust library").hexdigest(),
        )
        self.assertEqual(
            identity["lockfile_sha256"],
            hashlib.sha256(b"locked dependencies").hexdigest(),
        )

    def test_build_rejects_wrong_binary_architecture_or_identity(self):
        root, guest = self.prepare_build()
        binary = root / "artifacts/vole"
        original = binary.read_bytes()
        binary.write_bytes(
            original[:18]
            + (183 if arch.elf_machine() == 62 else 62).to_bytes(2, "little")
            + original[20:]
        )
        with self.assertRaisesRegex(ValueError, "native Linux .* ELF"):
            vole.build(guest, root)
        binary.write_bytes(original)
        (root / "vole-version.log").write_text("Vole 0.2.0")
        with self.assertRaisesRegex(ValueError, "build identity"):
            vole.build(guest, root)
        (root / "vole-version.log").write_text("Vole;engine=rust;coreVersion=0.1.0")
        binary.write_bytes(original[:20] + b"other executable")
        with self.assertRaisesRegex(ValueError, "build identity"):
            vole.build(guest, root)

    def test_guest_prepares_source_dependencies_for_the_same_normal_cargo_build(self):
        root, guest = self.prepare_build()
        source = guest.sources["vole"]
        (root / "vole-target/release/vole").write_bytes(b"normal CLI")
        cache = self.root / "native cache"
        scope = root / "vole-native.env"
        scope.write_text("STALE=discarded\n")
        suffix = "_" + arch.rust_target().upper().replace("-", "_")
        include, library = str(cache / "include"), str(cache / "lib")
        events = []

        def prepare(target, *, github_env):
            events.append("prepare")
            self.assertEqual(target, linux_builder.RUST_TARGET)
            self.assertEqual(github_env, scope)
            self.assertFalse(scope.exists())
            self.assertEqual(os.environ["VOLE_NATIVE_CACHE_DIR"], str(cache))
            scope.write_text(
                f"VOLE_BLAKE3_INCLUDE_DIR{suffix}={include}\n"
                f"VOLE_BLAKE3_LIB_DIR{suffix}={library}\n"
            )

        def compile_cli(argv, *, cwd, env, stdout, check):
            events.append("cargo")
            self.assertEqual(
                argv,
                [
                    "cargo",
                    "build",
                    "--locked",
                    "--release",
                    "--no-default-features",
                    "--features",
                    "cli",
                    "--lib",
                    "--bin",
                    "vole",
                    "--message-format=json-render-diagnostics",
                ],
            )
            self.assertEqual(cwd, source)
            self.assertTrue(check)
            self.assertEqual(env["VOLE_BLAKE3_INCLUDE_DIR" + suffix], include)
            self.assertEqual(env["VOLE_BLAKE3_LIB_DIR" + suffix], library)
            self.assertEqual(env["CARGO_TARGET_DIR"], str(root / "vole-target"))
            self.assertNotIn("STALE", env)
            stdout.write('{"reason":"build-finished","success":true}\n')

        package = ModuleType("vole_scripts")
        package.__path__ = []
        builds = ModuleType("vole_scripts.builds")
        builds.prepare_native_dependencies = Mock(side_effect=prepare)
        before_path = sys.path.copy()
        with (
            patch.dict(
                sys.modules, {"vole_scripts": package, "vole_scripts.builds": builds}
            ),
            patch.object(vole.subprocess, "run", side_effect=compile_cli) as cargo,
        ):
            vole._guest_build(source=source, root=root, native_cache=cache)
            self.assertEqual(events, ["prepare", "cargo"])
            self.assertEqual(sys.path, before_path)
            self.assertEqual((root / "artifacts/vole").read_bytes(), b"normal CLI")
            self.assertTrue(
                json.loads((root / "vole-build-artifacts.jsonl").read_text())["success"]
            )
            cargo.reset_mock()
            builds.prepare_native_dependencies.side_effect = RuntimeError(
                "native prepare failed"
            )
            with self.assertRaisesRegex(RuntimeError, "native prepare failed"):
                vole._guest_build(source=source, root=root, native_cache=cache)
            cargo.assert_not_called()

    def test_native_cache_mount_is_separate_from_readonly_source_and_runtime(self):
        source = self.root / "source"
        source.mkdir()
        native_cache = self.root / "benchmark/.cache/vole-native-linux"
        peer = SimpleNamespace(name="owned-builder", record={}, stop=Mock())
        image = self.root / "Image"
        image.write_bytes(b"synthetic shared kernel")
        binding = {
            "paths": {"image": image},
            "frozen": {"expectedRelease": "7.3.1-vole-kata430"},
        }
        inspection = [
            {
                "configuration": {
                    "resources": {
                        "cpus": linux_builder.CPUS,
                        "memoryInBytes": 16 * 1024**3,
                    }
                },
                "status": {"networks": [{"mtu": 1500, "ipv4Address": "192.0.2.1/24"}]},
            }
        ]

        def command(action, *args, **kwargs):
            if action == "inspect":
                return json.dumps(inspection)
            if action == "exec" and args[-2:] == ("/bin/uname", "-r"):
                return "7.3.0-test"
            if action == "exec" and args[-2:] == ("/bin/uname", "-m"):
                return arch.machine_name()
            if action == "exec" and args[-1] == "/sys/class/net/eth0/mtu":
                return "1500"
            if action == "exec" and args[1:3] == ("/bin/sh", "-ec"):
                return json.dumps(
                    {
                        "before": {"all": 1, "default": 1},
                        "after": {"all": 0, "default": 0},
                    }
                )
            if action == "exec":
                return 'ID=ubuntu\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\nVERSION_ID=26.04\n'
            return ""

        with (
            patch.object(linux_builder, "BENCHMARK_ROOT", self.root / "benchmark"),
            patch.object(linux_builder, "ContainerPeer", return_value=peer),
            patch.object(linux_builder, "command", side_effect=command) as executed,
            patch(
                "container_benchmark.kernel_environment.prepare_guest_kernel",
                return_value=binding,
            ),
            patch("container_benchmark.kernel_environment.verify_guest_kernel"),
            patch("container_benchmark.prepared_image.verify_prepared_guest"),
        ):
            with linux_builder.LinuxGuest(
                self.root / "builder",
                "ubuntu",
                sources={"vole": source},
                network="default",
                role="builder",
            ):
                arguments = executed.call_args_list[0].args
                self.assertEqual(arguments[arguments.index("--cpus") + 1], "5")
                self.assertEqual(arguments[arguments.index("--memory") + 1], "16G")
                self.assertIn(
                    f"type=bind,source={source.resolve()},target=/src/cores/vole,readonly",
                    arguments,
                )
                self.assertIn(
                    f"type=bind,source={native_cache},"
                    f"target={linux_builder.NATIVE_CACHE_PATH}",
                    arguments,
                )
            executed.reset_mock()
            inspection[0]["configuration"]["resources"]["memoryInBytes"] = 4 * 1024**3
            with linux_builder.LinuxGuest(
                self.root / "runtime", "ubuntu", network="default"
            ):
                arguments = executed.call_args_list[0].args
                self.assertEqual(arguments[arguments.index("--cpus") + 1], "5")
                self.assertEqual(arguments[arguments.index("--memory") + 1], "4G")
                self.assertFalse(
                    any(
                        linux_builder.NATIVE_CACHE_PATH in str(arg) for arg in arguments
                    )
                )
            executed.reset_mock()
            with linux_builder.LinuxGuest(
                self.root / "runtime-with-source",
                "ubuntu",
                sources={"vole": source},
                network="default",
            ):
                arguments = executed.call_args_list[0].args
                self.assertEqual(arguments[arguments.index("--memory") + 1], "4G")
                self.assertIn(
                    f"type=bind,source={source.resolve()},target=/src/cores/vole,readonly",
                    arguments,
                )
        self.assertEqual(peer.stop.call_count, 3)
        self.assertTrue({"zip", "unzip"}.issubset(linux_builder.PACKAGES))
        with self.assertRaisesRegex(ValueError, "invalid explicit dependency mount"):
            linux_builder.LinuxGuest(
                self.root / "collision",
                "ubuntu",
                extra_mounts=[(source, linux_builder.NATIVE_CACHE_PATH)],
            )
