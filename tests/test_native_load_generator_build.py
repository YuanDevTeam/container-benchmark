"""Offline checks for the shared native generator's Cargo invocations."""

import os
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from container_benchmark import native_load_generator_build as subject


class NativeLoadGeneratorBuildTests(unittest.TestCase):
    def test_cargo_uses_the_manifest_profile_without_inherited_overrides(self):
        toolchain = {
            "CARGO_HOME": "/synthetic/cargo",
            "PATH": "/synthetic/bin",
            "SDKROOT": "/synthetic/sdk",
        }
        overrides = {
            "CARGO_PROFILE_RELEASE_OPT_LEVEL": "0",
            "CARGO_PROFILE_RELEASE_LTO": "off",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS": "-Copt-level=0",
            "CARGO_BUILD_RUSTFLAGS": "-Copt-level=0",
            "CARGO_ENCODED_RUSTFLAGS": "-Copt-level=0",
            "RUSTFLAGS": "-Copt-level=0",
            "RUSTC_WORKSPACE_WRAPPER": "/synthetic/wrapper",
        }

        def cargo(argv, *, cwd, env, check):
            self.assertEqual(env, toolchain)
            self.assertTrue(check)
            package = tomllib.loads((cwd / "Cargo.toml").read_text())["package"]
            self.assertEqual(package["name"], "vole-load-generator")
            if argv[1] == "update":
                with (cwd / "Cargo.lock").open("a") as lock:
                    lock.write(
                        '\n[[package]]\nname = "vole-load-generator"\n'
                        'version = "0.1.0"\n'
                    )
            else:
                self.assertEqual(argv[1], "build")
                self.assertIn("--release", argv)
                extension = ".exe" if subject.sys.platform == "win32" else ""
                binary = cwd / "target" / "release" / f"vole-load-generator{extension}"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"synthetic generator")

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.dict(os.environ, toolchain | overrides, clear=True),
            patch.object(subject, "source_identity", return_value={}),
            patch.object(subject.subprocess, "run", side_effect=cargo) as run,
        ):
            root = Path(temporary)
            source = root / "core"
            source.mkdir()
            (source / "Cargo.toml").write_text("")
            (source / "Cargo.lock").write_text(
                '[[package]]\nname = "vole"\nversion = "0.1.0"\n'
            )
            for platform, executable, kind in (
                ("darwin", "vole-load-generator", "macos-ne-native-generator"),
                ("win32", "vole-load-generator.exe", "windows-uwp-native-generator"),
            ):
                with (
                    self.subTest(platform=platform),
                    patch.object(subject.sys, "platform", platform),
                ):
                    receipt = subject.build(
                        root / platform, source, windows=platform == "win32"
                    )
                    self.assertEqual(receipt["profile"], "release")
                    self.assertEqual(receipt["kind"], kind)
                    self.assertEqual(Path(receipt["binaryPath"]).name, executable)
            self.assertEqual(os.environ["CARGO_PROFILE_RELEASE_OPT_LEVEL"], "0")
        self.assertEqual(
            [call.args[0][1] for call in run.call_args_list], ["update", "build"] * 2
        )
