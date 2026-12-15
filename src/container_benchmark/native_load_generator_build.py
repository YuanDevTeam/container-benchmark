"""Build the shared native workload generator from the Core lock."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from .inputs import save, sha256, source_identity
from .mac_full_plan import digest
from .mac_http_h2_source import h2_source
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT

PACKAGE = "vole-load-generator"
FIXTURE = FIXTURE_ROOT / "native_load_generator"
COMMON = FIXTURE / "src"
CARGO_COMPILER_OVERRIDES = {
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTC",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
}


def _lock_packages(path):
    return {
        (row["name"], row["version"], row.get("source"), row.get("checksum"))
        for row in tomllib.loads(path.read_text())["package"]
    }


def validate_lock(original_path, resolved_path):
    if _lock_packages(resolved_path) - _lock_packages(original_path) != {
        (PACKAGE, "0.1.0", None, None)
    }:
        raise ValueError("generator changed a dependency identity from the Core lock")


def shared_sources(directory):
    """Fingerprint the same crate for every host and the raw reference."""
    directory = Path(directory).resolve(strict=True)
    result = {}
    for path in sorted(directory.rglob("*.rs")):
        if path.is_symlink() or not path.is_file():
            raise ValueError("shared generator source must be a regular file")
        result[path.relative_to(directory).as_posix()] = sha256(path)
    if not {"main.rs", "lib.rs", "full_client/report.rs", "udp_io.rs"} <= result.keys():
        raise ValueError("shared generator source tree is incomplete")
    return result


def stage_generator(crate, source=COMMON):
    """Keep dependency resolution and build outputs outside the checked-in fixture."""
    if Path(source).resolve(strict=True) != COMMON.resolve(strict=True):
        raise ValueError("the generator must use the shared benchmark crate")
    expected = shared_sources(source)
    shutil.copytree(source, crate / "src")
    shutil.copyfile(FIXTURE / "Cargo.toml", crate / "Cargo.toml")
    if shared_sources(crate / "src") != expected:
        raise RuntimeError("generator source changed during staging")
    return expected


def build(root, source, *, release=True, windows=False):
    if windows and sys.platform != "win32":
        raise RuntimeError("Windows generator must be built on Windows")
    if not windows and sys.platform != "darwin":
        raise RuntimeError("macOS generator must be built on Darwin")
    source = Path(source).resolve(strict=True)
    selected_h2 = h2_source(source)
    core_identity = source_identity(source)
    benchmark_identity = source_identity(BENCHMARK_ROOT)
    root = Path(root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    crate = root / "client"
    common = stage_generator(crate)
    lock = source / "Cargo.lock"
    shutil.copyfile(lock, crate / "Cargo.lock")
    # Ignore inherited profile and compiler flags while retaining caches and SDKs.
    cargo_env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("CARGO_PROFILE_")
        and key not in CARGO_COMPILER_OVERRIDES
        and not (key.startswith("CARGO_TARGET_") and key.endswith("_RUSTFLAGS"))
    }
    subprocess.run(
        ["cargo", "update", "--workspace", "--offline", "--quiet"],
        cwd=crate,
        env=cargo_env,
        check=True,
    )
    validate_lock(lock, crate / "Cargo.lock")
    profile = ["--release"] if release else []
    target = crate / "target"
    subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--locked",
            "--target-dir",
            str(target),
            *profile,
        ],
        cwd=crate,
        env=cargo_env,
        check=True,
    )
    executable = PACKAGE + (".exe" if windows else "")
    binary = target / ("release" if release else "debug") / executable
    if not binary.is_file():
        raise RuntimeError("cargo did not produce the expected native generator")
    record = {
        "schemaVersion": 1,
        "source": core_identity,
        "benchmarkSource": benchmark_identity,
        "kind": (
            "windows-uwp-native-generator" if windows else "macos-ne-native-generator"
        ),
        "profile": "release" if release else "debug",
        "binaryPath": str(binary),
        "binarySHA256": sha256(binary),
        "h2Source": selected_h2,
        "sharedSources": common,
        "sharedSourcesSHA256": digest(common),
        "adapterSHA256": common["udp_io.rs"],
        "fixtureSources": {
            path.relative_to(FIXTURE).as_posix(): sha256(path)
            for path in sorted(FIXTURE.rglob("*"))
            if path.is_file()
        },
        "lockSHA256": sha256(crate / "Cargo.lock"),
        "builderJoinedBeforeLoad": True,
    }
    save(root / "build.json", record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    print(json.dumps(build(args.root, args.source, release=not args.debug), indent=2))


if __name__ == "__main__":
    main()
