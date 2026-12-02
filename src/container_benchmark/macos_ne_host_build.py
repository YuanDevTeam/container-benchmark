"""Build the regular macOS Network Extension benchmark App with Xcode."""

from __future__ import annotations

import argparse
import hashlib
import plistlib
import subprocess
import sys
from pathlib import Path

from .inputs import save, sha256, source_identity
from .mac_native_hop import CORE_FEATURE as HY2_HOP_WITNESS_FEATURE
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT

APP_ID = "net.yuandev.vole"
PROVIDER_ID = APP_ID + ".tun"
APP_NAME = "VoleMacNETest"
HY2_HOP_WITNESS_SYMBOL = "_VOLE_INTEROP_HY2_HOP_WITNESS_V1"


def _bundle(bundle, identifier):
    value = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
    if value["CFBundleIdentifier"] != identifier:
        raise ValueError(
            "benchmark bundle identifier differs from the signing contract"
        )
    return bundle / "Contents/MacOS" / value["CFBundleExecutable"]


def _provider(app):
    extensions = sorted((app / "Contents/PlugIns").glob("*.appex"))
    if len(extensions) != 1:
        raise ValueError("benchmark App must contain exactly one Packet Tunnel appex")
    return _bundle(extensions[0], PROVIDER_ID)


def registered_provider(expected):
    def matches():
        response = subprocess.run(
            ["/usr/bin/pluginkit", "-m", "-A", "-D", "-vv", "-i", PROVIDER_ID],
            capture_output=True,
            text=True,
            timeout=8,
            check=True,
        )
        return {
            Path(line.strip().removeprefix("Path = ")).resolve()
            for line in response.stdout.splitlines()
            if line.strip().startswith("Path = ")
        }

    expected = expected.resolve(strict=True)
    current = matches()
    if current - {expected}:
        raise ValueError(
            "a different registered extension uses the Vole tunnel identifier"
        )
    if not current:
        subprocess.run(
            ["/usr/bin/pluginkit", "-a", str(expected)], check=True, timeout=8
        )
    if matches() != {expected}:
        raise ValueError("the benchmark Packet Tunnel did not register uniquely")


def _install(app):
    target = Path("/Applications") / app.name
    if target.exists() or target.is_symlink():
        raise ValueError("benchmark install path already exists")
    found = subprocess.check_output(
        ["/usr/bin/mdfind", f'kMDItemCFBundleIdentifier == "{APP_ID}"'], text=True
    ).splitlines()
    install_roots = (Path("/Applications"), Path.home() / "Applications")
    if any(
        Path(path).suffix == ".app"
        and any(Path(path).is_relative_to(root) for root in install_roots)
        and Path(path).resolve() != app
        for path in found
    ):
        raise ValueError("an App already uses the selected Vole bundle identifier")
    subprocess.run(["/usr/bin/ditto", str(app), str(target)], check=True)
    return target


def build(
    root, source, core_lib, *, unsigned=False, install=False, hy2_hop_witness=False
):
    if sys.platform != "darwin" or (unsigned and install):
        raise ValueError("benchmark installation requires a signed macOS build")
    root = Path(root).resolve()
    source = Path(source).resolve(strict=True)
    core_lib = Path(core_lib).resolve(strict=True)
    core_identity = source_identity(source)
    benchmark_identity = source_identity(BENCHMARK_ROOT)
    archive_digest = sha256(core_lib)
    if hy2_hop_witness:
        symbols = subprocess.check_output(
            ["/usr/bin/nm", "--no-llvm-bc", "-g", "-U", "-j", str(core_lib)],
            text=True,
            timeout=30,
        )
        if HY2_HOP_WITNESS_SYMBOL not in symbols.splitlines():
            raise ValueError(
                "the Core archive does not contain the requested HY2 hop witness"
            )
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    derived = root / "derived"
    command = [
        "xcodebuild",
        "-project",
        str(FIXTURE_ROOT / "macos_ne/VoleMacNETest.xcodeproj"),
        "-scheme",
        APP_NAME,
        "-configuration",
        "Release",
        "-derivedDataPath",
        str(derived),
        "ARCHS=arm64",
        "ONLY_ACTIVE_ARCH=YES",
        "REGISTER_WITH_LAUNCH_SERVICES=NO",
        "VOLE_CORE_INCLUDE=" + str(source / "include"),
        "VOLE_CORE_LIB=" + str(core_lib),
    ]
    command.append(
        "CODE_SIGNING_ALLOWED=NO" if unsigned else "-allowProvisioningUpdates"
    )
    with (root / "xcodebuild.log").open("wb") as log:
        subprocess.run(
            [*command, "build"], stdout=log, stderr=subprocess.STDOUT, check=True
        )
    if (
        sha256(core_lib) != archive_digest
        or source_identity(source) != core_identity
        or source_identity(BENCHMARK_ROOT) != benchmark_identity
    ):
        raise ValueError(
            "selected benchmark, Core or archive changed during Xcode build"
        )
    app = derived / "Build/Products/Release" / (APP_NAME + ".app")
    executable = _bundle(app, APP_ID)
    provider = _provider(app)
    if not unsigned:
        subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", "--deep", str(app)],
            check=True,
        )
    if install:
        app = _install(app)
        executable = _bundle(app, APP_ID)
        provider = _provider(app)
    record = {
        "schemaVersion": 1,
        "kind": "macos-ne-test-app",
        "source": core_identity,
        "benchmarkSource": benchmark_identity,
        "binaryPath": str(provider),
        "binarySHA256": sha256(provider),
        "hostPath": str(executable),
        "hostSHA256": sha256(executable),
        "target": "aarch64-apple-darwin",
        "coreArchiveSHA256": archive_digest,
        "joined": True,
        "unsigned": unsigned,
        "httpDiagnostics": False,
        "diagnosticSymbols": False,
        **(
            {"hy2HopWitnessFeature": HY2_HOP_WITNESS_FEATURE} if hy2_hop_witness else {}
        ),
        "projectSHA256": hashlib.sha256(
            (
                FIXTURE_ROOT / "macos_ne/VoleMacNETest.xcodeproj/project.pbxproj"
            ).read_bytes()
        ).hexdigest(),
    }
    save(root / "build.json", record)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("root", "source", "core-lib"):
        parser.add_argument("--" + field, required=True, type=Path)
    parser.add_argument("--unsigned", action="store_true")
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--hy2-hop-witness", action="store_true")
    args = parser.parse_args(argv)
    record = build(
        args.root,
        args.source,
        args.core_lib,
        unsigned=args.unsigned,
        install=args.install,
        hy2_hop_witness=args.hy2_hop_witness,
    )
    print(record["hostPath"])


if __name__ == "__main__":
    main()
