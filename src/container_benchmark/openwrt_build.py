"""Build the router's static CLI inside an isolated native musl sysroot."""

import json
import re
import subprocess
import tarfile
from pathlib import Path

from .inputs import save, sha256, source_identity
from .linux_builder import LinuxGuest
from .mac_native_hop import CORE_FEATURE
from .paths import BENCHMARK_ROOT

TARGET = "aarch64-unknown-linux-musl"


def check_hop_build(core, witness):
    """Require a second release from the same checkout and toolchain."""
    if (
        any(
            not core.get(key) or witness.get(key) != core[key]
            for key in ("kind", "target", "source", "image", "toolchainLayers")
        )
        or witness.get("hy2HopWitnessFeature") != CORE_FEATURE
        or witness.get("binarySHA256") == core.get("binarySHA256")
        or witness.get("build")
        != core["build"] | {"features": f"release-cli,{CORE_FEATURE}"}
    ):
        raise ValueError("HY2 witness must match the frozen OpenWrt release")


def _layers(archive):
    with tarfile.open(archive, "r:") as tar:

        def read(descriptor):
            digest = descriptor["digest"]
            if not re.fullmatch("sha256:[0-9a-f]{64}", digest):
                raise ValueError("bad OCI blob identity")
            return tar.extractfile("blobs/sha256/" + digest[7:])

        image = json.load(tar.extractfile("index.json"))
        while "manifests" in image:
            matches = [
                m
                for m in image["manifests"]
                if m.get("platform", {}).get("architecture", "arm64") == "arm64"
            ]
            if len(matches) != 1:
                raise ValueError("select one native ARM64 Rust Alpine image")
            image = json.load(read(matches[0]))
        if json.load(read(image["config"]))["architecture"] != "arm64":
            raise ValueError("ARM64 musl toolchain required")
        return [layer["digest"].removeprefix("sha256:") for layer in image["layers"]]


def build_musl(root, image, source, toolchain, *, hop=False):
    root = Path(root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    identity = source_identity(source)
    if identity["dirty"]:
        raise ValueError("build the selected committed Core revision")
    archive = Path(toolchain).resolve(strict=True)
    layers = _layers(archive)
    if not all(re.fullmatch("[0-9a-f]{64}", x) for x in layers):
        raise ValueError("invalid Alpine toolchain hashes")
    cache = BENCHMARK_ROOT / ".cache" / "openwrt-musl"
    cache.mkdir(exist_ok=True)
    binary = root / "artifacts" / "vole"
    binary.parent.mkdir(exist_ok=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(source),
            "archive",
            "--output",
            str(root / "core.tar"),
            identity["commit"],
        ],
        check=True,
    )
    with LinuxGuest(
        root,
        image,
        role="openwrt-builder",
        network="default",
        cache=cache,
        extra_mounts=[(archive.parent, "/opt/toolchain")],
    ) as guest:
        guest.execute(
            [
                "/bin/bash",
                "-ec",
                _BUILD,
                "build",
                archive.name,
                CORE_FEATURE if hop else "release",
                *layers,
            ],
            root / "build.log",
            timeout=4000,
        )
    if not guest.record.get("joined") or identity != source_identity(source):
        raise ValueError("Core changed or musl builder did not exit")
    save(
        root / "build.json",
        dict(
            schemaVersion=1,
            kind="openwrt-musl-vole-cli",
            target=TARGET,
            source=identity,
            image=image,
            builderJoinedBeforeLoad=True,
            builder=guest.record,
            binaryPath=str(binary),
            binarySHA256=sha256(binary),
            toolchainLayers=layers,
            **({"hy2HopWitnessFeature": CORE_FEATURE} if hop else {}),
            build={
                "features": f"release-cli,{CORE_FEATURE}" if hop else "release-cli",
                "linkage": "static-musl",
                "source_changes": False,
            },
        ),
    )


_BUILD = r"""
set -o pipefail
src=/run/benchmark
work=/tmp/musl
mkdir -p "$work"
archive=/opt/toolchain/$1
hop=$2
if [ "$hop" = release ]; then hop=""; fi
shift 2
for layer in "$@"; do
  tar xf "$archive" -O "blobs/sha256/$layer" > /tmp/rust-layer.tar.gz
  echo "$layer  /tmp/rust-layer.tar.gz" | sha256sum -c -
  tar -xpf /tmp/rust-layer.tar.gz -C "$work"
done
cp /etc/resolv.conf "$work/etc/resolv.conf"
for path in proc sys dev; do
  mkdir -p "$work/$path"
  mount --bind "/$path" "$work/$path"
done
mkdir -p "$work/core" "$work/cache"
mount --bind /cache "$work/cache"
tar -xf "$src/core.tar" -C "$work/core"
chroot "$work" /usr/bin/env -i HOME=/root HOP_FEATURE="$hop" \
  PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo /bin/sh -ec '
apk add --no-cache bash binutils build-base clang clang-dev cmake curl \
  git libstdc++-dev \
  linux-headers llvm-libunwind-dev llvm-libunwind-static \
  ninja perl pkgconf python3
cd /core
export VOLE_NATIVE_CACHE_DIR=/cache/native
mkdir -p /cache/native
for path in git registry; do
  mkdir -p "/cache/$path"
  ln -s "/cache/$path" "/usr/local/cargo/$path"
done
rustc -vV
PYTHONPATH=scripts/src python3 - <<"PY"
import os
from vole_scripts.builds import _cargo_build, build_cli, cli_features, native_target
hop = os.environ.pop("HOP_FEATURE")
if hop:
    target = native_target()
    _cargo_build(target, ["--release"], cli_features(target) + "," + hop,
                 os.environ.copy(), ("--bin", "vole"))
else:
    build_cli()
PY
'
bin="$work/core/target/aarch64-unknown-linux-musl/release/vole"
if [ -n "$hop" ]; then grep -aFq 'VOLE_HY2_HOP_OBSERVER' "$bin"; fi
readelf -h -l -d "$bin" > "$src/elf.txt"
if grep -Eq 'INTERP|NEEDED' "$src/elf.txt"; then echo 'expected static CLI'; exit 1; fi
"$bin" -v
install -m 755 "$bin" "$src/artifacts/vole"
"""
