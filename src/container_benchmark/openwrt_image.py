"""Package a signed OpenWrt rootfs with guest-only measurement tools."""

import io
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import ownership
from .containers import command
from .inputs import save, sha256
from .mac_full_plan import digest
from .paths import BENCHMARK_ROOT
from .prepared_image import _inspect, write_oci_archive

SIGNER = "8A8BC12F46B836C0F9CDB36F1D53D1877742E911"
MARKER = "etc/vole-benchmark-router.json"
CACHE = BENCHMARK_ROOT / ".cache/openwrt-25"
PREFIX = "localhost/vole-benchmark/openwrt:"


def signed_rootfs(directory):
    (path,) = directory.glob("openwrt-25.12.*-armsr-armv8-rootfs.tar.gz")
    if not re.fullmatch(r"openwrt-25\.12\.\d+-armsr-armv8-rootfs\.tar\.gz", path.name):
        raise ValueError("select a stable OpenWrt 25.12 ARM64 rootfs")
    with tempfile.TemporaryDirectory() as home:
        gpg = ["gpg", "--batch", "--homedir", home, "--no-auto-key-retrieve"]
        subprocess.run(
            [*gpg, "--import", str(directory / "openwrt-build-system.asc")], check=True
        )
        receipt = subprocess.check_output(
            [
                *gpg,
                "--status-fd=1",
                "--verify",
                str(directory / "sha256sums.asc"),
                str(directory / "sha256sums"),
            ],
            text=True,
        )
        if not any(
            line.startswith("[GNUPG:] VALIDSIG ") and line.split()[-1] == SIGNER
            for line in receipt.splitlines()
        ):
            raise ValueError("OpenWrt release signature mismatch")
    if (
        sha256(path) + " *" + path.name
        not in (directory / "sha256sums").read_text().splitlines()
    ):
        raise ValueError("rootfs differs from signed release")
    return path


def _layer(rootfs, tools, output, marker):
    # Never extract the guest tree on the host. Preserve OpenWrt musl, init, fw4
    # and BusyBox. Only the observer and generator need glibc and iproute2.
    with tarfile.open(output, "w") as layer, tarfile.open(rootfs) as base:
        for member in base:
            name = member.name.removeprefix("./")
            if name and name not in {
                ".",
                "etc/hosts",
                "etc/resolv.conf",
                "etc/mtab",
                "var",
                "etc/hostname",
            }:
                layer.addfile(
                    member, base.extractfile(member) if member.isfile() else None
                )
        with tarfile.open(tools) as oci:
            index = json.load(oci.extractfile("index.json"))

            def blob(desc):
                return oci.extractfile("blobs/sha256/" + desc["digest"][7:])

            manifest = json.load(blob(index["manifests"][0]))
            (desc,) = manifest["layers"]
            with tarfile.open(fileobj=blob(desc), mode="r|gz") as src:
                for member in src:
                    name = member.name.removeprefix("./")
                    if name.startswith(
                        (
                            "usr/lib/aarch64-linux-gnu/",
                            "usr/lib/python3.",
                            "usr/lib/python3/",
                        )
                    ) or name in (
                        "usr/bin/python3",
                        "usr/bin/python3.14",
                        "usr/bin/ip",
                    ):
                        layer.addfile(
                            member, src.extractfile(member) if member.isfile() else None
                        )
        for name, target in (
            (
                "lib/ld-linux-aarch64.so.1",
                "../usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
            ),
            ("lib/aarch64-linux-gnu", "../usr/lib/aarch64-linux-gnu"),
            ("etc/mtab", "/proc/mounts"),
            ("var", "/tmp"),
        ):
            info = tarfile.TarInfo(name)
            info.linkname, info.type, info.mode = target, tarfile.SYMTYPE, 0o777
            layer.addfile(info)
        info = tarfile.TarInfo(MARKER)
        data = json.dumps(marker, sort_keys=True).encode()
        info.size = len(data)
        layer.addfile(info, io.BytesIO(data))


def prepare_router(directory, ubuntu):
    rootfs = signed_rootfs(Path(directory).resolve(strict=True))
    tools = Path(ubuntu["archivePath"])
    if sha256(tools) != ubuntu["archiveSHA256"]:
        raise ValueError("measurement tools do not match the verified Ubuntu archive")
    marker = {
        "rootfs": rootfs.name,
        "sha256": sha256(rootfs),
        "signer": SIGNER,
        "tools": ubuntu["digest"],
        "recipe": sha256(Path(__file__)),
    }
    key = digest(marker)
    ref = PREFIX + key
    dest = CACHE / key
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    record = dest / "record.json"
    archive = dest / "image.oci.tar"
    if (
        not record.is_file()
        or not archive.is_file()
        or sha256(archive) != json.loads(record.read_text())["archive"]
    ):
        with tempfile.TemporaryDirectory(dir=dest) as tmp:
            layer = Path(tmp) / "layer.tar"
            _layer(rootfs, tools, layer, marker)
            identity = write_oci_archive(
                layer, archive, ref, {"benchmark.openwrt": key}
            )
            save(
                record,
                {
                    "ref": ref,
                    "marker": marker,
                    "manifest": identity,
                    "archive": sha256(archive),
                },
            )
    expect = json.loads(record.read_text())["manifest"]
    try:
        loaded = _inspect(ref)
    except (ValueError, RuntimeError, subprocess.CalledProcessError):
        loaded = None
    if loaded != expect:
        with ownership.image_acquisition(ref):
            command("image", "load", "--input", str(archive), timeout=300)
        if _inspect(ref) != expect:
            raise ValueError("router image digest mismatch")
    ownership.share_image(ref)
    return ref


def verify_router(guest):
    key = guest.image.removeprefix(PREFIX)
    if not re.fullmatch("[0-9a-f]{64}", key):
        raise ValueError("expected a prepared router image")
    record = json.loads((CACHE / key / "record.json").read_text())
    marker = json.loads(command("exec", guest.name, "/bin/cat", "/" + MARKER))
    if (
        digest(marker) != key
        or marker != record["marker"]
        or _inspect(guest.image) != record["manifest"]
    ):
        raise ValueError("router environment differs from the frozen image")
    guest.record["openwrt"] = marker
    guest.execute(
        [
            "/bin/sh",
            "-ec",
            '. /etc/openwrt_release; test "$DISTRIB_ID" = OpenWrt; '
            'test "$DISTRIB_TARGET" = armsr/armv8; test -x /sbin/fw4; '
            "nft list tables; ip -V; python3 -V",
        ],
        guest.log_dir / "openwrt-check.log",
    )
