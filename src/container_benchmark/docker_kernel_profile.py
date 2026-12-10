"""Bind Docker Desktop's shared Linux kernel to frozen build artifacts."""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path

from . import container_backend
from .guest_architecture import architecture, elf_machine, machine_name
from .guest_kernel_profile import check_latest_origin_kernel, config_values
from .inputs import save, sha256
from .windows_kernel_restart import ensure_kernel

ARTIFACTS = {
    "image": "bzImage",
    "config": "config",
    "module": "brutal.ko",
    "certificate": "signing-cert.x509",
}
RELEASE = re.compile(r"7\.3\.[1-9][0-9]*(?:[-+][A-Za-z0-9._+-]+)?\Z")
MAX_MODULE_BYTES = 32 * 1024**2
PROBE = r"""
uname -r
uname -m
cat /proc/sys/kernel/random/boot_id
gzip -dc /proc/config.gz | sha256sum
cat /proc/sys/net/mptcp/enabled
cat /proc/sys/net/ipv4/tcp_congestion_control
cat /proc/sys/net/ipv4/tcp_available_congestion_control
cat /sys/module/brutal/version
od -An -v -tx1 /sys/module/brutal/notes/.note.gnu.build-id | tr -d ' \n'
printf '\n'
cat /proc/sys/kernel/tainted
"""


def _signed_module_note(path):
    if not 0 < path.stat().st_size <= MAX_MODULE_BYTES:
        raise ValueError("Docker TCP Brutal ELF is outside the fixture size bound")
    data = path.read_bytes()
    if (
        len(data) < 64
        or data[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<HH", data, 16) != (1, elf_machine())
        or not data.endswith(b"~Module signature appended~\n")
    ):
        raise ValueError("Docker kernel requires the signed native TCP Brutal ELF")
    table = struct.unpack_from("<Q", data, 40)[0]
    width, count, string_index = struct.unpack_from("<HHH", data, 58)
    if width != 64 or string_index >= count or table + width * count > len(data):
        raise ValueError("invalid TCP Brutal ELF section table")

    def section(index):
        name, kind, _, _, start, size, *_ = struct.unpack_from(
            "<IIQQQQIIQQ", data, table + width * index
        )
        return name, kind, start, size

    _, _, start, size = section(string_index)
    names = data[start : start + size]
    for index in range(count):
        name, kind, start, size = section(index)
        if kind == 7 and names[name:].split(b"\0", 1)[0] == b".note.gnu.build-id":
            note = data[start : start + size]
            if len(note) == size == 36 and note[:16] == struct.pack(
                "<III4s", 4, 20, 3, b"GNU\0"
            ):
                return note.hex()
    raise ValueError("signed TCP Brutal module has no matching GNU build ID note")


def _artifact_identities(paths, expected):
    if not isinstance(expected, dict) or set(expected) != set(paths):
        raise ValueError("Docker kernel manifest requires all four artifact digests")
    for key, path in paths.items():
        row = expected[key]
        if (
            not isinstance(row, dict)
            or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256", "")))
            or path.is_symlink()
            or not path.is_file()
            or not path.stat().st_size
            or sha256(path) != row["sha256"]
        ):
            raise ValueError(f"frozen Docker kernel artifact differs: {key}")


def prepare_docker_kernel(root, manifest):
    manifest = Path(manifest).absolute()
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError(
            f"Docker Desktop requires its frozen kernel manifest: {manifest}"
        )
    value = json.loads(manifest.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("invalid Docker Desktop kernel manifest identity")
    release = value.get("expectedRelease")
    if (
        value.get("schemaVersion") != 1
        or value.get("backend") != "docker-desktop"
        or value.get("architecture") != architecture()
        or not isinstance(release, str)
        or not RELEASE.fullmatch(release)
        or "-rc" in release.lower()
        or value.get("brutalVersion") != "2.0.1"
        or value.get("defaultCongestionControl") != "bbr"
    ):
        raise ValueError("invalid Docker Desktop kernel manifest identity")
    paths = {key: manifest.parent / name for key, name in ARTIFACTS.items()}
    _artifact_identities(paths, value.get("artifacts"))
    config = config_values(paths["config"])
    if "PRIVATE KEY" in paths["certificate"].read_bytes().decode(
        "ascii", errors="ignore"
    ):
        raise ValueError("Docker kernel manifest accepts only the public certificate")
    note = _signed_module_note(paths["module"])
    frozen = {
        **value,
        "manifestPath": str(manifest),
        "manifestSHA256": sha256(manifest),
        "source": {"linuxVersion": re.match(r"7\.3\.[0-9]+", release).group()},
        "config": config,
        "brutalBuildIDNote": note,
    }
    root.mkdir(parents=True, exist_ok=True)
    identity = root / "identity.json"
    if identity.exists() and json.loads(identity.read_bytes()) != frozen:
        raise ValueError("Docker kernel manifest changed for the same owned run")
    latest = check_latest_origin_kernel(root, frozen)
    engine = ensure_kernel(release, paths["image"])
    container_backend.ensure_runtime(engine_info=engine)
    if not identity.exists():
        save(identity, frozen)
    return {"root": root, "frozen": frozen, "paths": paths, "latest": latest}


def verify_docker_kernel(binding, execute, record, log_dir):
    frozen = binding["frozen"]
    if sha256(Path(frozen["manifestPath"])) != frozen["manifestSHA256"]:
        raise ValueError("Docker kernel manifest changed after freezing")
    _artifact_identities(binding["paths"], frozen["artifacts"])
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log = log_dir / "kernel-preflight.log"
    execute(["/bin/sh", "-ec", PROBE], log, timeout=30)
    lines = log.read_text(encoding="ascii").splitlines()
    if len(lines) != 10:
        raise ValueError("Docker guest did not return the kernel capability readback")
    release, machine, boot, config, mptcp, cc, algorithms, brutal, note, taint = lines
    if (
        release != frozen["expectedRelease"]
        or machine != machine_name()
        or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot)
        or config.split()[0:1] != [frozen["artifacts"]["config"]["sha256"]]
        or mptcp != "1"
        or cc != frozen["defaultCongestionControl"]
        or not {"bbr", "brutal"} <= set(algorithms.split())
        or brutal != frozen["brutalVersion"]
        or note != frozen["brutalBuildIDNote"]
        or not taint.isdecimal()
        or int(taint) & ((1 << 1) | (1 << 13))
    ):
        raise ValueError(
            "Docker guest kernel or its loaded TCP Brutal failed validation"
        )
    observed = {
        "status": "PASS",
        "kernelRelease": release,
        "architecture": architecture(),
        "bootID": boot,
        "configSHA256": config.split()[0],
        "mptcpEnabled": 1,
        "defaultCongestionControl": cc,
        "availableCongestionControl": algorithms.split(),
        "brutalVersion": brutal,
        "brutalBuildIDNote": note,
        "taint": int(taint),
    }
    save(log_dir / "kernel-runtime.json", observed)
    record.update(
        kernelEnvironment=frozen,
        kernelReleaseCheck=binding["latest"],
        kernelPreflight=observed,
    )
    return observed
