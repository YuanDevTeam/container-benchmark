"""Official downloads and owned native Linux interop resources."""

from __future__ import annotations

import hashlib
import json
import os
import platform as platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import tomllib
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

from .. import container_backend
from ..container_resources import CPUS, allocation
from ..containers import command as container_command
from ..containers import ubuntu_identity
from ..guest_architecture import architecture, machine_name, rust_target
from ..kernel_environment import (
    kernel_arguments,
    kernel_mount_arguments,
    prepare_guest_kernel,
    verify_guest_kernel,
)
from ..paths import BENCHMARK_ROOT, FIXTURE_ROOT
from ..prepared_image import (
    DEPENDENCY_PACKAGES,
    ensure_prepared_image,
    verify_prepared_guest,
)
from .processes import run_command

CACHE = BENCHMARK_ROOT / ".cache/interop"
SCRATCH = BENCHMARK_ROOT / ".work/interop"
CONCLUSIONS = BENCHMARK_ROOT / "conclusions/interop"
NETWORK = "benchmark-interop-nat"
PURPOSE = "container-benchmark-interop"
TARGET = rust_target()
PACKAGES = DEPENDENCY_PACKAGES
BASELINE_CAPABILITIES = ("SYS_MODULE",)
_PROTOCOL_BACKENDS = (
    "mihomo",
    "shadowsocks-rust",
    "xray",
    "hysteria2",
    "tuic",
    "v2ray",
    "caddy",
    "trusttunnel",
    "mieru",
    "masque",
    "ech",
)
_CONSUMER_ROLES = {"consumer", *(name + "-consumer" for name in _PROTOCOL_BACKENDS)}
_BUILDER_ROLES = {"builder", "masque-builder", "transparency-builder"}
_SERVER_ROLES = {
    "origin",
    "peer",
    "network-peer",
    "ss-plugin-peer",
    "icmp-peer",
    "quic-witness-peer",
    "retirement-origin",
    *(name + suffix for name in _PROTOCOL_BACKENDS for suffix in ("-origin", "-peer")),
}


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def command(*arguments, timeout=60):
    return container_command(*arguments, timeout=timeout)


def download(url, path, *, limit=768 * 1024**2):
    if not url.startswith("https://"):
        raise ValueError("official dependency download requires HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "Vole-interop"})
    deadline, total = time.monotonic() + 900, 0
    with (
        urllib.request.urlopen(request, timeout=30) as response,
        Path(path).open("wb") as output,
    ):
        if not response.geturl().startswith("https://"):
            raise ValueError("official dependency redirect left HTTPS")
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > limit or time.monotonic() > deadline:
                raise ValueError("official dependency download exceeded bounds")
            output.write(chunk)
    if not total:
        raise ValueError("official dependency download was empty")


def daily(name, prepare):
    """Check once per local calendar day; stale/partial artifacts never pass."""
    CACHE.mkdir(parents=True, exist_ok=True)
    if CACHE.is_symlink() or CACHE.parent.is_symlink():
        raise ValueError("interop cache must not use a symlink")
    directory = CACHE / name
    metadata = directory / "identity.json"
    if directory.is_symlink() or metadata.is_symlink():
        raise ValueError("interop cache entry must not use a symlink")
    today = datetime.now().astimezone().date().isoformat()
    if metadata.is_file():
        record = json.loads(metadata.read_text())
        if not isinstance(record.get("files"), dict) or any(
            Path(filename).name != filename or (directory / filename).is_symlink()
            for filename in record["files"]
        ):
            raise ValueError("interop cached files must be regular single-level names")
        if record.get("checked_day") == today and all(
            (directory / filename).is_file()
            and sha256(directory / filename) == checksum
            for filename, checksum in record.get("files", {}).items()
        ):
            return directory, record
    staging = Path(tempfile.mkdtemp(prefix="refresh-", dir=CACHE))
    try:
        record = prepare(staging)
        record.update(
            checked_day=today,
            files={
                path.name: sha256(path) for path in staging.iterdir() if path.is_file()
            },
        )
        save(staging / "identity.json", record)
        if directory.exists():
            if directory.is_symlink() or directory.parent != CACHE:
                raise ValueError("shared cache path is not owned")
            shutil.rmtree(directory)
        staging.replace(directory)
        return directory, record
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def official_mihomo(root):
    """Use the canonical release cache shared with comparison clients."""
    from ..releases import prepare_binary

    return prepare_binary(Path(root) / "artifacts")["identity"]


def official_rust():
    def prepare(staging):
        manifest = staging / "channel.toml"
        download(
            "https://static.rust-lang.org/dist/channel-rust-stable.toml",
            manifest,
            limit=4 * 1024**2,
        )
        data = tomllib.loads(manifest.read_text())
        target = data["pkg"]["rust"]["target"][TARGET]
        if target["available"] is not True or not target["xz_url"].startswith(
            "https://static.rust-lang.org/dist/"
        ):
            raise ValueError("official Rust stable target unavailable")
        archive = staging / "rust.tar.xz"
        cached = CACHE / "rust/rust.tar.xz"
        if (
            cached.is_file()
            and not cached.is_symlink()
            and sha256(cached) == target["xz_hash"]
        ):
            shutil.copyfile(cached, archive)
        else:
            download(target["xz_url"], archive)
        if sha256(archive) != target["xz_hash"]:
            raise ValueError("official Rust archive checksum mismatch")
        version = data["pkg"]["rust"]["version"].split()[0]
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("official Rust stable version is invalid")
        with tarfile.open(archive, "r:xz") as package:
            installer_files = [
                member.name
                for member in package.getmembers()
                if member.isfile()
                and Path(member.name).parent == Path(f"rust-{version}-{TARGET}")
            ]
        return {
            "version": version,
            "target": TARGET,
            "archive_root": f"rust-{version}-{TARGET}",
            "archive_sha256": target["xz_hash"],
            "installer_files": installer_files,
        }

    return daily("rust-" + TARGET, prepare)


def owned_network():
    rows = json.loads(command("network", "list", "--format", "json"))
    if not any(row["id"] == NETWORK for row in rows):
        command("network", "create", "--label", f"purpose={PURPOSE}", NETWORK)
    row = json.loads(command("network", "inspect", NETWORK))[0]
    if (
        row["configuration"]["mode"] != "nat"
        or row["configuration"].get("labels", {}).get("purpose") != PURPOSE
    ):
        raise RuntimeError("owned Mihomo NAT network required")


def Guest(
    session,
    image,
    role,
    *,
    cache=None,
    source=False,
    capabilities=(),
    drop_capabilities=(),
):
    """Choose an owned compute backend without changing the interop consumer."""
    capabilities = tuple(capabilities)
    drop_capabilities = tuple(drop_capabilities)
    tun_consumer = role in _CONSUMER_ROLES
    limited_peer = role in {"icmp-peer", "quic-witness-peer"}
    allowed_drops = (
        {"NET_RAW"} if tun_consumer else {"SYS_ADMIN"} if limited_peer else set()
    )
    if (
        set(drop_capabilities) - allowed_drops
        or set(drop_capabilities) & set(capabilities)
        or (limited_peer and set(capabilities) != {"NET_ADMIN", "NET_RAW"})
        or set(capabilities) - {"NET_ADMIN", "SYS_ADMIN", "NET_RAW"}
        or (
            "NET_RAW" in capabilities
            and (not (tun_consumer or limited_peer) or "NET_ADMIN" not in capabilities)
        )
        or (
            "SYS_ADMIN" in capabilities
            and (
                not (
                    role in {"masque-peer", "ss-plugin-peer", "network-peer"}
                    or tun_consumer
                )
                or "NET_ADMIN" not in capabilities
            )
        )
    ):
        raise ValueError("unsupported interop container capability")
    if source and role not in _BUILDER_ROLES:
        raise ValueError("interop Vole source is only available to a builder")
    if tun_consumer or role in _BUILDER_ROLES or role == "core":
        return _ContainerGuest(
            session,
            image,
            role,
            cache=cache,
            source=source,
            capabilities=capabilities,
            drop_capabilities=drop_capabilities,
        )
    if role not in _SERVER_ROLES and re.fullmatch(r"pmtu-origin-[0-9]+", role) is None:
        raise ValueError("unsupported interop guest role")

    from ..server_vm import ServerGuest

    guest = ServerGuest(
        session.work,
        image,
        role=role,
        cache=cache,
        layout="interop",
        session=session,
        capabilities=capabilities,
        drop_capabilities=drop_capabilities,
    )
    session.guests.append(guest)
    return guest


class _ContainerGuest:
    def __init__(
        self,
        session,
        image,
        role,
        *,
        cache=None,
        source=False,
        capabilities=(),
        drop_capabilities=(),
    ):
        self.session, self.root, self.image = session, session.work, image
        self.name = f"vole-interop-{session.run_id}-{role}"
        self.cache, self.source = cache, source
        self.resource_arguments, self.memory_bytes = allocation(role, source=source)
        self.capabilities = capabilities
        self.drop_capabilities = drop_capabilities
        self.record = {
            "role": role,
            "name": self.name,
            "joined": False,
            "baseline_capabilities": list(BASELINE_CAPABILITIES),
        }
        if self.drop_capabilities or role in {"icmp-peer", "quic-witness-peer"}:
            self.record.update(
                added_capabilities=list(self.capabilities),
                dropped_capabilities=list(self.drop_capabilities),
            )
        session.guests.append(self)

    def __enter__(self):
        mounts = [
            (self.root, "/work", False),
            (BENCHMARK_ROOT / "src", "/benchmark/src", True),
            (FIXTURE_ROOT / "interop", "/benchmark/fixtures/interop", True),
            (FIXTURE_ROOT / "workload", "/benchmark/fixtures/workload", True),
        ]
        if self.cache is not None:
            mounts.append((self.cache, "/cache", False))
        if self.source:
            from ..core_vole_adapter import source_mounts
            from ..linux_builder import NATIVE_CACHE_PATH

            source_dir = self.session.source_dir
            if source_dir is None:
                raise ValueError("interop builder requires an explicit Vole source")
            mounts.append((source_dir, "/src/vole", True))
            mounts.extend(
                (Path(host), target, True)
                for host, target in source_mounts(source_dir, guest_source="/src/vole")
            )
            native_cache = BENCHMARK_ROOT / ".cache/vole-native-linux"
            native_cache.mkdir(parents=True, exist_ok=True)
            mounts.append((native_cache, NATIVE_CACHE_PATH, False))
        cargo = CACHE / "cargo"
        if cargo.is_symlink() or cargo.parent.is_symlink():
            raise ValueError("interop cargo cache must not use a symlink")
        cargo.mkdir(parents=True, exist_ok=True)
        binding = prepare_guest_kernel(self.root / "guest-kernels" / self.name)
        self.kernel_environment = binding
        command(
            "run",
            "--detach",
            "--name",
            self.name,
            "--label",
            f"purpose={PURPOSE}",
            "--label",
            f"vole-run={self.session.run_id}",
            "--network",
            f"{NETWORK},mtu=1500",
            *self.resource_arguments,
            "--arch",
            architecture(),
            *kernel_arguments(binding),
            *kernel_mount_arguments(binding),
            *[
                argument
                for item in BASELINE_CAPABILITIES
                for argument in ("--cap-add", item)
            ],
            *[
                argument
                for item in self.capabilities
                for argument in ("--cap-add", item)
            ],
            *[
                argument
                for item in self.drop_capabilities
                for argument in ("--cap-drop", item)
            ],
            "--env",
            "VOLE_INTEROP_ISOLATED=1",
            "--env",
            "BENCHMARK_ISOLATED=1",
            "--env",
            "BENCHMARK_INTEROP_WORK=/work",
            "--env",
            "CARGO_HOME=/cargo",
            "--env",
            "DEBIAN_FRONTEND=noninteractive",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PATH=/work/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "--mount",
            f"type=bind,source={cargo},target=/cargo",
            *[
                value
                for host, guest, readonly in mounts
                for value in (
                    "--mount",
                    f"type=bind,source={host},target={guest}"
                    + (",readonly" if readonly else ""),
                )
            ],
            "--entrypoint",
            "/bin/sh",
            self.image,
            "-ec",
            "exec sleep infinity",
        )
        row = json.loads(command("inspect", self.name))[0]
        resources = row["configuration"]["resources"]
        if resources["cpus"] != CPUS or resources["memoryInBytes"] != self.memory_bytes:
            raise RuntimeError(
                f"interop container allocation differs from {CPUS} CPU / "
                f"{self.memory_bytes // 1024**3} GiB"
            )
        self.ipv4 = row["status"]["networks"][0]["ipv4Address"].split("/")[0]
        self.ipv6 = row["status"]["networks"][0].get("ipv6Address", "").split("/")[0]
        release = command("exec", self.name, "/bin/cat", "/etc/os-release")
        self.record.update(ubuntu_identity(release))
        machine = command("exec", self.name, "/bin/uname", "-m").strip()
        if machine != machine_name():
            raise RuntimeError(
                "owned interop guest architecture differs from the native host"
            )
        kernel = command("exec", self.name, "/bin/uname", "-r").strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,255}", kernel) is None:
            raise RuntimeError("owned interop guest kernel release was not observed")
        if platform.system() == "Windows":
            observed_mtu = command(
                "exec", self.name, "/bin/cat", "/sys/class/net/eth0/mtu"
            ).strip()
            if not observed_mtu.isdecimal() or int(observed_mtu) != 1500:
                raise RuntimeError("owned interop guest MTU differs from 1500")
            self.record["mtu"] = int(observed_mtu)
        self.record.update(
            architecture=architecture(),
            machine=machine,
            kernel_release=kernel,
            cpus=resources["cpus"],
            memory_bytes=resources["memoryInBytes"],
            network="NAT",
        )
        if "SYS_ADMIN" in self.capabilities:
            namespace = container_backend.prepare_tun_namespace(
                self.name, execute=command
            )
            if namespace is not None:
                self.record["tun_namespace"] = namespace
        verify_guest_kernel(
            binding,
            execute=self.execute,
            record=self.record,
            log_dir=self.root / (self.name + "-kernel"),
        )
        verify_prepared_guest(self, self.root / (self.name + "-prepared-image.log"))
        return self

    def execute(self, argv, log, *, timeout=1800):
        result = run_command(
            container_backend.run_argv(
                ["container", "exec", self.name, *map(str, argv)]
            ),
            timeout=timeout,
            limit=4 * 1024**2,
        )
        Path(log).write_bytes(result.stdout)
        if result.returncode or not result.cleanup:
            raise RuntimeError(
                f"owned interop command failed: {Path(log).name}; "
                f"exit={result.returncode}; reason={result.reason or 'exit-status'}"
            )

    def python(self, mode, *, timeout=1200):
        self.execute(
            [
                "env",
                "PYTHONPATH=/benchmark/src",
                "python3",
                "-m",
                "container_benchmark.interop.mihomo_interop",
                mode,
                "/work",
            ],
            self.root / (mode + ".log"),
            timeout=timeout,
        )

    def stop(self):
        self.record["joined"] = False
        rows = json.loads(command("list", "--all", "--format", "json"))
        row = next((row for row in rows if row["id"] == self.name), None)
        if row is not None:
            labels = row["configuration"].get("labels", {})
            if (
                labels.get("purpose") != PURPOSE
                or labels.get("vole-run") != self.session.run_id
            ):
                raise RuntimeError("container ownership mismatch; refusing cleanup")
            if row["status"]["state"] == "running":
                command("stop", "--time", "5", self.name, timeout=15)
            after = next(
                (
                    item
                    for item in json.loads(command("list", "--all", "--format", "json"))
                    if item["id"] == self.name
                ),
                None,
            )
            if after is not None:
                labels = after["configuration"].get("labels", {})
                if (
                    labels.get("purpose") != PURPOSE
                    or labels.get("vole-run") != self.session.run_id
                ):
                    raise RuntimeError("container ownership changed during stop")
                command("delete", "--force", self.name, timeout=15)
        self.record["joined"] = not any(
            row["id"] == self.name
            for row in json.loads(command("list", "--all", "--format", "json"))
        )
        if not self.record["joined"]:
            raise RuntimeError("owned interop container cleanup incomplete")

    def __exit__(self, *_):
        self.stop()


def prepare_tools(session, *, extra_packages=()):
    """Freeze one prepared image; package installation belongs to its builder."""
    container_backend.ensure_runtime()
    print("Protocol interop dependencies: prepared Ubuntu image", flush=True)
    image, identity = ensure_prepared_image(session.work, extra_packages=extra_packages)
    return image, {
        "image": identity,
        "packages": identity["packages"],
        "rust": identity["rust"],
    }


def install_tools(guest, *, rust=None):
    """Verify preinstalled tools; each guest keeps its image filesystem intact."""
    from ..server_vm import ServerGuest

    if isinstance(guest, ServerGuest):
        guest.check_tools(toolchain=False)
        return
    verify_prepared_guest(guest, guest.root / (guest.name + "-tools-preflight.log"))
    if rust:
        if rust.get("target") != TARGET:
            raise ValueError("prepared Rust toolchain differs from the native target")
        guest.execute(
            ["/bin/sh", "-ec", "rustc -Vv; cargo --version"],
            guest.root / (guest.name + "-rust-preflight.log"),
            timeout=30,
        )


class Session:
    def __init__(self, source_dir=None):
        # The CLI/run entry requires a source for execution. Allow a source-free
        # Session only for offline ownership/cleanup regression tests.
        self.source_dir = (
            Path(source_dir).resolve(strict=True) if source_dir is not None else None
        )

    def __enter__(self):
        container_backend.ensure_host()
        if self.source_dir is not None:
            container_backend.ensure_runtime()
        SCRATCH.mkdir(parents=True, exist_ok=True)
        if SCRATCH.is_symlink() or SCRATCH.parent.is_symlink():
            raise ValueError("interop scratch must not use a symlink")
        self.work = Path(tempfile.mkdtemp(prefix="run-", dir=SCRATCH))
        self.run_id, self.guests, self.status = uuid.uuid4().hex[:12], [], "ERROR"
        (self.work / ".owned-session").write_text(self.run_id)
        self.previous_work = os.environ.get("BENCHMARK_INTEROP_WORK")
        os.environ["BENCHMARK_INTEROP_WORK"] = str(self.work)
        return self

    def __exit__(self, kind, error, _traceback):
        try:
            return self._finish(error)
        finally:
            if self.previous_work is None:
                os.environ.pop("BENCHMARK_INTEROP_WORK", None)
            else:
                os.environ["BENCHMARK_INTEROP_WORK"] = self.previous_work

    def _finish(self, error):
        failures = []
        for guest in reversed(self.guests):
            try:
                guest.stop()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                failures.append("owned interop guest cleanup failed")
        summary = self.work / "summary.md"
        try:
            text = (
                summary.read_text()
                if summary.is_file()
                else "No case summary available.\n"
            )
        except OSError:
            text = "Case summary could not be read.\n"
            failures.append("owned interop summary read failed")
        if CONCLUSIONS.is_symlink() or CONCLUSIONS.parent.is_symlink():
            raise ValueError("interop conclusions must not use a symlink")
        CONCLUSIONS.mkdir(parents=True, exist_ok=True)
        report = CONCLUSIONS / (
            datetime.now().astimezone().strftime("%Y%m%dT%H%M%S")
            + "-"
            + self.run_id
            + ".md"
        )

        def write_report(overall, cleanup):
            temporary = report.with_suffix(".tmp")
            try:
                temporary.write_text(
                    "Overall result: "
                    + overall
                    + "\n\n"
                    + text
                    + "\nCleanup: "
                    + cleanup
                    + "\n"
                )
                os.replace(temporary, report)
            finally:
                temporary.unlink(missing_ok=True)

        # Persist text before removing the raw evidence; a failed save leaves
        # scratch for recovery. PASS requires joined containers and artifacts.
        write_report(
            "ERROR" if failures or error is not None else "CLEANUP PENDING",
            "; ".join([*failures, "scratch cleanup pending"]),
        )
        if not failures:
            try:
                if (
                    self.work.is_symlink()
                    or self.work.parent != SCRATCH
                    or (self.work / ".owned-session").read_text() != self.run_id
                ):
                    raise ValueError("interop scratch ownership mismatch")
                shutil.rmtree(self.work)
            except (OSError, ValueError):
                failures.append("owned interop artifact cleanup failed")
        overall = "ERROR" if failures or error is not None else self.status
        write_report(overall, "; ".join(failures) or "complete")
        print(f"Text conclusion: {report}", flush=True)
        if failures:
            raise RuntimeError("; ".join(failures))
        return False
