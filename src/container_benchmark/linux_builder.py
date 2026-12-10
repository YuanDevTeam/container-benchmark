"""One owned native GNU/Linux VM; public builder packages use the daily cache."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import re
import subprocess
import tarfile
import time
import tomllib
import urllib.request
import uuid
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

from . import container_backend
from .container_resources import CPUS, allocation
from .containers import (
    NETWORK,
    PURPOSE,
    ContainerPeer,
    command,
    owned_network,
    run_logged,
    ubuntu_identity,
)
from .download_cache import daily
from .guest_architecture import architecture, machine_name, rust_target
from .inputs import save, sha256
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .prepared_image import DEPENDENCY_PACKAGES

PACKAGES = DEPENDENCY_PACKAGES
NATIVE_CACHE_PATH = "/usr/local/vole-native"
RUST_TARGET = rust_target()
RUST_ARCHIVE = f"rust-stable-{RUST_TARGET}.tar.xz"
RUST_CHANNEL_URL = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
RUST_COMPONENTS = ("rustc", "cargo", "rust-std-" + RUST_TARGET)
GUEST_PATH = (
    "/run/benchmark/rust/bin:/usr/local/sbin:/usr/local/bin:"
    "/usr/sbin:/usr/bin:/sbin:/bin"
)
GUEST_HOSTNAME = "benchmark"


def published_ports(specifications):
    """Normalize explicit manager port mappings before acquiring a guest."""
    result = []
    bindings = set()
    for specification in specifications:
        if not isinstance(specification, str):
            raise ValueError("published ports require IPv4:host:container/protocol")
        match = re.fullmatch(r"([^:]+):([0-9]+):([0-9]+)/(tcp|udp)", specification)
        if match is None:
            raise ValueError("published ports require IPv4:host:container/protocol")
        address, host, container, protocol = match.groups()
        try:
            address = str(ipaddress.IPv4Address(address))
        except ipaddress.AddressValueError as error:
            raise ValueError("published port host address must be IPv4") from error
        host, container = int(host), int(container)
        if not (1 <= host <= 65535 and 1 <= container <= 65535):
            raise ValueError("published ports must be in 1..65535")
        binding = (address, host, protocol)
        if binding in bindings:
            raise ValueError("duplicate published host port")
        bindings.add(binding)
        result.append(f"{address}:{host}:{container}/{protocol}")
    return tuple(result)


def kernel_file_identity(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("explicit peer kernel must be a nonempty regular file")
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha256(path)}


def rust_release(manifest):
    package = manifest["pkg"]["rust"]
    target = package["target"][RUST_TARGET]
    source = target["xz_url"]
    checksum = target["xz_hash"]
    if target["available"] is not True:
        raise ValueError("official stable Rust native target is unavailable")
    if not source.startswith("https://static.rust-lang.org/dist/"):
        raise ValueError("Rust stable archive must use the official HTTPS distribution")
    if not re.fullmatch(r"[0-9a-f]{64}", checksum):
        raise ValueError("invalid official Rust stable manifest checksum")
    return {
        "source_url": source,
        "date": manifest["date"],
        "version": package["version"],
        "archive_sha256": checksum,
    }


def rust_toolchain(root):
    """Daily official stable tar, checksum, and actual installer component manifest."""

    def prepare(staging):
        with urllib.request.urlopen(RUST_CHANNEL_URL, timeout=30) as response:
            raw = response.read(4 * 1024 * 1024)
        release = rust_release(tomllib.loads(raw.decode("utf-8")))
        (staging / "channel-rust-stable.toml").write_bytes(raw)
        archive = staging / RUST_ARCHIVE
        digest = hashlib.sha256()
        deadline = time.monotonic() + 900
        with (
            urllib.request.urlopen(release["source_url"], timeout=30) as response,
            archive.open("xb") as output,
        ):
            while chunk := response.read(1024 * 1024):
                if time.monotonic() >= deadline:
                    raise TimeoutError("official Rust archive download timed out")
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != release["archive_sha256"]:
            raise ValueError("official Rust archive checksum mismatch")
        with tarfile.open(archive, "r:xz") as package:
            members = package.getmembers()
            roots = {PurePosixPath(item.name).parts[0] for item in members}
            if len(roots) != 1:
                raise ValueError("official Rust archive requires one package root")
            package_root = roots.pop()
            if not re.fullmatch(r"rust-[0-9.]+-" + RUST_TARGET, package_root):
                raise ValueError("official Rust archive target/version root mismatch")
            with package.extractfile(package_root + "/components") as source:
                available = source.read().decode("ascii").splitlines()
            if not all(component in available for component in RUST_COMPONENTS):
                raise ValueError("official Rust archive lacks requested components")
            installer_files = [
                item.name
                for item in members
                if item.isfile()
                and PurePosixPath(item.name).parent == PurePosixPath(package_root)
            ]
            if package_root + "/install.sh" not in installer_files:
                raise ValueError("official Rust archive lacks its installer")
        return {
            **release,
            "target": RUST_TARGET,
            "archive_root": package_root,
            "components": list(RUST_COMPONENTS),
            "installer_files": installer_files,
        }

    record = daily(
        "rust-official-stable:" + RUST_TARGET,
        prepare,
        directory=root / "rust-toolchain",
    )
    save(root / "rust-toolchain/toolchain.json", record)
    return record


class LinuxGuest:
    """The VM owns namespace/firewall state and every guest-side child."""

    def __init__(
        self,
        root,
        image,
        *,
        sources=None,
        extra_mounts=(),
        cache=None,
        network=NETWORK,
        role="core",
        kernel=None,
        kernel_manifest=None,
        publish_ports=(),
        ipvlan_addresses=(),
    ):
        self.root = Path(root)
        self.image = image
        self.cache = cache
        self.role = role
        self.runtime_tun = role not in {
            "builder",
            "packages",
        } and not role.endswith("-builder")
        # Docker can set non-runtime UTS hostnames without adding SYS_ADMIN.
        self.declared_hostname = (
            GUEST_HOSTNAME
            if container_backend.is_windows() and not self.runtime_tun
            else None
        )
        self.publish_ports = published_ports(publish_ports)
        self.ipvlan_addresses = tuple(ipvlan_addresses)
        self._ipvlan = None
        if self.ipvlan_addresses:
            if not container_backend.is_windows():
                raise ValueError("Docker IPvlan attachment requires Windows")
            network = "none"
        elif network not in (NETWORK, "default"):
            raise ValueError("unsupported owned Linux guest network")
        self.network = network
        self.kernel = kernel_file_identity(kernel) if kernel is not None else None
        self.kernel_manifest = kernel_manifest
        self.resource_arguments, self.memory_bytes = allocation(role)
        self.sources = {
            name: Path(path).resolve(strict=True)
            for name, path in (sources or {}).items()
        }
        if any(
            re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) is None for name in self.sources
        ):
            raise ValueError("source names must be safe explicit core/dependency names")
        mounted = {f"/src/cores/{name}": host for name, host in self.sources.items()}
        self.extra_mounts = []
        for host, guest in extra_mounts:
            host = Path(host).resolve(strict=True)
            target = PurePosixPath(guest)
            if (
                not target.is_absolute()
                or ".." in target.parts
                or str(target)
                in ("/", "/src", "/src/benchmark", "/run/benchmark", NATIVE_CACHE_PATH)
            ):
                raise ValueError("invalid explicit dependency mount target")
            target = str(target)
            if target in mounted:
                if mounted[target] != host:
                    raise ValueError("explicit source/dependency mount collision")
                continue
            mounted[target] = host
            self.extra_mounts.append((host, target))
        self.lab = SimpleNamespace(run_id=uuid.uuid4().hex[:12], mtu=1500)
        self.peer = ContainerPeer(self.lab, self.root, role)
        self.record = self.peer.record
        self.record["published_ports"] = list(self.publish_ports)
        self.record["launchAttempted"] = False
        self.log_dir = self.root / "containers" / self.peer.name
        self.log_dir.mkdir(parents=True, exist_ok=True)

    @property
    def name(self):
        return self.peer.name

    def __enter__(self):
        from .kernel_environment import (
            kernel_arguments,
            kernel_mount_arguments,
            prepare_guest_kernel,
            verify_guest_kernel,
            verify_kernel_override,
        )
        from .prepared_image import verify_prepared_guest

        # All roles, including dependency/image builders, use the same profile.
        # Preparation happens before acquiring any guest or network resource.
        if self.role == "image-builder":
            if (
                re.fullmatch(
                    r"docker\.io/library/ubuntu@sha256:[0-9a-f]{64}", self.image
                )
                is None
            ):
                raise ValueError(
                    "image-builder requires the pinned official Ubuntu base"
                )
            self.record["bootstrapImage"] = {
                "ref": self.image,
                "purpose": "prepare the shared dependency image",
            }
        self.kernel_environment = (
            prepare_guest_kernel(self.log_dir)
            if self.kernel_manifest is None
            else prepare_guest_kernel(self.log_dir, manifest=self.kernel_manifest)
        )
        if self.kernel is not None:
            verify_kernel_override(self.kernel_environment, self.kernel["path"])
        self.kernel = kernel_file_identity(self.kernel_environment["paths"]["image"])
        runtime_tun = self.runtime_tun
        if container_backend.is_windows():
            guest_capabilities = (
                (
                    "--cap-add",
                    "NET_ADMIN",
                    "--cap-add",
                    "SYS_ADMIN",
                    *container_backend.DOCKER_TUN_DEVICE,
                )
                if runtime_tun
                else ()
            )
        else:
            guest_capabilities = ("--cap-add", "ALL")
        try:
            if self.kernel is not None:
                self._check_kernel()
                self.record["kernel"] = dict(self.kernel)
            if self.network == NETWORK:
                owned_network()
            cargo_cache = BENCHMARK_ROOT / ".cache/cargo-linux"
            for folder in ("registry", "git"):
                (cargo_cache / folder).mkdir(parents=True, exist_ok=True)
            native_mount = []
            if "vole" in self.sources:
                native_cache = BENCHMARK_ROOT / ".cache/vole-native-linux"
                native_cache.mkdir(parents=True, exist_ok=True)
                native_mount = [
                    "--mount",
                    f"type=bind,source={native_cache},target={NATIVE_CACHE_PATH}",
                ]
            self.record["launchAttempted"] = True
            command(
                "run",
                "--detach",
                "--name",
                self.name,
                *(
                    ("--hostname", self.declared_hostname)
                    if self.declared_hostname
                    else ()
                ),
                "--label",
                f"purpose={PURPOSE}",
                "--label",
                f"benchmark-run={self.lab.run_id}",
                "--network",
                "none" if self.network == "none" else f"{self.network},mtu=1500",
                *[
                    argument
                    for specification in self.publish_ports
                    for argument in ("--publish", specification)
                ],
                *kernel_arguments(self.kernel_environment),
                *self.resource_arguments,
                "--arch",
                architecture(),
                *guest_capabilities,
                "--env",
                "PATH=" + GUEST_PATH,
                "--env",
                "CARGO_HOME=/usr/local/cargo",
                "--env",
                "DEBIAN_FRONTEND=noninteractive",
                "--env",
                "BENCHMARK_ISOLATED=1",
                "--mount",
                f"type=bind,source={self.root},target=/run/benchmark",
                "--mount",
                f"type=bind,source={BENCHMARK_ROOT},target=/src/benchmark,readonly",
                *kernel_mount_arguments(self.kernel_environment),
                *[
                    argument
                    for name, host in self.sources.items()
                    for argument in (
                        "--mount",
                        f"type=bind,source={host},target=/src/cores/{name},readonly",
                    )
                ],
                *[
                    argument
                    for host, guest in self.extra_mounts
                    for argument in (
                        "--mount",
                        f"type=bind,source={host},target={guest},readonly",
                    )
                ],
                *[
                    argument
                    for folder in ("registry", "git")
                    for argument in (
                        "--mount",
                        f"type=bind,source={cargo_cache / folder},"
                        f"target=/usr/local/cargo/{folder}",
                    )
                ],
                *native_mount,
                *(
                    ["--mount", f"type=bind,source={self.cache},target=/cache"]
                    if self.cache
                    else []
                ),
                "--entrypoint",
                "/bin/sh",
                self.image,
                "-ec",
                "exec sleep infinity",
                timeout=60,
            )
            self.record.update(
                started=True,
                network_mode=(
                    "docker-ipvlan"
                    if self.ipvlan_addresses
                    else "nat-build-only"
                    if self.network == "default"
                    else "nat"
                ),
            )
            state = json.loads(command("inspect", self.name))[0]
            self.record["published_ports_observed"] = state["configuration"].get(
                "publishedPorts"
            )
            resources = state["configuration"]["resources"]
            self.record.update(
                cpus=resources["cpus"], memory_bytes=resources["memoryInBytes"]
            )
            if (
                self.record["cpus"] != CPUS
                or self.record["memory_bytes"] != self.memory_bytes
            ):
                raise RuntimeError(
                    f"Ubuntu guest resource allocation differs from {CPUS} CPU/"
                    f"{self.memory_bytes // 1024**3} GiB"
                )
            self.record.update(
                ubuntu_identity(
                    command("exec", self.name, "/bin/cat", "/etc/os-release")
                )
            )
            machine = command("exec", self.name, "/bin/uname", "-m").strip()
            if machine != machine_name():
                raise RuntimeError(
                    "owned guest architecture differs from the native host"
                )
            self.record.update(architecture=architecture(), machine=machine)
            release = command("exec", self.name, "/bin/uname", "-r").strip()
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,255}", release) is None:
                raise RuntimeError("owned guest kernel release was not observed")
            self.record["kernel_release"] = release
            if self.kernel is not None:
                self.record["kernel"]["uname_release"] = release
                self._check_kernel()
            verify_guest_kernel(
                self.kernel_environment, self.execute, self.record, self.log_dir
            )
            if self.role != "image-builder":
                verify_prepared_guest(self)
            if self.ipvlan_addresses:
                from . import windows_uwp_docker_net as docker_net

                container_id = docker_net._run(
                    [
                        *docker_net.DOCKER,
                        "container",
                        "inspect",
                        "--format",
                        "{{.Id}}",
                        self.name,
                    ]
                )
                self._ipvlan = docker_net.attach(container_id, self.ipvlan_addresses)
                self.record["ipvlan"] = dict(self._ipvlan)
                mtu = self._ipvlan["mtu"]
                self.ipv4 = self.ipvlan_addresses[0]
                self.ipv6 = ""
            else:
                network = state["status"]["networks"][0]
                if platform.system() == "Windows":
                    observed_mtu = command(
                        "exec", self.name, "/bin/cat", "/sys/class/net/eth0/mtu"
                    ).strip()
                    if not observed_mtu.isdecimal():
                        raise RuntimeError("owned guest network MTU was not observed")
                    mtu = int(observed_mtu)
                else:
                    mtu = network["mtu"]
                self.ipv4 = network["ipv4Address"].split("/")[0]
                self.ipv6 = network.get("ipv6Address", "").split("/")[0]
            if mtu != 1500:
                raise RuntimeError("Linux benchmark guest MTU differs from 1500")
            self.record["mtu"] = mtu
            if runtime_tun:
                namespace = container_backend.prepare_tun_namespace(
                    self.name, execute=command
                )
                if namespace is not None:
                    self.record["tun_namespace"] = namespace
            return self
        except BaseException as primary:
            self.record["startup_error"] = {"kind": type(primary).__name__}
            boot_log = self.log_dir / "boot-failure.log"
            boot_record = {"path": str(boot_log), "captured": False}
            self.record["boot_failure_log"] = boot_record
            try:
                arguments = (
                    ["logs", "--tail", "120", self.name]
                    if container_backend.is_windows()
                    else ["logs", "--boot", "-n", "120", self.name]
                )
                text = command(*arguments, timeout=5)
                boot_log.write_bytes(text.encode()[-65536:])
                boot_record.update(captured=True, bytes=boot_log.stat().st_size)
            except BaseException as failure:
                kind = type(failure).__name__
                boot_record["error"] = {"kind": kind}
                primary.add_note("Owned guest boot log capture failed: " + kind)
            try:
                self._cleanup_guest()
            except BaseException as failure:
                kind = type(failure).__name__
                self.record["startup_cleanup_error"] = {"kind": kind}
                primary.add_note("Owned guest startup cleanup failed: " + kind)
            raise

    def _cleanup_guest(self):
        attachment = self._ipvlan
        self._ipvlan = None
        detach_error = None
        if attachment is not None:
            from . import windows_uwp_docker_net as docker_net

            try:
                docker_net.detach(attachment)
            except BaseException as error:
                detach_error = error
        self.peer.stop()
        if attachment is not None:
            from . import windows_uwp_docker_net as docker_net

            docker_net.assert_detached(attachment)
            self.record["ipvlanDetached"] = detach_error is None
        if detach_error is not None:
            raise detach_error

    def _check_kernel(self):
        if kernel_file_identity(self.kernel["path"]) != self.kernel:
            raise RuntimeError("explicit peer kernel changed during guest startup")

    def execute(self, argv, log, *, timeout=1800):
        run_logged(["container", "exec", self.name, *argv], log, timeout=timeout)

    def python(
        self,
        mode,
        path,
        log,
        *arguments,
        module="container_benchmark.core_comparison",
        timeout=1800,
    ):
        self.execute(
            [
                "env",
                "PYTHONDONTWRITEBYTECODE=1",
                "PYTHONPATH=/src/benchmark/src",
                "BENCHMARK_WORK_DIR=/run/benchmark",
                "BENCHMARK_ISOLATED=1",
                "python3",
                "-m",
                module,
                mode,
                str(path),
                *map(str, arguments),
            ],
            log,
            timeout=timeout,
        )

    def __exit__(self, *_):
        self._cleanup_guest()


def builder_inputs(root):
    """Freeze one reusable image with all public build/runtime dependencies."""
    from .prepared_image import ensure_prepared_image

    container_backend.ensure_runtime()
    pinned, image = ensure_prepared_image(Path(root))
    save(Path(root) / "builder-image.json", image)
    return pinned, {
        "image": image,
        "packages": image["packages"],
        "toolchain": image["rust"],
    }


def _configure_hostname(guest):
    # Mieru derives implicit wire defaults from the runtime hostname.
    log = guest.log_dir / "hostname.log"
    check = "import json,socket; print(json.dumps({'hostname': socket.gethostname()}))"
    arguments = []
    if guest.declared_hostname is None:
        check = "import socket,sys; socket.sethostname(sys.argv[1].encode()); " + check
        arguments.append(GUEST_HOSTNAME)
    guest.execute(
        ["python3", "-B", "-c", check, *arguments],
        log,
        timeout=10,
    )
    observed = json.loads(log.read_text())
    if observed != {"hostname": GUEST_HOSTNAME}:
        raise RuntimeError("owned guest hostname differs from the fixed test input")
    guest.record.update(observed)


def install_tools(guest, *, toolchain=True):
    """Verify preinstalled dependencies and the per-guest hostname."""
    from .prepared_image import verify_prepared_guest
    from .server_vm import ServerGuest

    if isinstance(guest, ServerGuest):
        guest.check_tools(toolchain=toolchain)
        return
    verify_prepared_guest(guest, guest.log_dir / "prepared-image-check.log")
    _configure_hostname(guest)
    guest.execute(
        [
            "/bin/sh",
            "-ec",
            "for tool in cc c++ make git clang cmake ninja pkg-config perl patch curl "
            "python3 ip iptables ip6tables sysctl unshare mount nsenter ping file xz "
            'tar zip unzip wg; do command -v "$tool" >/dev/null; done; '
            + ("rustc -Vv; cargo --version; " if toolchain else "")
            + "git --version; clang --version; "
            "python3 --version; ip -V; iptables --version; uname -r",
        ],
        guest.log_dir / "tools-preflight.log",
        timeout=30,
    )


def build_traffic(root):
    """Use the host Go toolchain only for CGO-free Linux fixture compilation."""
    artifacts = root / "artifacts"
    artifacts.mkdir(exist_ok=True)
    run_logged(
        [
            "go",
            "build",
            "-trimpath",
            "-o",
            artifacts / "traffic-linux",
            FIXTURE_ROOT / "workload/traffic.go",
            FIXTURE_ROOT / "workload/experience.go",
            FIXTURE_ROOT / "workload/tls.go",
            FIXTURE_ROOT / "workload/dns_pressure.go",
            FIXTURE_ROOT / "workload/pacing_linux.go",
        ],
        artifacts / "traffic-build.log",
        env=os.environ
        | {"GOOS": "linux", "GOARCH": architecture(), "CGO_ENABLED": "0"},
        timeout=180,
    )
    result = subprocess.check_output(["go", "version"], text=True).strip()
    host_os = {"Darwin": "darwin", "Windows": "windows"}.get(platform.system())
    if host_os is None or not re.fullmatch(
        r"go version go[0-9.]+ " + host_os + "/" + architecture(), result
    ):
        raise RuntimeError("unsupported host Go toolchain identity")
    return result
