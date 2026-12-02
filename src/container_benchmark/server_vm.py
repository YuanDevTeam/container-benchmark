"""SSH management of native server roles on one dedicated benchmark VM."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import uuid
from contextlib import contextmanager, suppress
from getpass import getpass
from pathlib import Path, PurePosixPath

from . import ownership
from . import server_vm_files as files
from .guest_architecture import machine_name
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT

CONFIG_ENV = "BENCHMARK_SERVER_VM"
SSH_TARGET = re.compile(r"(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9_.-]*")
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
_SUDO_PASSWORDS = {}
_SERVER_ARCHITECTURES = {"aarch64": "arm64", "x86_64": "amd64"}


def _network(value):
    if not isinstance(value, dict) or set(value) - {
        "interface",
        "ipv4",
        "gateway4",
        "ipv6",
        "gateway6",
    }:
        raise ValueError("server VM roles require explicit network settings")
    name = value.get("interface")
    if not isinstance(name, str) or not INTERFACE.fullmatch(name):
        raise ValueError("server VM role requires a Linux interface name")
    routes = {"interface": name}
    for version in (4, 6):
        addresses = value.get(f"ipv{version}", [])
        if not isinstance(addresses, list):
            raise ValueError("server VM address pools must be arrays")
        pool = [ipaddress.ip_interface(item) for item in addresses]
        if any(
            address.version != version
            or not address.ip.is_private
            or address.ip.is_loopback
            or address.ip.is_link_local
            or address.ip == address.network.network_address
            or (version == 4 and address.ip == address.network.broadcast_address)
            for address in pool
        ) or len({address.ip for address in pool}) != len(pool):
            raise ValueError(
                "server VM requires unique reserved private role addresses"
            )
        routes[f"ipv{version}"] = [str(address) for address in pool]
        gateway = value.get(f"gateway{version}")
        if gateway is not None:
            address = ipaddress.ip_address(gateway)
            if (
                address.version != version
                or not pool
                or address in {item.ip for item in pool}
                or not all(
                    address in item.network or (version == 6 and address.is_link_local)
                    for item in pool
                )
            ):
                raise ValueError("server VM gateway must be on the role network")
            routes[f"gateway{version}"] = str(address)
    if not routes["ipv4"] or (
        routes["ipv6"] and len(routes["ipv4"]) != len(routes["ipv6"])
    ):
        raise ValueError("server VM needs IPv4 slots and matching optional IPv6 slots")
    return routes


def configuration(path=None):
    selected = path if path is not None else os.environ.get(CONFIG_ENV)
    if not selected:
        raise ValueError(f"set {CONFIG_ENV} to the benchmark server VM JSON file")
    value = json.loads(Path(selected).read_text())
    if not isinstance(value, dict) or set(value) not in (
        {"ssh", "direct", "proxy"},
        {"ssh", "data", "proxy"},
        {"ssh", "management", "data", "proxy"},
    ):
        raise ValueError("unexpected server VM configuration")
    target = value.get("ssh")
    if not isinstance(target, str) or not SSH_TARGET.fullmatch(target):
        raise ValueError("server VM requires an SSH host or user@host")
    if "data" in value:
        return {"ssh": target} | _lan_networks(value)
    direct_value, proxy_value = value["direct"], value["proxy"]
    if isinstance(direct_value, dict) and "bind" in direct_value:
        return {"ssh": target} | _reused_networks(direct_value, proxy_value)
    direct, proxy = _network(direct_value), _network(proxy_value)
    if len(direct["ipv4"]) < 2:
        raise ValueError("server VM requires separate hit and miss origin addresses")
    for version in (4, 6):
        key = f"ipv{version}"
        if {ipaddress.ip_interface(item).ip for item in direct[key]} & {
            ipaddress.ip_interface(item).ip for item in proxy[key]
        }:
            raise ValueError("DIRECT and proxy address pools must be disjoint")
    return {
        "ssh": target,
        "direct": direct,
        "proxy": proxy,
    }


def _lan_networks(config):
    data, proxy = config["data"], config["proxy"]
    shared = "management" not in config
    networks = [("data", data, {"interface", "ipv4"})]
    if not shared:
        networks.append(("management", config["management"], {"interface"}))
    for role, value, fields in networks:
        if (
            not isinstance(value, dict)
            or set(value) != fields
            or not isinstance(value["interface"], str)
            or not INTERFACE.fullmatch(value["interface"])
        ):
            raise ValueError(f"server VM requires a valid {role} interface")
    interface = data["interface"]
    management = {"interface": interface} if shared else config["management"]
    if not shared and management["interface"] == interface:
        raise ValueError("server VM management and data require different interfaces")
    addresses = data["ipv4"]
    if (
        not isinstance(addresses, list)
        or len(addresses) != 3
        or not all(isinstance(address, str) for address in addresses)
        or len({ipaddress.IPv4Address(address) for address in addresses}) != 3
    ):
        raise ValueError(
            "server VM data requires three distinct reserved IPv4 addresses"
        )
    if not isinstance(proxy, dict) or set(proxy) != {"private4", "clients4"}:
        raise ValueError("server VM LAN proxy requires private4 and clients4")
    cn, other, ingress = addresses
    resolved = _reused_networks(
        {"bind": [{"interface": interface, "ipv4": ip} for ip in (cn, other)]},
        proxy | {"interface": interface, "ingress4": ingress},
    ) | {"management": management, "data": {"interface": interface}}
    if shared:
        resolved["sharedInterface"] = True
    return resolved


def _reused_networks(direct, proxy):
    binds = direct["bind"]
    if (
        set(direct) != {"bind"}
        or not isinstance(binds, list)
        or len(binds) != 2
        or not isinstance(proxy, dict)
    ):
        raise ValueError("reused VM topology requires two origin bindings and a proxy")
    dhcp = all(isinstance(bind, dict) and set(bind) == {"interface"} for bind in binds)
    proxy_keys = {"interface", "private4", "clients4"}
    if not dhcp:
        proxy_keys.add("ingress4")
    if set(proxy) != proxy_keys:
        raise ValueError("proxy ingress must follow the VM origin addressing mode")
    origins = []
    for bind in binds:
        if not isinstance(bind, dict) or set(bind) != (
            {"interface"} if dhcp else {"interface", "ipv4"}
        ):
            raise ValueError("both VM origins must use the same addressing mode")
        interface = bind["interface"]
        if not isinstance(interface, str) or not INTERFACE.fullmatch(interface):
            raise ValueError("invalid reused VM origin interface")
        origin = {"interface": interface}
        if not dhcp:
            ipv4 = ipaddress.IPv4Address(bind["ipv4"])
            if not _private_ipv4(ipv4):
                raise ValueError("invalid reused VM origin address")
            origin["ipv4"] = str(ipv4)
        origins.append(origin)
    interfaces = {origin["interface"] for origin in origins}
    if dhcp and len(interfaces) != 2:
        raise ValueError("DHCP origins require two distinct VM interfaces")
    origin_ips = {
        ipaddress.IPv4Address(origin["ipv4"]) for origin in origins if "ipv4" in origin
    }
    if not dhcp and len(origin_ips) != 2:
        raise ValueError("reused VM origins require distinct IPv4 addresses")
    interface = proxy["interface"]
    ingress = None if dhcp else ipaddress.IPv4Address(proxy["ingress4"])
    private = ipaddress.IPv4Network(proxy["private4"])
    clients = proxy["clients4"]
    if not isinstance(clients, list) or not clients:
        raise ValueError("reused VM proxy requires owned client IPv4 addresses")
    sources = {ipaddress.IPv4Address(address) for address in clients}
    if (
        not isinstance(interface, str)
        or interface not in interfaces
        or (ingress is not None and not _private_ipv4(ingress))
        or (
            ingress in origin_ips
            and {"interface": interface, "ipv4": str(ingress)} not in origins
        )
        or private.prefixlen != 30
        or not all(_private_ipv4(address) for address in private.hosts())
        or any(address in private for address in origin_ips | sources)
        or (ingress is not None and (ingress in private or ingress in sources))
    ):
        raise ValueError(
            "proxy ingress must use an owned interface and a separate private /30"
        )
    if sources & origin_ips or not all(_private_ipv4(address) for address in sources):
        raise ValueError("proxy clients require distinct private IPv4 addresses")
    forward = {
        "kind": "forward",
        "interface": interface,
        "interfaces": sorted(interfaces),
        "private4": str(private),
        "clients4": sorted(map(str, sources)),
    }
    if ingress is not None:
        forward["ingress4"] = str(ingress)
    return {"direct": {"kind": "bind", "bind": origins}, "proxy": forward}


def _dhcp_leases(links, interfaces):
    addresses = {}
    for interface in interfaces:
        link = next((row for row in links if row["ifname"] == interface), {})
        leases = [
            row
            for row in link.get("addr_info", ())
            if row.get("family") == "inet"
            and row.get("scope") == "global"
            and row.get("dynamic")
            and row.get("label", interface) == interface
            and not row.get("deprecated")
        ]
        if "UP" not in link.get("flags", ()) or len(leases) != 1:
            raise ValueError(
                f"VM interface {interface} needs one active DHCP IPv4 lease"
            )
        addresses[interface] = leases[0]
    return addresses


def resolve_configuration(path=None):
    """Discover VM leases before materializing the role addresses."""
    config = configuration(path)
    proxy = config["proxy"]
    lan = "management" in config
    shared = config.get("sharedInterface") is True
    if not lan and (proxy.get("kind") != "forward" or "ingress4" in proxy):
        return config
    target = config["ssh"]
    ip_command = ("ip", "-j", "-4", "address", "show", "scope", "global")
    command = ip_command
    if shared:
        command = ("sh", "-c", "uname -m && " + shlex.join(ip_command))
    proc = subprocess.run(
        _ssh_command(target, *command),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=15,
    )
    if proc.returncode:
        message = proc.stderr.decode(errors="replace").strip()
        raise RuntimeError(f"VM DHCP discovery failed for {target}: {message}")
    addresses = proc.stdout
    if shared:
        machine, _, addresses = addresses.partition(b"\n")
        machine = machine.decode("ascii", errors="replace").strip()
        if machine not in _SERVER_ARCHITECTURES:
            raise ValueError("server VM must report aarch64 or x86_64")
        config["serverMachine"] = machine
    links = json.loads(addresses)
    if lan:
        return _resolve_lan_networks(config, links)
    leases = _dhcp_leases(links, proxy["interfaces"])
    direct = {
        "bind": [
            origin | {"ipv4": leases[origin["interface"]]["local"]}
            for origin in config["direct"]["bind"]
        ]
    }
    forward = {key: proxy[key] for key in ("interface", "private4", "clients4")}
    forward["ingress4"] = leases[proxy["interface"]]["local"]
    return {"ssh": target} | _reused_networks(direct, forward)


def _resolve_lan_networks(config, links):
    interfaces = {role: config[role]["interface"] for role in ("management", "data")}
    leases = _dhcp_leases(links, dict.fromkeys(interfaces.values()))
    resolved = {}
    networks = {}
    for role, interface in interfaces.items():
        lease = leases[interface]
        prefix = lease.get("prefixlen")
        if type(prefix) is not int or not 1 <= prefix <= 32:
            raise ValueError(f"VM {role} DHCP lease has no usable IPv4 prefix")
        address = ipaddress.IPv4Interface(f"{lease['local']}/{prefix}")
        resolved[role] = {
            "interface": interface,
            "ipv4": str(address.ip),
            "prefixlen": prefix,
        }
        networks[role] = address.network
    lan = networks["data"]
    if not config.get("sharedInterface") and lan.overlaps(networks["management"]):
        raise ValueError("VM management and data DHCP networks must be disjoint")
    proxy = config["proxy"]
    private = ipaddress.IPv4Network(proxy["private4"])
    if any(private.overlaps(network) for network in networks.values()):
        raise ValueError("VM proxy private exit overlaps a DHCP network")
    aliases = [item["ipv4"] for item in config["direct"]["bind"]] + [proxy["ingress4"]]
    if any(
        address not in lan
        or address in (lan.network_address, lan.broadcast_address)
        or str(address) == resolved["data"]["ipv4"]
        for address in map(ipaddress.IPv4Address, aliases)
    ):
        raise ValueError(
            "VM reserved data addresses must be usable in the data DHCP subnet"
        )
    return config | resolved


def _ssh_command(target, *arguments):
    return [
        "ssh",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=5",
        target,
        shlex.join(map(str, arguments)),
    ]


def _private_ipv4(address):
    return any(address in network for network in _PRIVATE_NETWORKS)


_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


class ServerGuest:
    """One named server scope with an owned VM process and network namespace."""

    def __init__(
        self,
        root,
        image,
        *,
        role,
        cache=None,
        kernel=None,
        layout="pressure",
        session=None,
        capabilities=(),
        drop_capabilities=(),
        sources=None,
        upload_paths=(),
    ):
        if kernel is not None:
            raise ValueError(
                "--peer-kernel applies to container kernels, not the server VM"
            )
        if sources or layout not in {"pressure", "interop"}:
            raise ValueError("server VM accepts staged fixtures and binaries")
        self.root = Path(root)
        self.role, self.layout, self.cache = role, layout, cache
        self.capabilities, self.drop_capabilities = (
            tuple(capabilities),
            tuple(drop_capabilities),
        )
        self.session = session
        self.upload_paths = tuple(
            files.relative(path).as_posix() for path in upload_paths
        )
        self.token = uuid.uuid4().hex
        self.name = "vole-bench-server-" + self.token[:16]
        self.staging = self.root / "server-vm" / self.name
        self.log_dir = self.staging / "logs"
        self.peer = self
        self.record = {
            "role": role,
            "name": self.name,
            "backend": "ssh-vm",
            "started": False,
            "joined": False,
        }
        if self.upload_paths:
            self.record["workspaceUpload"] = {
                "paths": list(self.upload_paths),
                "archiveBytes": 0,
                "archives": 0,
            }
        self.ipv4 = self.ipv6 = ""
        self.source_ipv4 = self.source_ipv6 = ""
        self._launch_attempted = False
        self._remote_ready = False
        self.remote_stage = None
        self._local_files = {}
        self._file_lock = threading.RLock()

    def _ssh_argv(self, *arguments):
        return _ssh_command(self.config["ssh"], *arguments)

    def _ssh(self, *arguments, timeout=30, output=subprocess.PIPE, input_data=None):
        return subprocess.run(
            self._ssh_argv(*arguments),
            input=input_data,
            stdout=output,
            stderr=subprocess.PIPE if output == subprocess.PIPE else subprocess.STDOUT,
            check=True,
            timeout=timeout,
        ).stdout

    def _manage(self, action, *arguments, timeout=30, output=subprocess.PIPE):
        return self._sudo(
            *self._runtime_argv(action, *arguments),
            timeout=timeout,
            output=output,
        )

    def _runtime_argv(self, action, *arguments):
        return (
            "python3",
            "-B",
            self.remote_stage / "runtime.py",
            action,
            self.token,
            *arguments,
        )

    def _copy(self, source, target):
        subprocess.run(
            [
                "scp",
                "-q",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ConnectTimeout=5",
                str(source),
                str(target),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=180,
        )

    def _upload(self, source, name):
        self._copy(source, f"{self.config['ssh']}:{self.remote_stage / name}")

    def _download(self, name, target):
        self._copy(f"{self.config['ssh']}:{self.remote_stage / name}", target)

    def _push(self):
        with self._file_lock:
            current = files.inventory(self.root, projection=self.upload_paths)
            previous = self._local_files
            if self.upload_paths:
                # A received output outside this projection is not a deletion.
                previous = {
                    name: info
                    for name, info in previous.items()
                    if files.in_projection(name, self.upload_paths)
                }
            archive = self.staging / "input.tar"
            if files.pack(self.root, archive, previous, current):
                try:
                    self._upload(archive, archive.name)
                    if self.upload_paths:
                        record = self.record["workspaceUpload"]
                        record["archiveBytes"] += archive.stat().st_size
                        record["archives"] += 1
                    self._manage("import", timeout=180)
                finally:
                    archive.unlink(missing_ok=True)
            self._local_files = current

    def pull(self):
        """Collect completed VM outputs over SCP."""
        with self._file_lock:
            if self._manage("export", timeout=180).strip() == b"unchanged":
                return False
            archive = self.staging / "output.tar"
            try:
                self._download(archive.name, archive)
                received = files.unpack(self.root, archive)
                for name in received:
                    info = files.stamp(self.root / name)
                    if info is None:
                        self._local_files.pop(name, None)
                    else:
                        self._local_files[name] = info
                self._manage("ack-output")
            finally:
                archive.unlink(missing_ok=True)
            return True

    def _sudo(self, *argv, **options):
        password = _SUDO_PASSWORDS.get(self.config["ssh"])
        if password is None:
            return self._ssh("sudo", "-n", *argv, **options)
        return self._ssh(
            "sudo",
            "-S",
            "-p",
            "",
            *argv,
            input_data=password.encode() + b"\n",
            **options,
        )

    @contextmanager
    def watch(self, pull, push):
        if set(pull) & set(push):
            raise ValueError("server control paths must have exactly one owner")
        for name in (*pull, *push):
            files.relative(name)
        if any(not files.in_projection(name, self.upload_paths) for name in push):
            raise ValueError("server control input is outside the role upload paths")
        self._push()
        argv = self._runtime_argv("watch", json.dumps({"pull": pull, "push": push}))
        password = _SUDO_PASSWORDS.get(self.config["ssh"])
        sudo = ("sudo", "-n") if password is None else ("sudo", "-S", "-p", "")
        errors = []
        ready, stop = threading.Event(), threading.Event()

        def receive():
            try:
                while line := child.stdout.readline(files.CONTROL_LINE + 1):
                    if len(line) > files.CONTROL_LINE:
                        raise ValueError("oversize server control frame")
                    message = json.loads(line)
                    if message == {"ready": True}:
                        ready.set()
                    else:
                        with self._file_lock:
                            name = files.apply_control(self.root, message, pull)
                            info = files.stamp(self.root / name)
                            if info is None:
                                self._local_files.pop(name, None)
                            else:
                                self._local_files[name] = info
            except Exception as error:
                errors.append(error)
            finally:
                if not stop.is_set():
                    errors.append(
                        RuntimeError("VM control channel closed during the window")
                    )
                ready.set()

        def send():
            try:
                previous = {name: files.stamp(self.root / name) for name in push}
                while not stop.wait(0.05):
                    for name in push:
                        info = files.stamp(self.root / name)
                        if info == previous[name]:
                            continue
                        message = files.control_message(self.root, name)
                        child.stdin.write(json.dumps(message).encode() + b"\n")
                        child.stdin.flush()
                        previous[name] = info
            except Exception as error:
                errors.append(error)

        log = self.log_dir / f"control-{uuid.uuid4().hex[:8]}.log"
        primary = None
        with (
            log.open("wb") as output,
            subprocess.Popen(
                self._ssh_argv(*sudo, *argv),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=output,
            ) as child,
        ):
            if password is not None:
                child.stdin.write(password.encode() + b"\n")
                child.stdin.flush()
            reader = threading.Thread(target=receive, daemon=True)
            writer = threading.Thread(target=send, daemon=True)
            reader.start()
            writer.start()
            try:
                if not ready.wait(15):
                    raise TimeoutError("server VM control did not become ready")
                if errors:
                    raise errors[0]
                yield
            except BaseException as error:
                primary = error
                raise
            finally:
                stop.set()
                writer.join(3)
                if not writer.is_alive():
                    with suppress(BrokenPipeError):
                        child.stdin.close()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    errors.append(TimeoutError("server VM control did not join"))
                reader.join(3)
                writer.join(3)
                if child.returncode and not errors:
                    errors.append(
                        RuntimeError(f"server VM control exit {child.returncode}")
                    )
                if errors:
                    if primary is None:
                        raise errors[0]
                    primary.add_note(f"server VM control cleanup: {errors[0]}")

    def __enter__(self):
        self.config = resolve_configuration()
        related = "direct" if re.search(r"(?:^|-)origin(?:-|$)", self.role) else "proxy"
        network = self.config[related]
        if network.get("kind") == "forward" and self.layout != "pressure":
            raise ValueError(
                "reused VM proxy ingress requires pressure port publication"
            )
        self.record["sshHost"] = self.config["ssh"]
        self.log_dir.mkdir(mode=0o700, parents=True)
        witness = self.staging / "owner"
        witness.write_text(self.token)
        witness.chmod(0o600)
        try:
            self._sudo("true")
        except subprocess.CalledProcessError:
            if not sys.stdin.isatty():
                raise RuntimeError(
                    "server VM sudo needs an interactive terminal"
                ) from None
            target = self.config["ssh"]
            _SUDO_PASSWORDS[target] = getpass(f"Server VM sudo password ({target}): ")
            try:
                self._sudo("true")
            except BaseException:
                _SUDO_PASSWORDS.pop(target, None)
                raise
        shutil.copyfile(
            Path(__file__).with_name("server_vm_runtime.py"),
            self.staging / "runtime.py",
        )
        payload_root = self.staging / "payload"
        fixtures = payload_root / "fixtures"
        shutil.copytree(
            BENCHMARK_ROOT / "src" / "container_benchmark",
            fixtures / "src" / "container_benchmark",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        for part in ("interop", "workload"):
            shutil.copytree(
                FIXTURE_ROOT / part,
                fixtures / "fixtures" / part,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        if self.cache is not None:
            shutil.copytree(
                Path(self.cache).resolve(strict=True),
                payload_root / "cache",
                symlinks=True,
            )
        else:
            (payload_root / "cache").mkdir()
        prefix = f"/var/tmp/vole-bench-server-{self.token}-"
        remote = self._ssh("mktemp", "-d", prefix + "XXXXXXXX").decode().strip()
        if not re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9]{8}", remote):
            raise RuntimeError("unexpected owned server VM staging path")
        self.remote_stage = PurePosixPath(remote)
        self.record["remoteStage"] = remote
        active = self.staging / "active"
        payload = {
            "role": self.role,
            "network": network,
            "work": str(self.remote_stage / "work"),
            "stage": str(self.remote_stage),
            "workRelative": "pressure-peers"
            if self.layout == "pressure" and self.role == "protocol-peer"
            else ".",
            "capabilities": list(self.capabilities),
            "dropCapabilities": list(self.drop_capabilities),
        }
        if network.get("kind") in {"bind", "forward"}:
            payload["originBindings"] = self.config["direct"]["bind"]
        if "management" in self.config:
            payload["lanTopology"] = {
                "management": self.config["management"],
                "data": self.config["data"],
                "proxy": self.config["proxy"],
            }
        if self.config.get("sharedInterface"):
            payload["lanTopology"]["sharedInterface"] = True
            payload["serverMachine"] = self.config["serverMachine"]
        try:
            ownership.register_server_vm(self.name, active)
            active.touch(exist_ok=False)
            self._upload(witness, "owner")
            self._upload(self.staging / "runtime.py", "runtime.py")
            self._upload(Path(files.__file__), "server_vm_files.py")
            self._remote_ready = True
            archive = self.staging / "payload.tar"
            try:
                files.pack(payload_root, archive, {}, files.inventory(payload_root))
                self._upload(archive, archive.name)
                self._manage("bootstrap", timeout=180)
            finally:
                archive.unlink(missing_ok=True)
                shutil.rmtree(payload_root)
            self._push()
            self._launch_attempted = True
            ready = json.loads(self._manage("start", json.dumps(payload), timeout=45))
            runtime = ready["serverVM"]
            expected_machine = self.config.get("serverMachine") or machine_name()
            if runtime["machine"] != expected_machine:
                raise RuntimeError(
                    "server VM architecture differs from the staged Linux binaries"
                )
            self.ipv4, self.ipv6 = ready["ipv4"], ready["ipv6"]
            self.source_ipv4 = ready.get("sourceIPv4", self.ipv4)
            self.source_ipv6 = ready.get("sourceIPv6", self.ipv6)
            self.record.update(
                ready,
                started=True,
                architecture=_SERVER_ARCHITECTURES[expected_machine],
                machine=runtime["machine"],
                kernel_release=runtime["kernelRelease"],
                network="bridged-vm",
            )
        except BaseException as error:
            try:
                self.stop()
            except Exception as cleanup:
                error.add_note(f"server VM cleanup failed: {cleanup}")
            raise
        return self

    def execute(self, argv, log, *, timeout=1800):
        if not self.record["started"] or self.record["joined"]:
            raise RuntimeError("server VM role is not running")
        self._push()
        try:
            with Path(log).open("wb") as output:
                self._manage(
                    "exec",
                    max(1, int(timeout)),
                    *map(str, argv),
                    timeout=timeout + 10,
                    output=output,
                )
        except BaseException as error:
            try:
                self.pull()
            except Exception as transfer:
                error.add_note(f"server VM output collection failed: {transfer}")
            raise
        self.pull()

    def wait_tcp(self, port, *, timeout=15):
        self.execute(
            [
                "python3",
                "-B",
                "-c",
                "import socket,sys,time\n"
                "end=time.monotonic()+float(sys.argv[3])\n"
                "while time.monotonic()<end:\n"
                " try:\n"
                "  address=(sys.argv[1],int(sys.argv[2]))\n"
                "  with socket.create_connection(address,0.2): break\n"
                " except OSError: time.sleep(0.05)\n"
                "else: raise SystemExit('server VM TCP readiness timed out')",
                self.source_ipv4,
                str(port),
                str(timeout),
            ],
            self.log_dir / f"tcp-{port}.log",
            timeout=timeout + 2,
        )
        self.record["ready"] = True

    def publish(self, *, tcp=(), udp=()):
        if self.record.get("networkMode") == "forward" and (tcp or udp):
            ports = {"tcp": sorted(set(tcp)), "udp": sorted(set(udp))}
            self._manage("publish", json.dumps(ports))
            self.record["publishedPorts"] = ports

    def select_work(self, directory):
        relative = Path(directory).resolve().relative_to(self.root.resolve()).as_posix()
        self._push()
        self._manage("select-work", relative)

    def check_tools(self, *, toolchain=False):
        tools = ["python3", "ip", "ss", "nft", "openssl", "ethtool"]
        if toolchain:
            tools += ["cc", "go"]
        self.execute(
            ["/bin/sh", "-ec", 'for tool do command -v "$tool"; done', "sh", *tools],
            self.log_dir / "tools.log",
            timeout=10,
        )

    def python(self, mode, path=None, log=None, *arguments, module=None, timeout=1800):
        if path is None:
            path = "/work"
            log = self.root / (mode + ".log")
            module = module or "container_benchmark.interop.mihomo_interop"
        self.execute(
            [
                "python3",
                "-B",
                "-m",
                module or "container_benchmark.core_comparison",
                mode,
                str(path),
                *map(str, arguments),
            ],
            log,
            timeout=timeout,
        )

    def stop(self):
        if self.remote_stage is not None and not self.record["joined"]:
            if self._launch_attempted:
                self._manage("stop", timeout=30)
                # A pending archive may predate the final process receipts.
                while self.pull():
                    pass
            if self._remote_ready:
                self._manage("discard")
            else:
                # Startup has not acquired privileges or created any VM roles.
                self._ssh("rm", "-rf", "--", self.remote_stage)
            (self.staging / "active").unlink(missing_ok=True)
        self.record["joined"] = True

    def __exit__(self, *_):
        self.stop()


@contextmanager
def watch_server_files(guest, *relative_paths, push=()):
    """Bridge exact legacy control files for the duration of an owned command."""
    if isinstance(guest, ServerGuest):
        with guest.watch(relative_paths, push):
            yield
    else:
        yield


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Inspect benchmark VM networking")
    parser.add_argument("config", type=Path)
    parser.add_argument("--check", action="store_true", help="validate without SSH")
    args = parser.parse_args()
    read_configuration = configuration if args.check else resolve_configuration
    print(json.dumps(read_configuration(args.config)))
