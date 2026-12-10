"""Reusable owned peer VM and joined server processes for capacity profiles."""

from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request
from copy import deepcopy
from pathlib import Path

from . import container_backend
from .inputs import (
    materialize_input_directory,
    materialize_readonly_input,
    redact,
    save,
    sha256,
)
from .interop import mihomo_interop as reference
from .peer_buffers import RECEIVE_BYTES, receive_buffer_profile
from .port_budget import masque_dns_port, validate_profile_ports
from .pressure_peer_health import (
    MASQUE_DNS_SCRIPT,
    MAX_PROCESSES,
    bounded_text,
    read_json,
)
from .protocol_peer import COVER_PORT, PORT, _reality_keys
from .server_vm import ServerGuest

MODULE = "container_benchmark.pressure_peers"


def _log_evidence(path, *, fragments=False):
    try:
        with path.open("rb") as source:
            size = os.fstat(source.fileno()).st_size
            record = {"bytes": size}
            if fragments and size > 2048:
                # Search a fixed prefix of the initial file snapshot. Accepted
                # connection logs can precede Go's failure and upper stack.
                scan = source.read(min(size, 1024 * 1024))
                failure = re.search(rb"(?m)^(?:panic:|fatal error:)", scan)
                head_offset = failure.start() if failure is not None else 0
                tail_offset = size - 1024
                source.seek(head_offset)
                head = source.read(min(1024, size - head_offset))
                source.seek(tail_offset)
                tail = source.read(1024)
                texts = {
                    "head": head.decode(errors="replace"),
                    "tail": tail.decode(errors="replace"),
                }
                overlap = max(
                    0,
                    min(head_offset + len(head), tail_offset + len(tail))
                    - max(head_offset, tail_offset),
                )
                record["fragments"] = {
                    "head_offset": head_offset,
                    "head_bytes": len(head),
                    "tail_offset": tail_offset,
                    "tail_bytes": len(tail),
                    "omitted_bytes": size - len(head) - len(tail) + overlap,
                }
            else:
                source.seek(max(0, size - 2048))
                texts = {"tail": source.read(min(size, 2048)).decode(errors="replace")}
        for name, text in texts.items():
            record[name] = re.sub(
                r"(?<![\w./])[A-Za-z0-9+/_-]{24,}={0,2}(?![\w./])",
                "<material>",
                redact(text),
            )
        return record
    except (OSError, ValueError) as error:
        return {"unavailable": type(error).__name__}


@contextlib.contextmanager
def origin_tso(origin, root, index):
    """Normalize tunnel origin TSO and restore this owned guest interface."""

    def set_flag(value, label):
        log = root / f"origin-{index}-tso-{label}.json"
        origin.execute(
            [
                "env",
                "BENCHMARK_ISOLATED=1",
                "python3",
                "-B",
                "/src/benchmark/fixtures/interop/masque_origin_tso.py",
                str(value),
            ],
            log,
            timeout=15,
        )
        if log.stat().st_size > 256:
            raise ValueError("origin TSO readback exceeded its bound")
        result = json.loads(log.read_text())
        if (
            set(result) != {"tso_before", "tso_after"}
            or type(result["tso_before"]) is not int
            or result["tso_before"] not in (0, 1)
            or type(result["tso_after"]) is not int
            or result["tso_after"] != value
        ):
            raise ValueError("origin TSO readback failed")
        return result

    record = set_flag(0, "before")
    try:
        yield record
    finally:
        record["restored"] = set_flag(record["tso_before"], "restored")


class PeerStartupError(RuntimeError):
    """A rejected fixture whose owned server processes have all joined."""


class PeerHealthError(RuntimeError):
    """A failed peer observation invalidates subsequent capacity/reference work."""


class NativeGuest:
    def __init__(self, guest, root):
        self.guest = guest
        self.root = Path(root)

    @property
    def ipv4(self):
        return self.guest.ipv4

    @property
    def ipv6(self):
        return self.guest.ipv6

    @property
    def source_ipv4(self):
        return getattr(self.guest, "source_ipv4", self.ipv4)

    @property
    def source_ipv6(self):
        return getattr(self.guest, "source_ipv6", self.ipv6)

    def execute(self, argv, log, *, timeout=60):
        return self.guest.execute(
            [
                "env",
                "VOLE_INTEROP_ISOLATED=1",
                "BENCHMARK_INTEROP_WORK=/work",
                "PYTHONPATH=/benchmark/src",
                *argv,
            ],
            log,
            timeout=timeout,
        )


class PeerLab:
    def __init__(
        self,
        root,
        guest,
        pin,
        dns,
        *,
        origins=(),
        names=None,
        guest_root="/work",
        apple_container=False,
    ):
        self.root, self.guest, self.pin, self.dns = (
            root,
            NativeGuest(guest, root),
            pin,
            dns,
        )
        self.origins, self.names = tuple(origins), dict(names or {})
        self.guest_root = guest_root
        self.apple_container = apple_container
        self.identities = {}
        self.active = False
        self.identity_expected = None

    def identity_snapshot(self, label, *, scope=None):
        """One passive observation at an owned phase boundary, never a poller."""
        if not re.fullmatch(r"[a-z0-9-]{1,64}", label):
            raise ValueError("unsafe peer identity label")
        output = self.root / "peer" / ("identity-" + label + ".json")
        try:
            self.guest.execute(
                [
                    "python3",
                    "-B",
                    "-m",
                    MODULE,
                    "--identity",
                    self.guest_root,
                    json.dumps(scope, sort_keys=True, separators=(",", ":")),
                ],
                output,
                timeout=30,
            )
            result = read_json(output)
            if not isinstance(result, dict):
                raise ValueError("peer identity observation must be an object")
            return result
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return {
                "source": "owned-guest-procfs-v1",
                "failureKind": type(error).__name__,
            }

    def _identity_request(self, commands, profile, frozen_artifacts, server_identity):
        from .paths import BENCHMARK_ROOT
        from .pressure_peer_health import file_identity, identity_digest

        actual = self.guest.guest
        if "serverVM" in actual.record:
            binding = {"serverVM": deepcopy(actual.record["serverVM"])}
        else:
            from .prepared_image import _inspect

            fingerprint = actual.record.get("preparedImage", {}).get("fingerprint")
            if not re.fullmatch(r"[0-9a-f]{64}", str(fingerprint)):
                raise ValueError("peer identity requires the verified prepared image")
            binding = {
                "preparedImageFingerprint": fingerprint,
                "imageRef": actual.image,
                "imageDigest": _inspect(actual.image),
                "imageIdentityKind": "local-config"
                if os.name == "nt"
                else "oci-manifest",
            }
        guest_id = actual.record.get("name")
        if not isinstance(guest_id, str) or not guest_id:
            raise ValueError("peer identity requires an exact owned guest")
        source_root = BENCHMARK_ROOT / "src/container_benchmark"
        files = sorted(source_root.rglob("*.py"))
        if not 1 <= len(files) <= 1024:
            raise ValueError("peer launcher source inventory exceeds its bound")
        source_files = [
            {
                "path": "/benchmark/src/container_benchmark/"
                + path.relative_to(source_root).as_posix(),
                "sha256": file_identity(path, limit=1024 * 1024)["sha256"],
            }
            for path in files
        ]
        if any(MASQUE_DNS_SCRIPT in command["argv"] for command in commands):
            oracle = BENCHMARK_ROOT / MASQUE_DNS_SCRIPT.removeprefix("/benchmark/")
            source_files.append(
                {
                    "path": MASQUE_DNS_SCRIPT,
                    "sha256": file_identity(oracle, limit=1024 * 1024)["sha256"],
                }
            )
        return {
            "schemaVersion": 1,
            "guestID": guest_id,
            "profileID": profile.name,
            "commandManifestSHA256": identity_digest(commands),
            "artifactSHA256": frozen_artifacts,
            "serverArtifactSHA256": server_identity["binary_sha256"],
            "sourceFiles": source_files,
            "sourceManifestSHA256": identity_digest(source_files),
            **binding,
        }

    def _container_health(self, output):
        from .interop.processes import OwnedProcess
        from .ownership import CONTAINER

        name = self.guest.guest.name
        if CONTAINER.fullmatch(name) is None:
            raise ValueError("peer host evidence requires the exact owned guest")
        evidence = {"name": name}
        for operation, arguments in (
            ("inspect", ["inspect", name]),
            (
                "logs" if container_backend.is_windows() else "boot",
                ["logs", "--tail", "80", name]
                if container_backend.is_windows()
                else ["logs", "--boot", "-n", "80", name],
            ),
        ):
            record = {}
            path = output.with_name(output.stem + "-host-" + operation + ".log")
            try:
                with OwnedProcess(
                    container_backend.run_argv(["container", *arguments]),
                    path,
                    record,
                    limit=16384,
                ) as child:
                    try:
                        child.process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        record["timeout_seconds"] = 10
                text = bounded_text(path, 16384, tail=True)
                text = re.sub(r"[A-Za-z0-9+/_-]{24,}={0,2}", "<material>", redact(text))
                record["text"] = text.encode()[-16384:].decode(errors="ignore")
            except (OSError, ValueError, RuntimeError) as error:
                record["failure"] = type(error).__name__
            evidence[operation] = record
        return evidence

    def health(self, label):
        if not re.fullmatch(r"[a-z0-9-]{1,64}", label):
            raise ValueError("unsafe peer health label")
        output = self.root / "peer" / ("health-" + label + ".json")
        result = {"status": "ERROR"}
        try:
            self.guest.execute(
                ["python3", "-m", MODULE, "--health", self.guest_root],
                output,
                timeout=10,
            )
            result = read_json(output)
        except subprocess.CalledProcessError as error:
            result["guest_command"] = {"exit_code": error.returncode}
        except subprocess.TimeoutExpired as error:
            result["guest_command"] = {"timeout_seconds": error.timeout}
        except (OSError, ValueError) as error:
            result["guest_command"] = {"failure": type(error).__name__}
        if result.get("status") != "PASS":
            vm = getattr(self.guest.guest, "record", {}).get("serverVM")
            if vm:
                result["host_vm"] = deepcopy(vm)
            else:
                result["host_container"] = self._container_health(output)
            result["retained_lifecycle"] = {}
            for name in ("owner.json", "joined.json"):
                try:
                    result["retained_lifecycle"][name] = read_json(
                        self.root / "peer" / name
                    )
                except (OSError, ValueError) as error:
                    result["retained_lifecycle"][name] = {
                        "unavailable": type(error).__name__
                    }
            result["log_tails"] = {}
            logs = [output, self.root / "peer/supervisor.log"]
            priority = []
            for joined in (
                result.get("joined"),
                result["retained_lifecycle"].get("joined.json"),
            ):
                if not isinstance(joined, dict):
                    continue
                termination = joined.get("termination", {})
                index = (
                    termination.get("failed_index")
                    if isinstance(termination, dict)
                    else None
                )
                if type(index) is int and 0 <= index < MAX_PROCESSES:
                    priority.append(index)
                    break
            # ExitStack can still be joining children while health is read,
            # before the supervisor publishes its final failed_index.
            suspects = {
                child["index"]
                for child in result.get("processes", [])
                if type(child.get("index")) is int
                and 0 <= child["index"] < MAX_PROCESSES
                and (
                    child.get("alive") is not True
                    or any(
                        ports.get("missing")
                        for ports in child.get("listeners", {}).values()
                    )
                )
            }
            priority.extend(
                index for index in sorted(suspects) if index not in priority
            )
            priority_logs = [
                self.root / "peer" / f"server-{index}.log" for index in priority
            ]
            servers = sorted(
                (self.root / "peer").glob("server-*.log"),
                key=lambda path: int(path.stem.removeprefix("server-")),
            )
            servers = [*priority_logs, *(p for p in servers if p not in priority_logs)]
            logs.extend(servers[:32])
            for path in logs:
                result["log_tails"][path.name] = _log_evidence(
                    path, fragments=path in priority_logs
                )
        return result

    def _prepare_prebuilt_native(self, backend):
        from .prebuilt_peer import EXECUTABLES, verify

        receipt = verify(self.root / "artifacts", backend)
        identity = {
            "binary_sha256": receipt["binarySHA256"],
            "compiler_version": receipt["compilerVersion"],
            "official_release_binary": False,
            "go_toolchain": receipt["buildInputs"]["go_toolchain"],
            "prebuiltPeer": receipt,
        }
        if backend == "masque":
            from .interop.masque_interop import PEER_SOURCE
            from .peer_binary_cache import module_versions

            log = self.root / "masque-network-tools.log"
            self.guest.execute(["nft", "--version"], log, timeout=15)
            identity.update(
                peer="Cloudflare extension protocol fixture",
                official_public_libraries=module_versions(
                    PEER_SOURCE,
                    {
                        "quic-go": "github.com/quic-go/quic-go",
                        "connect-ip-go": "github.com/quic-go/connect-ip-go",
                        "golang.org/x/net": "golang.org/x/net",
                    },
                ),
                sources=receipt["buildInputs"]["sources"],
                nftables_runtime_version=log.read_text().strip(),
                peer_scope=(
                    "Cloudflare extension fixture using official public libraries; "
                    "not a WARP deployment"
                ),
            )
        else:
            log = self.root / "wireguard-version.log"
            self.guest.execute(
                ["/work/artifacts/" + EXECUTABLES[backend], "--version"],
                log,
                timeout=30,
            )
            identity.update(
                receipt["source"],
                official_stable_source=True,
                runtime_version=log.read_text().strip(),
            )
        self.identities[backend] = identity
        return identity

    def prepare(self, backend):
        if backend in self.identities:
            return self.identities[backend]
        if self.apple_container and backend in ("masque", "wireguard"):
            return self._prepare_prebuilt_native(backend)
        from .interop import native_peer_releases as releases
        from .interop.extended_interop import official_caddy, official_v2ray
        from .interop.mieru_interop import official_mieru
        from .interop.ss_rust_interop import official_release as official_ss_rust
        from .interop.tuic_interop import official_tuic

        preparers = {
            "xray": (releases.official_xray, "xray", ["version"]),
            "shadowsocks-rust": (official_ss_rust, "ssserver", ["--version"]),
            "hysteria2": (releases.official_hysteria2, "hysteria2", ["version"]),
            "v2ray": (official_v2ray, "v2ray", ["version"]),
            "caddy": (official_caddy, "caddy", ["version"]),
            "tuic": (official_tuic, "tuic-server", ["--version"]),
            "mieru": (official_mieru, "mita", ["version"]),
        }
        if backend in ("custom", "mihomo"):
            identity, binary, args = (
                {
                    "peer": "official Mihomo listener",
                    "binary_sha256": sha256(self.root / "artifacts/mihomo"),
                },
                "mihomo",
                ["-v"],
            )
        elif backend == "v2ray-plugin":
            from .interop.ss_plugins import official_plugin

            identity = official_plugin(self.root, backend)
            identity["decoder"] = deepcopy(self.prepare("mihomo"))
            binary, args = backend, ["-version"]
        elif backend == "masque":
            from .interop.masque_interop import build, prepare

            network_tools = self.root / "masque-network-tools.log"
            self.guest.execute(["nft", "--version"], network_tools, timeout=15)
            identity = prepare(self.root)
            identity["nftables_runtime_version"] = network_tools.read_text().strip()
            build(self.guest, self.root, identity)
            identity["official_release_binary"] = False
            identity["peer_scope"] = (
                "Cloudflare extension fixture using official public libraries; "
                "not a WARP deployment"
            )
            self.identities[backend] = identity
            return identity
        elif backend == "wireguard":
            from .wireguard_peer import prepare

            identity = prepare(self.root, self.guest)
            self.identities[backend] = identity
            return identity
        else:
            fetch, binary, args = preparers[backend]
            identity = fetch(self.root)
            if backend == "caddy":
                identity["xhttp_handler"] = deepcopy(self.prepare("xray"))
        log = self.root / (backend + "-version.log")
        self.guest.execute(["/work/artifacts/" + binary, *args], log, timeout=30)
        identity["runtime_version"] = log.read_text().strip()
        self.identities[backend] = identity
        return identity

    def stop(self):
        if not self.active:
            return None
        self.guest.execute(
            ["python3", "-m", MODULE, "--stop", self.guest_root],
            self.root / "stop.log",
            timeout=30,
        )
        result = json.loads((self.root / "peer/joined.json").read_text())
        if result.get("joined"):
            self.active = False
        if result.get("status") != "STOPPED" or not result.get("joined"):
            detail = {
                key: result.get(key) for key in ("status", "joined", "termination")
            }
            termination = result.get("termination")
            index = None
            if isinstance(termination, dict):
                detail["termination"] = {
                    key: redact(value) if isinstance(value, str) else value
                    for key, value in termination.items()
                }
                index = termination.get("failed_index")
            if type(index) is int and 0 <= index < MAX_PROCESSES:
                detail["failed_process"] = next(
                    (
                        {
                            key: child.get(key)
                            for key in (
                                "index",
                                "joined",
                                "exit_code",
                                "unexpected_exit",
                                "output_overflow",
                            )
                        }
                        for child in result.get("processes", [])
                        if child.get("index") == index
                    ),
                    None,
                )
                detail["failed_server_log"] = _log_evidence(
                    self.root / "peer" / f"server-{index}.log", fragments=True
                )
            raise RuntimeError(
                "owned protocol server shutdown failed: " + json.dumps(detail)
            )
        definitions = json.loads((self.root / "peer-processes.json").read_text())
        if any(item.get("ss_plugin_namespace") for item in definitions):
            topology = self.root / "peer/plugin-namespace.json"
            if not topology.is_file():
                raise RuntimeError("private SS plugin cleanup witness is missing")
            result["plugin_namespace"] = json.loads(topology.read_text())
            if not all(
                result["plugin_namespace"].get(key) for key in ("ready", "cleanup")
            ):
                raise RuntimeError("private SS plugin namespace did not restore")
        self.active = False
        return result

    def _select_work(self, directory):
        guest = self.guest.guest
        if isinstance(guest, ServerGuest):
            guest.select_work(directory)
            return
        relative = directory.relative_to(self.root.parent)
        self.guest.execute(
            ["ln", "-sfnT", f"/run/benchmark/{relative}", "/work"],
            directory / "work-select.log",
        )

    @contextlib.contextmanager
    def serving(self, profile):
        from .server_selection import profile_selection

        validate_profile_ports(profile)
        profile_selection(profile)
        if profile.backend == "direct":
            yield None
            return
        self.stop()
        self._select_work(self.root)
        identity = self.prepare(profile.backend)
        selected = self.root / "profiles" / profile.name
        (selected / "peer").mkdir(parents=True)
        vm = isinstance(self.guest.guest, ServerGuest)
        materialize_input_directory(
            self.root / "artifacts", selected / "artifacts", copy=vm
        )
        for name in ("cert.pem", "key.pem"):
            target = selected / "peer" / name
            if os.name == "nt" or vm:
                materialize_readonly_input(self.root / "peer" / name, target)
            else:
                target.symlink_to("../../../peer/" + name)
        # Fresh paths avoid guest filesystem caches observing a host atomic
        # replacement as ENOENT. Only the guest changes its /work alias.
        self._select_work(selected)
        worker = PeerLab(
            selected,
            self.guest.guest,
            self.pin,
            self.dns,
            origins=self.origins,
            names=self.names,
            apple_container=self.apple_container,
        )
        # The owner keeps tools prepared for this guest across profile changes.
        worker.identities = self.identities
        with contextlib.ExitStack() as setup:
            offloads = []
            if profile.backend == "wireguard" or (
                profile.backend == "masque" and profile.case.get("connect_ip")
            ):
                for index, origin in enumerate(self.origins):
                    offloads.append(
                        setup.enter_context(origin_tso(origin, selected, index))
                    )
            peer = setup.enter_context(worker._serve_profile(profile, identity))
            if offloads:
                peer["environment"]["origin_tso"] = offloads
            for field in ("certificate", "private-key"):
                value = peer["node"].get(field)
                if isinstance(value, str) and value.startswith("/work/"):
                    peer["node"][field] = (
                        "/run/benchmark/pressure-peers/profiles/"
                        + profile.name
                        + value[5:]
                    )
            yield peer

    def configure(self, profile):
        from .server_selection import profile_selection

        validate_profile_ports(profile)
        profile_selection(profile)
        if (profile.case or {}).get("pressure_extension"):
            from .pressure_extensions import configure

            node, commands = configure(profile, self.root, self.guest, self.pin)
        elif profile.backend == "custom":
            node, commands = self.custom(profile)
        elif profile.backend == "wireguard":
            from .wireguard_peer import configure

            case = profile.case or {}
            node, commands = configure(
                self.root,
                self.guest,
                port=case.get("port", 24530),
                instance=case.get("pressure_instance"),
            )
        elif profile.backend == "masque":
            node, commands = self.masque(profile)
        elif profile.backend == "mihomo":
            case = deepcopy(profile.case)
            case.setdefault("id", profile.name)
            if case["protocol"] == "mieru" or (
                case["protocol"] == "hysteria2"
                and case.get("variant", "").startswith("mtls")
            ):
                if case["protocol"] == "mieru":
                    from .interop import mieru_interop

                    # Mieru can forward a domain rather than a resolved address.
                    # Keep that lookup inside the same owned origin/DNS fixture.
                    commands = mieru_interop.configure_mihomo(
                        [case],
                        self.root,
                        self.guest.ipv4,
                        self.pin,
                        self.guest,
                        dns=self.dns,
                        names=self.names,
                    )
                else:
                    commands = reference._configure_peer(
                        "mihomo",
                        [case],
                        self.root,
                        self.origins[0] if self.origins else self.guest,
                        self.pin,
                        self.guest,
                    )
                node = reference.node(case, self.guest.ipv4, self.pin)
                return node, commands
            config = {
                "mode": "direct",
                "log-level": "warning",
                "ipv6": False,
                "dns": {
                    "enable": True,
                    "ipv6": False,
                    "nameserver": [f"udp://{self.dns.ipv4}:24004"],
                },
                "listeners": [
                    reference.listener(
                        case,
                        "/work/peer/cert.pem",
                        "/work/peer/key.pem",
                        f"{self.guest.source_ipv4}:24501",
                    )
                ],
            }
            # Publish this immutable profile once, before any guest reader.
            save(self.root / "peer/config.json", config)
            commands = [
                {
                    "argv": [
                        "/work/artifacts/mihomo",
                        "-d",
                        "/work/peer",
                        "-f",
                        "/work/peer/config.json",
                    ],
                    "ready_ports": []
                    if reference.quic_listener(case)
                    else [case["port"]],
                    "udp_ports": [case["port"]]
                    if reference.quic_listener(case)
                    else [],
                }
            ]
            node = reference.node(case, self.guest.ipv4, self.pin)
        else:
            case = deepcopy(profile.case)
            origins = tuple(origin.ipv4 for origin in self.origins)
            if (
                self.apple_container
                and profile.backend == "tuic"
                and self.identities["tuic"].get("release") == "v2.0.0"
            ):
                from .interop import tuic_interop

                commands = tuic_interop.configure(
                    [case],
                    self.root,
                    self.guest.ipv4,
                    self.pin,
                    self.guest,
                    allowed_origin_ips=origins,
                    mac_udp_destinations=profile.udp_destinations,
                )
            else:
                commands = reference._configure_peer(
                    profile.backend,
                    [case],
                    self.root,
                    self.guest,
                    self.pin,
                    self.guest,
                    allowed_origin_ips=origins,
                )
            node = reference.node(
                case, self.guest.ipv4, self.pin, root=self.root / "cases/profile"
            )
            if (
                profile.name == "ss-rust-eih-aes128"
                and profile.backend == "shadowsocks-rust"
                and sys.platform == "darwin"
                and self.guest.guest.record.get("network_mode") == "nat"
            ):
                # One worker avoids the shared UDP receive fan-in on this peer.
                (server,) = commands
                if server["argv"][0] != "/work/artifacts/ssserver":
                    raise ValueError("expected the official SS2022 EIH server")
                server["argv"].extend(("--worker-threads", "1"))
        # ShadowTLS and supplementary Xray fixtures refer to the peer's own
        # isolated TLS cover at this established interop port.
        commands.insert(
            0,
            {
                "argv": [
                    "openssl",
                    "s_server",
                    "-accept",
                    "0.0.0.0:24501",
                    "-cert",
                    "/work/peer/cert.pem",
                    "-key",
                    "/work/peer/key.pem",
                    "-tls1_3",
                    "-alpn",
                    "h2,http/1.1",
                    "-www",
                    "-quiet",
                ],
                "ready_ports": [24501],
            },
        )
        node["name"] = "edge"
        return node, commands

    def start(self, commands, *, identity_request=None, public_ports=None):
        for path in self.root.glob("peer/*"):
            if path.is_file():
                path.chmod(0o600)
        save(self.root / "peer-processes.json", commands)
        (self.root / "peer-processes.json").chmod(0o600)
        if identity_request is not None:
            from .pressure_peer_health import IMAGE_BINDING_FIELDS, identity_digest

            save(self.root / "peer/identity-request.json", identity_request)
            (self.root / "peer/identity-request.json").chmod(0o600)
            output = self.root / "peer/identity-prelaunch.json"
            self.guest.execute(
                ["python3", "-B", "-m", MODULE, "--freeze-identity", self.guest_root],
                output,
                timeout=60,
            )
            expected = read_json(output)
            binding = (
                ("serverVM",)
                if "serverVM" in identity_request
                else IMAGE_BINDING_FIELDS
            )
            for key in (
                "guestID",
                "profileID",
                "commandManifestSHA256",
                "sourceManifestSHA256",
                *binding,
            ):
                if expected.get(key) != identity_request[key]:
                    raise ValueError("peer prelaunch identity response differs")
            if (
                identity_digest(expected.get("sourceFiles"))
                != identity_request["sourceManifestSHA256"]
            ):
                raise ValueError("peer prelaunch launcher inventory differs")
            for process in expected.get("processes", []):
                if (
                    process.get("executableProvenance") == "host-frozen-peer-artifact"
                    and process.get("executableSHA256")
                    not in identity_request["artifactSHA256"].values()
                ):
                    raise ValueError(
                        "peer prelaunch executable was not a frozen artifact"
                    )
            self.identity_expected = expected
        try:
            self.guest.execute(
                ["python3", "-m", MODULE, "--start", self.guest_root],
                self.root / "start.log",
                timeout=100,
            )
        except subprocess.CalledProcessError:
            joined = self.root / "peer/joined.json"
            detail = redact(
                (self.root / "start.log").read_text(errors="replace")[-1200:]
                + "\n"
                + (self.root / "peer/supervisor.log").read_text(errors="replace")[
                    -1600:
                ]
            )
            detail = re.sub(r"[A-Za-z0-9+/_-]{24,}={0,2}", "<material>", detail)
            if (
                not joined.is_file()
                or json.loads(joined.read_text()).get("joined") is not True
            ):
                raise RuntimeError(
                    "official fixture startup/cleanup failed: " + detail
                ) from None
            raise PeerStartupError(detail) from None
        self.active = True
        if public_ports is not None:
            try:
                self.guest.guest.publish(**public_ports)
            except Exception:
                self.stop()
                raise

    @staticmethod
    def public_ports(profile, node, commands, feature_ports):
        """Publish client ingress only, excluding observers and helper listeners."""
        public = set(feature_ports)
        tcp = (
            {port for command in commands for port in command.get("ready_ports", ())}
            | {command.get("ready_port") for command in commands}
        ) & public
        udp = {
            port
            for command in commands
            for port in command.get("udp_ports", ())
            if port in public
        }
        if profile.backend == "hysteria2":
            # Official Hysteria TCP readiness probes its separate stats server.
            udp.update(feature_ports)
        if node.get("udp") and (
            node["type"] == "socks5"
            or (node["type"] in ("ss", "shadowsocks") and not node.get("udp-over-tcp"))
        ):
            udp.update(tcp)
        if missing := public - tcp - udp:
            raise ValueError(f"no public peer listener for ports {sorted(missing)}")
        return {"tcp": sorted(tcp), "udp": sorted(udp)}

    @contextlib.contextmanager
    def _serve_profile(self, profile, identity):
        from .pressure_peer_health import file_identity, verify_peer_identity

        feature_ports = validate_profile_ports(profile)
        # Freeze the already prepared/copied binaries before configure can touch
        # an artifact. Never learn an expected binary from a running process.
        artifacts = sorted((self.root / "artifacts").iterdir())
        if len(artifacts) > 128:
            raise ValueError("peer artifact inventory exceeds its bound")
        frozen_artifacts = {
            "/work/artifacts/" + path.name: file_identity(path)["sha256"]
            for path in artifacts
            if path.is_file()
        }
        if identity.get("binary_sha256") not in frozen_artifacts.values():
            raise ValueError(
                "selected server differs from its official/build artifact identity"
            )
        node, commands = self.configure(profile)
        request = self._identity_request(commands, profile, frozen_artifacts, identity)
        guest_record = self.guest.guest.record
        forwarding = guest_record.get("networkMode") == "forward"
        container = guest_record.get("network_mode") == "nat"
        listeners = (
            self.public_ports(profile, node, commands, feature_ports)
            if forwarding or container
            else None
        )
        self.start(
            commands,
            identity_request=request,
            public_ports=listeners if forwarding else None,
        )
        environment = self.guest.guest.record | {
            "server": identity,
            "feature_port_candidates": list(feature_ports),
        }
        if container:
            environment["containerPeerPorts"] = listeners
        if self.identities:
            environment["auxiliary_tools"] = deepcopy(self.identities)
        try:
            readiness = self.identity_snapshot("readiness")
            self.guest.guest.record["peer_identity_readiness"] = deepcopy(readiness)
            if (
                verify_peer_identity(self.identity_expected, readiness, readiness)[
                    "verified"
                ]
                is not True
            ):
                raise PeerHealthError("peer executable identity failed at readiness")
            yield {
                "node": node,
                "endpoint": self.guest.ipv4,
                "source": self.guest.source_ipv4,
                "environment": environment,
                "guest": self.guest.guest,
                "identityExpected": deepcopy(self.identity_expected),
                "identityReadiness": readiness,
                "_identityOwner": self,
            }
        finally:
            environment["server_cleanup"] = self.stop()
            if profile.backend == "wireguard":
                cleanup = read_json(self.root / "peer/wg-joined.json")
                environment["wireguard_backend_cleanup"] = cleanup
                if cleanup.get("joined") is not True or cleanup.get(
                    "exit_code"
                ) not in (0, -2, -15):
                    raise RuntimeError(
                        "official WireGuard backend failed to join normally"
                    )
                witness = json.loads((self.root / "peer/wg-witness.json").read_text())
                environment["wireguard"] = witness
                if not all(value > 0 for value in witness.values()):
                    raise RuntimeError(
                        "official WireGuard handshake/data witness is missing"
                    )

    def masque(self, profile):
        from .interop import masque_interop as native

        validate_profile_ports(profile)
        if len(self.origins) != 2:
            raise ValueError("MASQUE pressure requires both owned origins")
        targets = {origin.ipv4: origin.ipv4 for origin in self.origins} | self.names
        if public := profile.case.get("android_published_ipv4"):
            # Both Android branches use the published host IP; per-branch
            # OUTPUT/PREROUTING rules in this guest admit their service ports.
            from .mac_full_runtime import private_ipv4

            targets[private_ipv4(public)] = public
        instance = profile.case.get("pressure_instance")
        dns_port = (
            masque_dns_port(profile.case)
            if profile.case.get("node_dns")
            else native.DNS_PORT
        )
        native_case = {
            key: value
            for key, value in profile.case.items()
            if key not in ("android_published_ipv4", "android_origin_ports")
        }
        commands = native.configure(
            [native_case],
            self.root,
            self.origins[0],
            self.guest,
            ip_tunnel_timeout_seconds=300,
            pressure_targets=targets,
            instance=instance,
            dns_port=dns_port,
        )
        if profile.case.get("connect_ip"):
            native.check_tun(self.guest, self.root)
        node = native.node(
            native_case,
            self.guest.ipv4,
            self.root / "peer",
            instance=instance,
        )
        if profile.case.get("node_dns") and (
            profile.case.get("android_published_ipv4")
            or profile.case.get("windows_node_dns")
        ):
            from .mac_full_inputs import NODE_DNS_NAMES

            config = self.root / "peer/android-node-dns.json"
            source = (
                native.CLIENT_IP
                if profile.case.get("connect_ip")
                else self.guest.source_ipv4
            )
            save(
                config,
                {
                    "scope": "android-physical-node-dns",
                    "listen": self.guest.ipv4,
                    "port": dns_port,
                    "transport": "udp" if profile.case.get("connect_ip") else "tcp",
                    "expected_peer": source,
                    "answers": dict(
                        zip(NODE_DNS_NAMES, (o.ipv4 for o in self.origins), strict=True)
                    ),
                    "witness": "/work/peer/android-node-dns-witness.json",
                },
            )
            commands.insert(
                0,
                {
                    "argv": [
                        "env",
                        "VOLE_INTEROP_ISOLATED=1",
                        "python3",
                        "-B",
                        MASQUE_DNS_SCRIPT,
                        "/work/peer/android-node-dns.json",
                    ],
                    "ready_host": self.guest.ipv4,
                    "ready_ports": [dns_port],
                    "udp_ports": [dns_port],
                    "batch_merge": False,
                },
            )
        elif profile.case.get("node_dns"):
            config = self.root / "peer/pressure-dns.json"
            save(
                config,
                {
                    "mode": "direct",
                    "log-level": "warning",
                    "ipv6": False,
                    "dns": {
                        "enable": True,
                        "listen": f"0.0.0.0:{dns_port}",
                        "ipv6": False,
                        "use-hosts": False,
                        "use-system-hosts": False,
                        "nameserver": [f"udp://{self.dns.ipv4}:24004"],
                    },
                },
            )
            commands.insert(
                0,
                {
                    "argv": [
                        "/work/artifacts/mihomo",
                        "-d",
                        "/work/peer/dns",
                        "-f",
                        "/work/peer/pressure-dns.json",
                    ],
                    "ready_ports": [dns_port],
                    "udp_ports": [dns_port],
                    "batch_merge": False,
                },
            )
        return node, commands

    def custom(self, profile):
        validate_profile_ports(profile)
        case = deepcopy(
            {
                "protocol": "vless",
                "network": "xhttp",
                "security": "reality",
                "version": "h2",
                "mode": "stream-one",
            }
            | (profile.case or {})
            if not (profile.case or {}).get("protocol")
            else profile.case
        )
        case.update(id=profile.name, port=case.get("port", PORT))
        protocol = case["protocol"]
        security = case.get("security", "tls" if case.get("tls") else "plain")
        if case.get("upgrade"):
            case["tls"] = security != "plain"
        inbound = reference.listener(case, "/work/peer/cert.pem", "/work/peer/key.pem")
        outbound = reference.node(case, self.guest.ipv4, self.pin)
        network = case.get("network", "tcp")
        if protocol == "http":
            inbound.update(
                type="http",
                users=[{"username": "fixture", "password": reference.PASSWORD}],
            )
            outbound = {
                "name": "edge",
                "type": "http",
                "server": self.guest.ipv4,
                "port": case["port"],
                "username": "fixture",
                "password": reference.PASSWORD,
            }
        elif protocol in ("vless", "vmess", "trojan"):
            outbound["network"] = network
            if network == "ws":
                inbound["ws-path"] = "/pressure-ws/"
                outbound.setdefault("ws-opts", {})["path"] = "/pressure-ws/"
            elif network == "grpc":
                inbound["grpc-service-name"] = "pressure"
                outbound["grpc-opts"] = {"grpc-service-name": "pressure"}
            elif network == "xhttp":
                inbound["xhttp-config"] = {"path": "/benchmark-xhttp/", "mode": "auto"}
                options = {"path": "/benchmark-xhttp/", "mode": case["mode"]}
                if case.get("download"):
                    options["download-settings"] = {}
                outbound["xhttp-opts"] = options
            if case.get("packet_encoding"):
                outbound["packet-encoding"] = case["packet_encoding"]
        if security != "plain":
            inbound.pop("allow-insecure", None)
            if protocol != "trojan":
                outbound["tls"] = True
            outbound.update(fingerprint=self.pin, **{"skip-cert-verify": False})
            name_field = {
                "http": "sni",
                "socks5": "name-cert-verify",
                "trojan": "sni",
            }.get(protocol, "servername")
            outbound[name_field] = reference.CERTIFICATE_NAME
        alpn = (
            ["http/1.1"] if network == "ws" or case.get("version") == "h1" else ["h2"]
        )
        cover = False
        if security in ("reality", "jls"):
            inbound.pop("certificate", None)
            inbound.pop("private-key", None)
        if security == "reality":
            private, public = _reality_keys(self.root, self.guest, "/work")
            inbound["reality-config"] = {
                "dest": f"127.0.0.1:{COVER_PORT}",
                "private-key": private,
                "short-id": ["0123456789abcdef"],
                "server-names": [reference.CERTIFICATE_NAME],
            }
            outbound.pop("fingerprint", None)
            outbound.pop("skip-cert-verify", None)
            outbound["reality-opts"] = {
                "public-key": public,
                "short-id": "0123456789abcdef",
            }
            outbound["client-fingerprint"] = "chrome"
            cover = True
        elif security == "jls":
            inbound["jls-config"] = {
                "enable": True,
                "users": [{"username": "fixture", "password": reference.PASSWORD}],
                "sni": reference.CERTIFICATE_NAME,
                "dest": f"127.0.0.1:{COVER_PORT}",
                "alpn": alpn,
            }
            outbound.pop("fingerprint", None)
            outbound.pop("skip-cert-verify", None)
            outbound["jls-opts"] = {
                "username": "fixture",
                "password": reference.PASSWORD,
            }
            outbound["client-fingerprint"] = "chrome"
            cover = True
        else:
            if security == "plain":
                for field in ("certificate", "private-key"):
                    inbound.pop(field, None)
            else:
                inbound.update(
                    certificate="/work/peer/cert.pem",
                    **{"private-key": "/work/peer/key.pem"},
                )
        if (
            network == "xhttp"
            or (network == "grpc" and security != "plain")
            or security in ("reality", "jls")
        ):
            outbound["alpn"] = alpn
        if case.get("vision"):
            inbound["users"][0]["flow"] = "xtls-rprx-vision"
            outbound["flow"] = "xtls-rprx-vision"
        if appearance := case.get("encryption_mode"):
            private, public = _reality_keys(self.root, self.guest, "/work")
            prefix = "mlkem768x25519plus." + appearance
            inbound["decryption"] = f"{prefix}.600s.{private}"
            outbound["encryption"] = f"{prefix}.{case['rtt']}.{public}"
        if case.get("ech"):
            from .interop.xray_interop import _generate_ech

            # Xray is a key-generation tool here; Mihomo terminates TLS/VLESS.
            self.prepare("xray")
            public, private = _generate_ech(self.root, self.guest)
            inbound["ech-key"] = (
                "-----BEGIN ECH KEYS-----\n" + private + "\n-----END ECH KEYS-----\n"
            )
            outbound["ech-opts"] = {"enable": True, "config": public}
            if fingerprint := case.get("client_fingerprint"):
                outbound["client-fingerprint"] = fingerprint
        config = {
            "mode": "direct",
            "log-level": "warning",
            "listeners": [inbound],
            "dns": {
                "enable": True,
                "ipv6": False,
                "nameserver": [f"udp://{self.dns.ipv4}:24004"],
            },
        }
        from .tcp_options import configure_peer

        tcp_command = {
            "argv": [
                "/work/artifacts/mihomo",
                "-d",
                "/work/peer",
                "-f",
                "/work/peer/custom.json",
            ],
            "ready_ports": [case["port"]],
        }
        configure_peer(profile, inbound, config, tcp_command)
        path = self.root / "peer/custom.json"
        save(path, config)
        commands = []
        if cover:
            commands.append(
                {
                    "argv": [
                        "openssl",
                        "s_server",
                        "-accept",
                        f"127.0.0.1:{COVER_PORT}",
                        "-cert",
                        "/work/peer/cert.pem",
                        "-key",
                        "/work/peer/key.pem",
                        "-tls1_3",
                        "-alpn",
                        ",".join(alpn),
                        "-www",
                        "-quiet",
                    ],
                    "ready_ports": [COVER_PORT],
                }
            )
        commands.append(tcp_command)
        return outbound, commands


@contextlib.contextmanager
def lab(
    root,
    image,
    witnesses,
    origins,
    dns,
    *,
    kernel=None,
    upload_paths=(),
    apple_container=False,
    kernel_manifest=None,
    publish_ports=(),
    ipvlan_addresses=(),
):
    ipvlan_addresses = tuple(ipvlan_addresses)
    if ipvlan_addresses and (
        apple_container or image is None or not container_backend.is_windows()
    ):
        raise ValueError("Docker IPvlan peers require a prepared Windows guest image")
    if apple_container and (image is None or sys.platform != "darwin"):
        raise ValueError("Apple Container peers require a prepared macOS guest image")
    container_guest = apple_container or bool(ipvlan_addresses)
    if publish_ports and not apple_container:
        raise ValueError("published peer ports require an owned Apple container")
    if kernel_manifest is not None and not container_guest:
        raise ValueError("an explicit kernel manifest requires an owned guest")
    directory = root / "pressure-peers"
    directory.mkdir()
    materialize_input_directory(root / "artifacts", directory / "artifacts", copy=True)
    pin = reference._certificate(directory)
    with contextlib.ExitStack() as stack:
        if container_guest:
            from .linux_builder import LinuxGuest, install_tools

            guest = stack.enter_context(
                LinuxGuest(
                    root,
                    image,
                    role="protocol-peer",
                    kernel=kernel,
                    **({"publish_ports": publish_ports} if publish_ports else {}),
                    **({"kernel_manifest": kernel_manifest} if kernel_manifest else {}),
                    **(
                        {"ipvlan_addresses": ipvlan_addresses}
                        if ipvlan_addresses
                        else {}
                    ),
                )
            )
            install_tools(guest, toolchain=False)
            guest.execute(
                ["ln", "-s", "/run/benchmark/pressure-peers", "/work"],
                directory / "work-link.log",
            )
            guest.execute(
                ["ln", "-s", "/src/benchmark", "/benchmark"],
                directory / "benchmark-link.log",
            )
        else:
            guest = stack.enter_context(
                ServerGuest(
                    root,
                    image,
                    role="protocol-peer",
                    kernel=kernel,
                    upload_paths=upload_paths,
                )
            )
            guest.check_tools(toolchain=False)
        names = {
            witnesses["domain_positive"]: origins[0].ipv4,
            witnesses["domain_negative"]: origins[1].ipv4,
        }
        save(directory / "host-names.json", names)
        guest.execute(
            [
                "python3",
                "-c",
                "import json\nfrom pathlib import Path\n"
                "p=Path('/etc/hosts')\n"
                "names=json.loads(Path('/work/host-names.json').read_text())\n"
                "p.write_text(p.read_text()+''.join('\\n'+ip+' '+name "
                "for name,ip in names.items())+'\\n')",
            ],
            directory / "host-names.log",
        )
        if container_guest:
            guest.record["udp_receive_buffer"] = stack.enter_context(
                receive_buffer_profile(guest, directory)
            )
        else:
            # Linux exposes this shared sysctl read-only inside a role namespace.
            output = directory / "udp-buffer-readback.json"
            guest.execute(
                [
                    "python3",
                    "-B",
                    "-c",
                    "import json, socket\n"
                    "from pathlib import Path\n"
                    "setting = Path('/proc/sys/net/core/rmem_default')\n"
                    "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:\n"
                    "    default = int(setting.read_text())\n"
                    "    actual = probe.getsockopt("
                    "socket.SOL_SOCKET, socket.SO_RCVBUF)\n"
                    "print(json.dumps({'actual_default_bytes': default, "
                    "'actual_socket_bytes': actual}))",
                ],
                output,
                timeout=15,
            )
            buffers = read_json(output)
            if not isinstance(buffers, dict) or buffers != {
                "actual_default_bytes": RECEIVE_BYTES,
                "actual_socket_bytes": RECEIVE_BYTES,
            }:
                raise RuntimeError(
                    "VM peer UDP receive-buffer profile differs from 2 MiB"
                )
            guest.record["udp_receive_buffer"] = buffers | {
                "requested_bytes": RECEIVE_BYTES,
                "applied": True,
                "source": "vm-role-readback",
            }
        owner = PeerLab(
            directory,
            guest,
            pin,
            dns,
            origins=origins,
            names=names,
            apple_container=container_guest,
        )
        try:
            yield owner
        finally:
            owner.stop()


def _start(root):
    directory = root / "peer"
    # Lifecycle markers are guest-owned. Host unlinks through the shared mount
    # can remain cached in the VM and look like an already-finished new child.
    for name in ("ready", "joined.json", "owner.json"):
        (directory / name).unlink(missing_ok=True)
    output = (directory / "supervisor.log").open("wb")
    child = subprocess.Popen(
        [sys.executable, "-m", MODULE, "--serve", str(root)],
        stdin=subprocess.DEVNULL,
        stdout=output,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    output.close()
    deadline = time.monotonic() + 45
    try:
        while not (directory / "ready").is_file():
            if (
                child.poll() is not None
                or (directory / "joined.json").exists()
                or time.monotonic() >= deadline
            ):
                failed = None
                if (directory / "joined.json").is_file():
                    failed = (
                        json.loads((directory / "joined.json").read_text())
                        .get("termination", {})
                        .get("failed_index")
                    )
                paths = (
                    [directory / f"server-{failed}.log"]
                    if type(failed) is int
                    else sorted(directory.glob("server-*.log"))
                )
                logs = "\n".join(
                    path.read_text(errors="replace")[-600:]
                    for path in paths
                    if path.is_file()
                )[-1800:]
                logs = re.sub(r"[A-Za-z0-9+/_-]{24,}={0,2}", "<material>", redact(logs))
                raise RuntimeError("official pressure fixture startup failed: " + logs)
            time.sleep(0.05)
    except BaseException:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=40)
        raise


def wait_log_contains(process, path, needles, *, seconds=30, stop=None):
    """Bounded startup witness for actual Realm registration/event sessions."""
    if (
        not isinstance(needles, list)
        or not 1 <= len(needles) <= 8
        or any(
            not isinstance(item, str) or not 1 <= len(item) <= 256 for item in needles
        )
    ):
        raise ValueError("owned readiness log witness exceeded its bound")
    deadline = time.monotonic() + seconds
    while True:
        if stop is not None and stop.is_set():
            raise InterruptedError("owned registration startup was stopped")
        process.ensure_alive()
        if path.is_file():
            with path.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                stream.seek(max(0, stream.tell() - 262144))
                text = stream.read(262144).decode(errors="replace")
            if all(item in text for item in needles):
                return
        if time.monotonic() >= deadline:
            raise TimeoutError("owned protocol registration did not become ready")
        time.sleep(0.05)


def quiet_mihomo_controller():
    """Keep a startup-only Realm witness out of the measured long-lived peer."""
    request = urllib.request.Request(
        "http://127.0.0.1:9091/configs",
        data=b'{"log-level":"warning"}',
        headers={"Content-Type": "application/json"},
        method="PATCH",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 204 or len(response.read(1025)) > 1024:
            raise RuntimeError("owned Mihomo log-level update was rejected")


def _request_caddy_dependency_stop(definitions, processes):
    """Signal only the exact owned Caddy/Xray group before any LIFO wait.

    Called as an ExitStack callback, after the monitoring loop has ended.
    The caller still owns each existing __exit__, deadline and output join.
    """
    expected = (
        (
            None,
            [
                "openssl",
                "s_server",
                "-accept",
                "0.0.0.0:24501",
                "-cert",
                "/work/peer/cert.pem",
                "-key",
                "/work/peer/key.pem",
                "-tls1_3",
                "-alpn",
                "h2,http/1.1",
                "-www",
                "-quiet",
            ],
        ),
        (
            "xray-handler",
            [
                "env",
                "XRAY_BUF_SPLICE=disable",
                "/work/artifacts/xray",
                "run",
                "-c",
                "/work/peer/caddy-xray.json",
            ],
        ),
        (
            "caddy-gateway",
            ["/work/artifacts/caddy", "run", "--config", "/work/peer/caddy.json"],
        ),
    )
    if len(definitions) != len(expected) or len(processes) != len(expected):
        return False
    if any(
        definition.get("name") != name
        or definition.get("argv") != command
        or definition.get("ss_plugin_namespace")
        for definition, (name, command) in zip(definitions, expected, strict=True)
    ):
        return False
    first_error = None
    for index in (2, 1):
        try:
            processes[index].request_stop()
        except BaseException as error:
            # One failed signal must not prevent the other dependency
            # from being requested to stop before ExitStack joins owners.
            if first_error is None:
                first_error = error
    if first_error is not None:
        raise first_error
    return True


def _serve(root):
    import threading

    from .interop.processes import SERVER_LOG_LIMIT, OwnedProcess
    from .interop.ss_plugin_namespace import argv as peer_argv
    from .interop.ss_plugin_namespace import frontend_namespace

    stop = threading.Event()
    termination = {}

    def requested(signum, _frame):
        termination["signal"] = signum
        stop.set()

    signal.signal(signal.SIGTERM, requested)
    signal.signal(signal.SIGINT, requested)
    pid = os.getpid()
    start = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    owner = {"pid": pid, "start": start, "processes": []}
    save(root / "peer/owner.json", owner)
    records = []
    processes = []
    status = "ERROR"
    index = None
    try:
        definitions = json.loads((root / "peer-processes.json").read_text())
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                frontend_namespace(definitions, root / "peer/plugin-namespace.json")
            )
            for index, definition in enumerate(definitions):
                record = {"index": index, "output_overflow": False}
                records.append(record)
                process = stack.enter_context(
                    OwnedProcess(
                        peer_argv(definition),
                        root / "peer" / f"server-{index}.log",
                        record,
                        limit=SERVER_LOG_LIMIT,
                        truncate_on_overflow=True,
                    )
                )
                processes.append(process)
                child_pid = process.process.pid
                child_start = bounded_text(Path(f"/proc/{child_pid}/stat"), 4096)
                child_start = child_start.rpartition(") ")[2].split()[19]
                record.update(pid=child_pid, start=child_start)
                owner["processes"].append(
                    {
                        "index": index,
                        "pid": child_pid,
                        "start": child_start,
                        "tcp_ports": definition.get("ready_ports", [])
                        + (
                            [definition["ready_port"]]
                            if definition.get("ready_port")
                            else []
                        ),
                        "udp_ports": definition.get("udp_ports", []),
                    }
                )
                for filename in definition.get("ready_files", []):
                    deadline = time.monotonic() + 30
                    while not Path(filename).is_file():
                        process.ensure_alive()
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                "owned protocol server configuration did not finish"
                            )
                        time.sleep(0.05)
                for port in definition.get("ready_ports", []) + (
                    [definition["ready_port"]] if definition.get("ready_port") else []
                ):
                    process.wait_tcp(
                        port, seconds=30, host=definition.get("ready_host", "127.0.0.1")
                    )
                for port in definition.get("udp_ports", []):
                    deadline = time.monotonic() + 30
                    while True:
                        process.ensure_alive()
                        rows = [
                            row.split()[1]
                            for name in ("udp", "udp6")
                            for row in Path("/proc/net/" + name)
                            .read_text()
                            .splitlines()[1:]
                        ]
                        if any(int(row.rsplit(":", 1)[1], 16) == port for row in rows):
                            break
                        if time.monotonic() >= deadline:
                            raise TimeoutError("owned UDP server did not bind")
                        time.sleep(0.05)
                needles = definition.get("ready_log_contains", [])
                if needles:
                    wait_log_contains(
                        process,
                        root / "peer" / f"server-{index}.log",
                        needles,
                        stop=stop,
                    )
                if definition.get("quiet_after_ready"):
                    quiet_mihomo_controller()
            # Last callback runs first: request both dependency stops before
            # Caddy's existing __exit__ can wait for the still-live Xray handler.
            stack.callback(_request_caddy_dependency_stop, definitions, processes)
            save(root / "peer/owner.json", owner)
            (root / "peer/ready").touch()
            while not stop.wait(0.1):
                for child_index, process in enumerate(processes):
                    index = child_index
                    process.ensure_alive()
        status = "STOPPED"
    except BaseException as error:
        termination.update(
            failed_index=index,
            kind=type(error).__name__,
            reason=re.sub(
                r"[A-Za-z0-9+/_-]{24,}={0,2}", "<material>", redact(str(error))
            )[-512:],
        )
        raise
    finally:
        (root / "peer/ready").unlink(missing_ok=True)
        save(
            root / "peer/joined.json",
            {
                "status": status,
                "joined": all(row.get("joined") for row in records),
                "termination": termination,
                "processes": records,
            },
        )


def _stop(root):
    owner = json.loads((root / "peer/owner.json").read_text())
    pid = owner["pid"]
    status = Path(f"/proc/{pid}/stat")
    if status.exists():
        if status.read_text().rsplit(")", 1)[1].split()[19] != owner["start"]:
            raise RuntimeError("owned supervisor PID changed")
        os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 15
    while not (root / "peer/joined.json").is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError("owned server join deadline exceeded")
        time.sleep(0.05)


def _health(root):
    from .pressure_peer_health import snapshot

    print(json.dumps(snapshot(root)))


def _freeze_identity(root):
    from .pressure_peer_health import prelaunch_identity

    print(json.dumps(prelaunch_identity(root)))


def _identity(root, scope):
    from .pressure_peer_health import identity_snapshot

    print(json.dumps(identity_snapshot(root, scope)))


if __name__ == "__main__":
    if sys.platform != "linux" or os.environ.get("VOLE_INTEROP_ISOLATED") != "1":
        raise SystemExit("owned Linux protocol peer required")
    action, directory, *arguments = sys.argv[1:]
    if action == "--identity":
        if len(arguments) != 1:
            raise SystemExit("one exact identity observation scope required")
        _identity(Path(directory), json.loads(arguments[0]))
    else:
        if arguments:
            raise SystemExit("unexpected owned peer arguments")
        {
            "--start": _start,
            "--serve": _serve,
            "--stop": _stop,
            "--health": _health,
            "--freeze-identity": _freeze_identity,
        }[action](Path(directory))
