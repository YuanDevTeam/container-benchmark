"""Translate the benchmark container contract to Apple container or Docker."""

from __future__ import annotations

import functools
import json
import locale
import platform
import re
import subprocess

from .guest_architecture import architecture, machine_name

DOCKER_CONTEXT = "desktop-linux"
DOCKER_ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"
DOCKER_TUN_DEVICE = ("--device", "/dev/net/tun:/dev/net/tun:rwm")


class ContainerError(RuntimeError, subprocess.SubprocessError):
    """A failed container operation, including unsupported host capabilities."""


def ensure_host():
    if platform.system() == "Windows":
        if platform.machine().lower() in {"amd64", "x86_64", "arm64", "aarch64"}:
            return
    elif platform.system() == "Darwin" and platform.machine() == "arm64":
        return
    raise ContainerError(
        "Network benchmarks require Windows with Docker Desktop "
        "or Apple Silicon with container"
    )


def is_windows():
    return platform.system() == "Windows"


def _native(arguments, *, timeout=30):
    result = subprocess.run(
        list(map(str, arguments)),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        detail = _decode(result.stderr)[-1000:].strip()
        verb = arguments[3] if arguments[:3] == _docker() else arguments[1]
        raise ContainerError(f"{arguments[0]} {verb} failed: {detail}")
    return _decode(result.stdout)


def _decode(value):
    # Docker JSON is UTF-8; localized Windows diagnostics can use the system ACP.
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value.decode(locale.getencoding(), errors="replace")


def _docker(*arguments):
    return ["docker", "--context", DOCKER_CONTEXT, *arguments]


@functools.lru_cache(maxsize=1)
def _run_options():
    return set(
        re.findall(r"--[a-z][a-z-]+", _native(_docker("container", "run", "--help")))
    )


def require_local_docker_endpoint():
    endpoint = json.loads(
        _native(
            _docker(
                "context",
                "inspect",
                DOCKER_CONTEXT,
                "--format",
                "{{json .Endpoints.docker.Host}}",
            )
        )
    )
    if endpoint != DOCKER_ENDPOINT:
        raise ContainerError(
            "desktop-linux must point to the local Docker Desktop Linux pipe"
        )


def docker_engine_info():
    """Read the stock local Docker Desktop Linux endpoint and its actual kernel."""
    require_local_docker_endpoint()
    info = json.loads(_native(_docker("info", "--format", "{{json .}}")))
    if not isinstance(info, dict) or (
        info.get("OSType") != "linux" or info.get("OperatingSystem") != "Docker Desktop"
    ):
        raise ContainerError("The benchmark requires the Docker Desktop Linux engine")
    if info.get("Architecture") not in {architecture(), machine_name()}:
        raise ContainerError(
            "Docker Desktop must use the native Linux guest architecture"
        )
    return info


def ensure_runtime(*, engine_info=None):
    """Check required namespace permissions before downloading benchmark inputs."""
    ensure_host()
    if not is_windows():
        return
    try:
        missing = {"--cap-add", "--cap-drop", "--device"} - _run_options()
        if missing:
            raise ContainerError(
                "Docker cannot grant the capabilities required by real TUN and "
                "network-namespace benchmarks (missing "
                + ", ".join(sorted(missing))
                + "). Offline --list and self-test remain available."
            )
        info = docker_engine_info() if engine_info is None else engine_info
    except FileNotFoundError as error:
        raise ContainerError("Docker Desktop CLI is unavailable on PATH") from error
    except (ValueError, TypeError) as error:
        raise ContainerError(
            "Docker Desktop readiness did not return valid JSON"
        ) from error
    release = info.get("KernelVersion")
    if (
        not isinstance(release, str)
        or re.fullmatch(r"7\.3\.[0-9]+(?:[-+][A-Za-z0-9._+-]+)?", release) is None
        or "-rc" in release.lower()
    ):
        raise ContainerError(
            f"Docker Desktop Linux kernel is {release!r}; the benchmark requires "
            "the latest maintained stable 7.3 kernel, MPTCP, default BBR and "
            "trusted TCP Brutal. No container was acquired."
        )
    return info


def prepare_tun_namespace(name, *, execute):
    """Enable the fixture's IPv6 stack inside an owned Docker container only."""
    if not is_windows():
        return None
    script = (
        "set -eu; "
        "before_all=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6); "
        "before_default=$(cat /proc/sys/net/ipv6/conf/default/disable_ipv6); "
        'if [ "$before_all" != 0 ] || [ "$before_default" != 0 ]; then '
        "mount -o remount,rw /proc/sys; "
        "printf '0\\n' > /proc/sys/net/ipv6/conf/all/disable_ipv6; "
        "printf '0\\n' > /proc/sys/net/ipv6/conf/default/disable_ipv6; fi; "
        "after_all=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6); "
        "after_default=$(cat /proc/sys/net/ipv6/conf/default/disable_ipv6); "
        'printf \'{"before":{"all":%s,"default":%s},'
        '"after":{"all":%s,"default":%s}}\\n\' '
        '"$before_all" "$before_default" "$after_all" "$after_default"'
    )
    try:
        observed = json.loads(
            execute("exec", name, "/bin/sh", "-ec", script, timeout=15)
        )
        for phase in ("before", "after"):
            for key in ("all", "default"):
                value = observed[phase][key]
                if type(value) is not int or value not in (0, 1):
                    raise ValueError("invalid IPv6 namespace readback")
        if observed["after"] != {"all": 0, "default": 0}:
            raise ValueError("IPv6 remains disabled in the owned namespace")
    except (ValueError, TypeError, KeyError) as error:
        raise ContainerError(
            "owned Docker TUN namespace IPv6 preparation failed"
        ) from error
    return observed


def run_argv(argv):
    """Translate only manager arguments; guest command arguments stay verbatim."""
    argv = list(map(str, argv))
    if not argv or argv[0] != "container" or not is_windows():
        return argv
    arguments = argv[1:]
    if arguments[:2] == ["image", "delete"]:
        arguments[1] = "rm"
    elif arguments[:2] == ["image", "pull"]:
        arguments[2:2] = ["--platform", "linux/" + architecture()]
    elif arguments[:2] == ["image", "list"]:
        arguments[2:2] = ["--digests", "--no-trunc"]
    elif arguments and arguments[0] == "delete":
        arguments[0] = "rm"
    elif arguments[:2] == ["stop", "--time"]:
        arguments[1] = "--timeout"
    if arguments and arguments[0] == "run":
        translated = ["run", "--platform", "linux/" + architecture()]
        index = 1
        while index < len(arguments):
            option = arguments[index]
            if not option.startswith("-"):
                translated.extend(arguments[index:])
                break
            if option in {"--detach", "--rm", "--interactive", "--tty"}:
                translated.append(option)
                index += 1
                continue
            if index + 1 >= len(arguments):
                raise ValueError("missing container option value: " + option)
            value = arguments[index + 1]
            if option == "--arch":
                if value != architecture():
                    raise ContainerError(
                        "Docker benchmarks require the native Linux guest architecture"
                    )
            elif option == "--kernel":
                raise ContainerError(
                    "Docker uses the shared Linux VM kernel; "
                    "per-container --peer-kernel is unsupported"
                )
            elif option == "--network":
                parts = value.split(",")
                if any(part != "mtu=1500" for part in parts[1:]):
                    raise ContainerError("unsupported Docker network attachment option")
                translated.extend(
                    [option, "bridge" if parts[0] == "default" else parts[0]]
                )
            else:
                translated.extend([option, value])
            index += 2
        arguments = translated
    elif arguments[:2] == ["network", "create"]:
        arguments = [
            "network",
            "create",
            "--driver",
            "bridge",
            "--opt",
            "com.docker.network.driver.mtu=1500",
            "--opt",
            "com.docker.network.bridge.enable_ip_masquerade=true",
            "--opt",
            "com.docker.network.bridge.gateway_mode_ipv4=nat",
            *arguments[2:],
        ]
    elif arguments[:2] == ["network", "delete"]:
        arguments[1] = "rm"
    if arguments and arguments[0] in {"image", "network"}:
        if arguments[1:2] == ["list"]:
            arguments[1] = "ls"
        return _docker(*arguments)
    if arguments[:1] == ["list"]:
        arguments[0] = "ls"
    return _docker("container", *arguments)


def _rows(output):
    if not output.strip():
        return []
    try:
        value = json.loads(output)
    except json.JSONDecodeError:
        return [json.loads(line) for line in output.splitlines() if line.strip()]
    return value if isinstance(value, list) else [value]


def _container(row):
    settings = row.get("NetworkSettings", {}) or {}
    networks = []
    for name, network in (settings.get("Networks") or {}).items():
        item = {"network": name}
        for source, prefix, target in (
            ("IPAddress", "IPPrefixLen", "ipv4Address"),
            ("GlobalIPv6Address", "GlobalIPv6PrefixLen", "ipv6Address"),
        ):
            address = network.get(source)
            if address:
                item[target] = f"{address}/{network[prefix]}"
        networks.append(item)
    config = row.get("HostConfig", {})
    return {
        "id": row["Name"].removeprefix("/"),
        "configuration": {
            "labels": row.get("Labels", row.get("Config", {}).get("Labels", {})) or {},
            "publishedPorts": settings.get("Ports") or {},
            "resources": {
                "cpus": config.get("NanoCpus", 0) / 1_000_000_000,
                "memoryInBytes": config.get("Memory", 0),
            },
        },
        "status": {"state": row["State"]["Status"], "networks": networks},
    }


def _network(row):
    options = row.get("Options", {}) or {}
    nat = (
        row.get("Driver") == "bridge"
        and not row.get("Internal", False)
        and options.get("com.docker.network.bridge.enable_ip_masquerade") == "true"
        and options.get("com.docker.network.bridge.gateway_mode_ipv4") == "nat"
        and options.get("com.docker.network.driver.mtu") == "1500"
    )
    return {
        "id": row["Name"],
        "configuration": {
            "mode": "nat" if nat else row.get("Driver"),
            "labels": row.get("Labels") or {},
        },
    }


def _image_ref(ref):
    if ref.startswith("docker.io/"):
        return ref
    if "/" not in ref:
        return "docker.io/library/" + ref
    host = ref.split("/", 1)[0]
    if host == "localhost" or "." in host or ":" in host:
        return ref
    return "docker.io/" + ref


def _image(row, ref):
    if row.get("Os") != "linux" or row.get("Architecture") != architecture():
        raise ContainerError(
            "Docker image does not match the native Linux guest architecture"
        )
    requested, _, pinned = _image_ref(ref).partition("@")
    from .ownership import PREPARED_IMAGE

    if PREPARED_IMAGE.fullmatch(requested):
        # Locally loaded OCI images may have no registry RepoDigest.
        # Preserve the actual config ID separately from the OCI manifest ID.
        digest = row.get("Id", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ContainerError("prepared Docker image has no valid local config ID")
        return {
            "id": digest,
            "configuration": {
                "name": requested,
                "descriptor": {"digest": digest},
                "identityKind": "local-config",
            },
        }
    if requested.rfind(":") > requested.rfind("/"):
        requested = requested.rsplit(":", 1)[0]
    digests = row.get("RepoDigests", []) or []
    matching_digests = [
        item.rsplit("@", 1)[1]
        for item in digests
        if "@" in item and _image_ref(item.rsplit("@", 1)[0]) == requested
    ]
    if pinned and pinned not in matching_digests:
        raise ContainerError("Docker image differs from the pinned registry digest")
    digest = pinned or next(iter(matching_digests), "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ContainerError(
            "Docker image has no verified registry manifest digest: " + ref
        )
    return {
        "id": row["Id"],
        "configuration": {"name": _image_ref(ref), "descriptor": {"digest": digest}},
    }


def command(*arguments, timeout=30):
    """Return the existing benchmark JSON contract for both managers."""
    arguments = tuple(map(str, arguments))
    argv = run_argv(["container", *arguments])
    if is_windows() and (
        arguments[0] == "run"
        or arguments[:2]
        in {("network", "create"), ("image", "load"), ("image", "pull")}
    ):
        ensure_runtime()
    output = _native(argv, timeout=timeout)
    if not is_windows():
        return output
    if arguments[0] == "inspect":
        return json.dumps([_container(row) for row in _rows(output)])
    if arguments[0] == "list":
        rows = []
        for item in _rows(output):
            # Summary labels are a comma-containing string; inspect exact names.
            name = item["Names"]
            rows.extend(
                _container(row)
                for row in _rows(
                    _native(_docker("container", "inspect", name), timeout=timeout)
                )
            )
        return json.dumps(rows)
    if arguments[:2] == ("network", "inspect"):
        return json.dumps([_network(row) for row in _rows(output)])
    if arguments[:2] == ("network", "list"):
        return json.dumps([{"id": row["Name"]} for row in _rows(output)])
    if arguments[:2] == ("image", "inspect"):
        return json.dumps([_image(row, arguments[2]) for row in _rows(output)])
    if arguments[:2] == ("image", "list"):
        aliases = {}
        for item in _rows(output):
            repository = item["Repository"]
            if repository == "<none>":
                continue
            image_id = item["ID"]
            if re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
                raise ContainerError("Docker image inventory requires a full ID")
            tag = item["Tag"]
            digest = item["Digest"]
            refs = []
            if tag != "<none>":
                refs.append(_image_ref(repository + ":" + tag))
            if re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                refs.append(_image_ref(repository + "@" + digest))
            for ref in refs:
                if aliases.setdefault(ref, image_id) != image_id:
                    raise ContainerError(
                        "Docker image inventory has conflicting aliases"
                    )
        return json.dumps(
            [
                {"id": image_id, "configuration": {"name": ref}}
                for ref, image_id in aliases.items()
            ]
        )
    return output
