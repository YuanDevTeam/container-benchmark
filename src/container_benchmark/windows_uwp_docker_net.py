"""Give a labeled Docker Desktop job only its reserved IPvlan addresses."""

import atexit
import ipaddress
import json
import os
import re
import subprocess
import tempfile
from functools import cache
from pathlib import Path

from .inputs import sha256
from .windows_private import private_windows_root

ORIGIN_HOSTS = ("172.24.63.248", "172.24.63.249")
PEER = "172.24.63.250"
REFERENCE = "172.24.63.246"
WINDOWS_SOURCE = "172.24.48.1"
SUBNET = ipaddress.IPv4Network("172.24.48.0/20")
DOCKER = ("docker", "--context", "desktop-linux")
DOCKER_WSL = ("wsl.exe", "-d", "docker-desktop", "-u", "root", "--exec")
DOCKER_ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"
TOOL = Path(__file__).resolve().parents[2] / "fixtures/interop/uwp_docker_ipvlan.go"

_NETWORK = r"""
set -eu
phase() { printf 'vole-ipvlan stage=%s\n' "$1" >&2; }
in_network() { nsenter --net="$netfd" -- "$@"; }

open_network() {
    expected=$1
    outer=$(readlink /proc/self/ns/net)
    paths=$(grep -lx "0::/docker/$id" /proc/[0-9]*/cgroup 2>/dev/null || true)
    set -- $paths
    test "$#" -gt 0
    if [ -z "$expected" ]; then test "$#" = 1; fi
    for path do
        pid=${path%/cgroup}
        pid=${pid##*/}
        net=$(readlink "/proc/$pid/ns/net") || continue
        if [ "$net" = "$outer" ]; then continue; fi
        if [ -n "$expected" ] && [ "$net" != "$expected" ]; then continue; fi
        exec 9<"/proc/$pid/ns/net"
        netfd="/proc/$$/fd/9"
        test "$(readlink "$netfd")" = "$net"
        test "$(cat "$path")" = "0::/docker/$id"
        test "$(readlink "/proc/$pid/ns/net")" = "$net"
        return
    done
    return 1
}

check_addresses() {
    actual=$(printf '%s\n' "$1" | awk '$1 == "inet" { print $2 }')
    shift
    expected_addresses=$(
        prefix=20
        for address do
            printf '%s/%s\n' "$address" "$prefix"
            prefix=32
        done
    )
    test "$actual" = "$expected_addresses"
}

interface_index() {
    printf '%s\n' "$1" | awk '/^[0-9]+: / { sub(/:$/, "", $1); print $1; exit }'
}
"""

_ATTACH = (
    _NETWORK
    + r"""
id=$1; link=$2; tool=$3; windows=$4; subnet=$5; shift 5
phase identify-namespace
open_network ""
routes=$(in_network ip -4 route)
test -z "$routes"
stage=
created=
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    case "$created" in
        outer) ip link del dev "$link" || printf 'vole-ipvlan rollback=failed\n' >&2 ;;
        inner)
            in_network ip link del dev "$link" ||
                printf 'vole-ipvlan rollback=failed\n' >&2
            ;;
    esac
    if [ -n "$stage" ]; then rm -f "$stage/ipvlan" && rmdir "$stage" || true; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
phase stage-helper
stage=$(mktemp -d /run/vole-ipvlan.XXXXXXXXXX)
cp "$tool" "$stage/ipvlan"
chmod 700 "$stage/ipvlan"
phase create-link
"$stage/ipvlan" "$link"
created=outer
phase move-link
test "$(cat "$path")" = "0::/docker/$id"
test "$(readlink "/proc/$pid/ns/net")" = "$net"
ip link set "$link" netns "$pid"
created=inner
phase raise-link
in_network ip link set "$link" up
prefix=20
for address in "$@"; do
    phase add-address
    in_network ip addr add "$address/$prefix" dev "$link"
    phase announce-address
    in_network arping -q -f -c 1 -w 2 -I "$link" -s "$address" "$windows"
    prefix=32
done
phase verify-attachment
routes=$(in_network ip -4 route)
bindings=$(in_network ip -4 addr show dev "$link")
check_addresses "$bindings" "$@"
test -n "$(interface_index "$bindings")"
printf '%s\n' "$routes" | grep -Fq "$subnet dev $link"
if printf '%s\n' "$routes" | grep -q '^default '; then exit 1; fi
if printf '%s\n' "$bindings" | grep -q 'NOARP'; then exit 1; fi
printf '%s\n' "$bindings" | grep -Eq '[[:space:]]mtu [0-9]+'
phase remove-helper
rm -f "$stage/ipvlan"
rmdir "$stage"
stage=
printf '%s\n' "$net" "$routes" "$bindings"
created=
"""
)

_DETACH = (
    _NETWORK
    + r"""
id=$1; link=$2; expected_net=$3; expected_outer=$4; index=$5; shift 5
phase identify-namespace
open_network "$expected_net"
test "$outer" = "$expected_outer"
phase verify-attachment
bindings=$(in_network ip -4 addr show dev "$link")
test "$(interface_index "$bindings")" = "$index"
check_addresses "$bindings" "$@"
phase delete-link
in_network ip link del dev "$link"
phase verify-detachment
links=$(in_network ip link show)
if printf '%s\n' "$links" | grep -Eq "^[0-9]+: $link[:@]"; then exit 1; fi
"""
)

_SAFE_ERROR = re.compile(
    r"(?:ip: )?RTNETLINK answers: (?:Address in use|File exists|"
    r"Cannot assign requested address|No such device|Invalid argument|"
    r"Operation not permitted|Network is unreachable|Device or resource busy)"
)


def _run(command, *, timeout=20, env=None):
    return subprocess.check_output(
        command, timeout=timeout, encoding="utf-8", env=env
    ).strip()


def _network_error(operation, stderr, result):
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    lines = (stderr or "").splitlines()
    stages = [
        match[1]
        for line in lines
        if (match := re.fullmatch(r"vole-ipvlan stage=([a-z-]{1,32})", line))
    ]
    message = f"Docker IPvlan {operation} {result}"
    if stages:
        message += f" during {stages[-1]}"
    details = [line for line in lines if _SAFE_ERROR.fullmatch(line)]
    if "vole-ipvlan rollback=failed" in lines:
        details.append("rollback failed")
    if details:
        message += ": " + ", ".join(dict.fromkeys(details))
    return RuntimeError(message)


def _network_command(operation, script, *args):
    command = [*DOCKER_WSL, "sh", "-c", script, operation, *args]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except subprocess.TimeoutExpired as error:
        raise _network_error(operation, error.stderr, "timed out") from None
    if result.returncode:
        raise _network_error(operation, result.stderr, f"failed ({result.returncode})")
    return result.stdout.strip()


def verify_context():
    endpoint = _run(
        [
            "docker",
            "context",
            "inspect",
            "desktop-linux",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ]
    )
    if endpoint != DOCKER_ENDPOINT:
        raise RuntimeError(
            "desktop-linux must point to the local Docker Desktop Linux engine"
        )


def _owner(container_id, addresses):
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise ValueError("Docker attachment requires the full owned container ID")
    (container,) = json.loads(_run([*DOCKER, "container", "inspect", container_id]))
    labels = container["Config"].get("Labels") or {}
    reserved = set(ORIGIN_HOSTS) | {PEER, REFERENCE}
    shared_owned = (
        container["Name"].startswith("/benchmark-")
        and labels.get("purpose") == "benchmark-workload"
        and re.fullmatch(r"[0-9a-f]{12}", labels.get("benchmark-run", "")) is not None
        and bool(addresses)
        and len(set(addresses)) == len(addresses)
        and set(addresses) <= reserved
    )
    legacy_owned = container["Name"].startswith("/vole-") and bool(
        addresses == ORIGIN_HOSTS
        and (
            labels.get("org.vole.benchmark") == "docker-direct-20261203"
            or re.fullmatch(
                r"[0-9a-f]{32}", labels.get("com.vole.benchmark.originRun", "")
            )
        )
        or addresses == (PEER,)
        and re.fullmatch(r"[0-9a-f]{32}", labels.get("com.vole.benchmark.peerRun", ""))
        or addresses == (REFERENCE,)
        and re.fullmatch(
            r"[0-9a-f]{32}", labels.get("com.vole.benchmark.referenceRun", "")
        )
    )
    if (
        container["Id"] != container_id
        or not (shared_owned or legacy_owned)
        or not container["State"]["Running"]
        or container["HostConfig"]["NetworkMode"] != "none"
    ):
        raise ValueError("expected a running owned Docker job on network none")


@cache
def prepare_helper():
    verify_context()
    machine = _run([*DOCKER_WSL, "uname", "-m"])
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine)
    if architecture is None:
        raise ValueError("Docker Desktop has no matching IPvlan helper architecture")
    root = tempfile.TemporaryDirectory(
        prefix="docker-ipvlan-", dir=private_windows_root()
    )
    try:
        helper = Path(root.name) / "ipvlan"
        env = dict(os.environ, GOOS="linux", GOARCH=architecture, CGO_ENABLED="0")
        _run(
            ["go", "build", "-trimpath", "-o", str(helper), str(TOOL)],
            timeout=90,
            env=env,
        )
        guest = _run([*DOCKER_WSL, "wslpath", "-a", str(helper)])
        digest = sha256(helper)
    except BaseException:
        root.cleanup()
        raise
    atexit.register(root.cleanup)
    return guest, digest


def attach(container_id, addresses=ORIGIN_HOSTS):
    addresses = tuple(addresses)
    verify_context()
    _owner(container_id, addresses)
    parent = _run([*DOCKER_WSL, "readlink", "/proc/self/ns/net"])
    if _run([*DOCKER_WSL, "wslinfo", "--networking-mode"]) != "nat":
        raise RuntimeError("Docker Desktop needs the benchmark's on-link NAT interface")
    outer = _run([*DOCKER_WSL, "sh", "-c", "ip -4 addr show"])
    local = [
        ipaddress.IPv4Interface(value)
        for value in re.findall(r"\binet (\d+\.\d+\.\d+\.\d+/\d+)", outer)
    ]
    if not any(value.network == SUBNET for value in local) or set(addresses) & {
        str(value.ip) for value in local
    }:
        raise RuntimeError("Docker Desktop link differs from the reserved address plan")
    name = "vole" + container_id[:10]
    guest, tool_hash = prepare_helper()
    kernel = _run([*DOCKER_WSL, "uname", "-r"])
    output = _network_command(
        "attach",
        _ATTACH,
        container_id,
        name,
        guest,
        WINDOWS_SOURCE,
        str(SUBNET),
        *addresses,
    )
    match = re.findall(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", output)
    if (
        match
        != [
            f"{host}/{20 if index == 0 else 32}" for index, host in enumerate(addresses)
        ]
        or f"{SUBNET} dev {name}" not in output
    ):
        raise RuntimeError(
            "Docker namespace did not acquire the declared fixture addresses"
        )
    if "NOARP" in output or any(
        row.startswith("default ") for row in output.splitlines()
    ):
        raise RuntimeError("Docker isolation requires an on-link IPvlan L2 interface")
    mtu = re.search(r"\bmtu (\d+)\b", output)
    interface_index = re.search(r"^(\d+): ", output, re.MULTILINE)
    return {
        "kind": "docker-desktop-wsl-ipvlan-l2",
        "kernel": kernel,
        "containerID": container_id,
        "link": name,
        "linkIndex": int(interface_index[1]),
        "addresses": list(addresses),
        "windowsSourceIPv4": WINDOWS_SOURCE,
        "namespace": output.splitlines()[0],
        "outerNamespace": parent,
        "mtu": int(mtu.group(1)),
        "helperSHA256": tool_hash,
    }


def detach(record):
    """Delete this job's IPvlan device while its owned namespace is still live."""
    container_id = record["containerID"]
    link = record["link"]
    index = record["linkIndex"]
    addresses = tuple(record["addresses"])
    namespace = record["namespace"]
    outer = record["outerNamespace"]
    if (
        record["kind"] != "docker-desktop-wsl-ipvlan-l2"
        or not re.fullmatch(r"[0-9a-f]{64}", container_id)
        or link != "vole" + container_id[:10]
        or type(index) is not int
        or index < 1
        or not re.fullmatch(r"net:\[\d+\]", namespace)
        or not re.fullmatch(r"net:\[\d+\]", outer)
        or namespace == outer
    ):
        raise ValueError("invalid Docker IPvlan attachment identity")
    verify_context()
    _owner(container_id, addresses)
    _network_command(
        "detach",
        _DETACH,
        container_id,
        link,
        namespace,
        outer,
        str(index),
        *addresses,
    )


def assert_detached(record):
    rows = _run([*DOCKER_WSL, "sh", "-c", "ls /sys/class/net"]).splitlines()
    if record["link"] in rows:
        raise RuntimeError("Docker test interface returned to the outer VM namespace")
