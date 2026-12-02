"""Native Linux server role lifecycle, invoked over SSH on the benchmark VM."""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

if __package__:
    from . import server_vm_files as files
else:
    import server_vm_files as files

BASE = Path("/run/vole-benchmark-server")
BASE_CAPABILITIES = {
    "chown",
    "dac_override",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "net_bind_service",
    "sys_chroot",
}
NETWORK_CAPABILITIES = {"net_admin", "net_raw", "sys_admin"}


def command(*args, capture=False, check=True, input_text=None):
    return subprocess.run(
        [str(arg) for arg in args],
        stdout=subprocess.PIPE if capture else None,
        input=input_text,
        text=True,
        check=check,
    )


def read(path):
    return Path(path).read_text().strip()


def transfer_stage(token):
    stage = Path(__file__).resolve().parent
    if (
        stage.parent != Path("/var/tmp")
        or not re.fullmatch(rf"vole-bench-server-{token}-[A-Za-z0-9]{{8}}", stage.name)
        or read(stage / "owner") != token
    ):
        raise ValueError("server transfer staging ownership differs")
    return stage


def transfer(stage, action):
    work = stage / "work"
    saved = stage / "synced.json"
    pending = stage / "synced-next.json"
    output = stage / "output.tar"
    if action == "bootstrap":
        payload = stage / "payload.tar"
        files.unpack(stage, payload)
        payload.unlink()
        work.mkdir(mode=0o700)
        saved.write_text("{}")
    elif action == "import":
        archive = stage / "input.tar"
        changed = files.unpack(work, archive)
        previous = json.loads(read(saved))
        for name in changed:
            info = files.stamp(work / name)
            if info is None:
                previous.pop(name, None)
            else:
                previous[name] = info
        saved.write_text(json.dumps(previous))
        archive.unlink()
    elif action == "export":
        current = files.inventory(work)
        # Keep the same archive available for retry until the host installs it.
        if not pending.exists():
            if not files.pack(work, output, json.loads(read(saved)), current):
                print("unchanged")
                return
            os.chown(output, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
            pending.write_text(json.dumps(current))
        print("archive")
    elif action == "ack-output":
        pending.replace(saved)
        output.unlink(missing_ok=True)


def watch(work, publish, consume):
    if set(publish) & set(consume):
        raise ValueError("server control paths must have exactly one owner")
    for name in (*publish, *consume):
        files.relative(name)
    stop = threading.Event()
    errors = []

    def receive():
        try:
            while line := sys.stdin.buffer.readline(files.CONTROL_LINE + 1):
                if len(line) > files.CONTROL_LINE:
                    raise ValueError("oversize server control frame")
                files.apply_control(work, json.loads(line), consume)
        except Exception as error:
            errors.append(error)
        finally:
            stop.set()

    receiver = threading.Thread(target=receive, daemon=True)
    receiver.start()
    previous = {}
    ready = False
    while not stop.is_set():
        for name in publish:
            info = files.stamp(files.destination(work, name))
            if name not in previous or previous[name] != info:
                print(json.dumps(files.control_message(work, name)), flush=True)
                previous[name] = info
        if not ready:
            print('{"ready":true}', flush=True)
            ready = True
        stop.wait(0.05)
    if errors:
        raise errors[0]


def inspect():
    return {
        "bootID": read("/proc/sys/kernel/random/boot_id"),
        "kernelRelease": os.uname().release,
        "machine": os.uname().machine,
        "osReleaseSHA256": hashlib.sha256(
            Path("/etc/os-release").read_bytes()
        ).hexdigest(),
        "host": os.uname().nodename,
        "networkNamespace": os.readlink("/proc/self/ns/net"),
    }


def kernel_proof():
    release = os.uname().release
    mptcp = read("/proc/sys/net/mptcp/enabled")
    bbr = read("/proc/sys/net/ipv4/tcp_congestion_control")
    available = read("/proc/sys/net/ipv4/tcp_available_congestion_control").split()
    enforce = read("/sys/module/module/parameters/sig_enforce")
    brutal = read("/sys/module/brutal/version")
    if (
        not re.fullmatch(r"7\.3\.\d+(?:[._+-].+)?", release)
        or mptcp != "1"
        or bbr != "bbr"
        or "brutal" not in available
        or enforce != "Y"
        or not brutal
    ):
        raise RuntimeError(
            "VM kernel must provide Linux 7.3, MPTCP, BBR and trusted TCP Brutal"
        )
    return {
        "status": "PASS",
        "kernelRelease": release,
        "mptcpEnabled": 1,
        "congestionControl": bbr,
        "brutalVersion": brutal,
        "moduleSignatureEnforced": True,
    }


def get_state(state, token):
    if not state.exists():
        return None
    if read(state / "owner") != token:
        raise ValueError("server VM role ownership differs")
    return json.loads(read(state / "state.json"))


def stop(state, token):
    data = get_state(state, token)
    if data is None:
        return
    unit = data["unit"]
    namespace = data["namespace"]
    if data.get("unitStarted"):
        command("systemctl", "stop", unit, check=False)
        active = command("systemctl", "is-active", unit, capture=True, check=False)
        if active.stdout.strip() not in {"inactive", "failed", "unknown"}:
            raise RuntimeError("server VM unit did not stop")
    if data.get("forwardLink"):
        remove_forwarding(data)
    if data.get("namespaceCreated") and Path("/run/netns", namespace).is_file():
        command("ip", "netns", "delete", namespace)
    # If moving the temporary link failed, it still belongs to this role.
    if (
        data.get("interfaceCreated")
        and command(
            "ip", "link", "show", data["link"], capture=True, check=False
        ).returncode
        == 0
    ):
        command("ip", "link", "delete", data["link"])
    remove_alias(data)
    shutil.rmtree(state)


def forwarding_knob(interface):
    return Path("/proc/sys/net/ipv4/conf") / interface / "forwarding"


def has_forward_table(table):
    tables = json.loads(command("nft", "-j", "list", "tables", capture=True).stdout)
    return any(
        item.get("table", {}).get("family") == "ip" and item["table"]["name"] == table
        for item in tables["nftables"]
    )


def remove_forwarding(data):
    for interface in data.get("forwardingChanged", []):
        knob = forwarding_knob(interface)
        if knob.exists():
            knob.write_text("0\n")
    table = data["link"]
    if data.get("forwardTable") and has_forward_table(table):
        command("nft", "delete", "table", "ip", table)
    host = data["forwardLink"]
    if command("ip", "link", "show", host, capture=True, check=False).returncode == 0:
        command("ip", "link", "delete", host)


def publish(state, token, ports):
    data = get_state(state, token)
    if not data or data["network"].get("kind") != "forward":
        raise ValueError("published ports require an owned VM proxy role")
    if set(ports) != {"tcp", "udp"} or any(
        not isinstance(values, list)
        or any(type(port) is not int or not 1024 <= port <= 65535 for port in values)
        for values in ports.values()
    ):
        raise ValueError("invalid VM proxy ports")
    ingress, interfaces = data["ipv4"], data["network"]["interfaces"]
    private, host = data["sourceIPv4"], data["forwardLink"]
    table = data["link"]
    lan_links = ", ".join(json.dumps(name) for name in interfaces)
    clients = ", ".join(data["network"]["clients4"])
    destination = f"ip saddr {{ {clients} }} ip daddr {ingress}"
    incoming = f"ip saddr {{ {clients} }} ip daddr {private}"
    outgoing = f"ip saddr {private} ip daddr {{ {clients} }}"
    if topology := data.get("lanTopology"):
        links = live_links()
        require_topology_leases(links, topology)
        if not alias_is_present(links, data["ownedAlias"]):
            raise RuntimeError("VM proxy ingress lost its owned data alias")
        interface = topology["data"]["interface"]
        incoming = f'iifname "{interface}" {incoming}'
        outgoing = f'oifname "{interface}" {outgoing}'
    changed = data.get("forwardingChanged", [])
    if not data.get("forwardTable"):
        changed = [
            name for name in (*interfaces, host) if read(forwarding_knob(name)) == "0"
        ]
    prefix = f"delete table ip {table}\n" if has_forward_table(table) else ""
    batch = (
        prefix
        + f"""table ip {table} {{
        chain inbound {{
            type nat hook prerouting priority dstnat; policy accept;
            iifname {{ {lan_links} }} {destination} jump ports
        }}
        chain ports {{
"""
    )
    for protocol, values in ports.items():
        if values:
            port_set = ", ".join(str(port) for port in sorted(set(values)))
            batch += (
                f"            {protocol} dport {{ {port_set} }} dnat to {private}\n"
            )
    batch += f"""        }}
        chain forwarding {{
            type filter hook forward priority filter; policy accept;
            oifname "{host}" {incoming} ct status dnat accept
            iifname "{host}" {outgoing} ct status dnat accept
            iifname "{host}" drop
            oifname "{host}" drop
"""
    # A previously non-forwarding physical ingress remains closed to other traffic.
    for interface in interfaces:
        if interface in changed:
            batch += f'            iifname "{interface}" drop\n'
    batch += "        }\n}\n"
    if ports["tcp"] or ports["udp"]:
        check_host_ports(ingress, ports)
    data.update(forwardTable=True, forwardingChanged=changed)
    (state / "state.json").write_text(json.dumps(data))
    command("nft", "-f", "-", input_text=batch)
    for name in changed:
        forwarding_knob(name).write_text("1\n")


def check_host_ports(address, ports):
    for protocol, flag in (("tcp", "-t"), ("udp", "-u")):
        if not ports[protocol]:
            continue
        rows = command("ss", "-H", "-l", "-n", flag, capture=True).stdout.splitlines()
        for row in rows:
            local, port = row.split()[3].rsplit(":", 1)
            # sshd and other wildcard listeners must never be intercepted.
            local = local.split("%", 1)[0]
            if (
                local in {address, "0.0.0.0", "*", "[::]", f"[::ffff:{address}]"}
                and int(port) in ports[protocol]
            ):
                raise ValueError(
                    f"VM proxy port conflicts with a local {protocol} listener: {port}"
                )


def ready_pid(state, token):
    data = get_state(state, token)
    if data is None or not (state / "ready").is_file():
        raise RuntimeError("server VM role is not ready")
    main = int(
        command(
            "systemctl", "show", "-p", "MainPID", "--value", data["unit"], capture=True
        ).stdout
    )
    children = read(f"/proc/{main}/task/{main}/children").split() if main > 0 else []
    if len(children) != 1:
        raise RuntimeError("server VM namespace keeper is missing")
    return children[0]


def select_work(state, token, relative):
    data = get_state(state, token)
    if not data or data["role"] != "protocol-peer":
        raise ValueError("pressure workspace selection requires an owned protocol peer")
    work = Path(data["work"])
    target = files.destination(work, relative)
    if target.is_symlink() or not target.is_dir():
        raise ValueError("VM pressure workspace must be a staged directory")
    previous = data.get("selectedWork", data["workRelative"])
    if relative == previous:
        return
    argv = ("nsenter", "-t", ready_pid(state, token), "--mount", "--")
    command(*argv, "umount", "/work")
    try:
        command(*argv, "mount", "--bind", target, "/work")
    except subprocess.CalledProcessError:
        command(*argv, "mount", "--bind", work / previous, "/work")
        raise
    data["selectedWork"] = relative
    (state / "state.json").write_text(json.dumps(data))


def enter(state, token, args):
    data = get_state(state, token)
    pid = ready_pid(state, token)
    group = command(
        "systemctl", "show", "-p", "ControlGroup", "--value", data["unit"], capture=True
    ).stdout.strip()
    if not group.startswith("/") or not group.endswith("/" + data["unit"]):
        raise RuntimeError("server VM role lost its cgroup")
    # Make stop of the systemd scope reap exec commands and detached fixture children.
    Path("/sys/fs/cgroup" + group + "/cgroup.procs").write_text(str(os.getpid()))
    argv = ["nsenter", "-t", pid, "--mount", "--net", "--uts", "--pid", "--"]
    capabilities = {item.lower() for item in data["capabilities"]}
    drops = {item.lower() for item in data["dropCapabilities"]}
    if (capabilities | drops) - NETWORK_CAPABILITIES:
        raise ValueError("invalid server VM capability")
    host_origin = data["network"].get("kind") == "bind"
    if host_origin:
        # These fixtures share the VM network namespace and may only open sockets.
        capabilities -= NETWORK_CAPABILITIES
    elif data["role"] == "protocol-peer":
        capabilities |= NETWORK_CAPABILITIES
    else:
        capabilities.add("net_admin")
    bounded = sorted((BASE_CAPABILITIES | capabilities) - drops)
    argv += ["setpriv", "--bounding-set=-all," + ",".join("+" + cap for cap in bounded)]
    argv += [
        "env",
        *([f"BENCHMARK_ORIGIN_IPV4={data['ipv4']}"] if host_origin else []),
        "PYTHONPATH=/benchmark/src",
        "PYTHONDONTWRITEBYTECODE=1",
        "BENCHMARK_ISOLATED=1",
        "VOLE_INTEROP_ISOLATED=1",
        "BENCHMARK_INTEROP_WORK=/work",
        "BENCHMARK_WORK_DIR=/run/benchmark",
        "PATH=/work/rust/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "/bin/sh",
        "-ec",
        'cd /run/benchmark; exec "$@"',
        "sh",
        *args,
    ]
    os.execvp(argv[0], argv)


def keeper(state, token):
    data = get_state(state, token)
    if data is None:
        raise ValueError("missing server VM role owner")
    command("hostname", "benchmark")
    work, stage = Path(data["work"]), Path(data["stage"])
    for source, target in (
        (work, "/run/benchmark"),
        (work / data["workRelative"], "/work"),
        (stage / "fixtures", "/benchmark"),
        (stage / "fixtures", "/src/benchmark"),
        (stage / "cache", "/cache"),
        (state / "hosts", "/etc/hosts"),
    ):
        command("mount", "--bind", source, target)
        if target in {"/benchmark", "/src/benchmark"}:
            command("mount", "-o", "remount,bind,ro", target)
    if Path("/run/netns").is_dir():
        command("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/run/netns")
    group = read("/proc/self/cgroup").split("::", 1)[1]
    if not group.endswith("/" + data["unit"]):
        raise RuntimeError("server VM keeper escaped its systemd scope")
    command("mount", "--bind", "/sys/fs/cgroup" + group, "/sys/fs/cgroup")
    command("mount", "-o", "remount,bind,ro", "/sys/fs/cgroup")
    (state / "ready").touch(exist_ok=False)
    os.execl("/bin/sleep", "sleep", "infinity")


def physical_link(links, interface):
    physical = next((row for row in links if row["ifname"] == interface), None)
    if (
        physical is None
        or "UP" not in physical.get("flags", [])
        or physical.get("mtu") != 1500
    ):
        raise ValueError("server VM role interface must be up with MTU 1500")
    return physical


def live_links():
    return json.loads(command("ip", "-j", "addr", "show", capture=True).stdout)


def assigned_addresses(links):
    return {
        row["local"]
        for link in links
        for row in link.get("addr_info", [])
        if row.get("local")
    }


def require_topology_leases(links, topology):
    roles = ("management", "data")
    if topology.get("sharedInterface") is True:
        if topology["management"] != topology["data"]:
            raise ValueError("shared VM management and data must use one DHCP lease")
        roles = ("data",)
    for role in roles:
        expected = topology[role]
        name = expected["interface"]
        link = next((row for row in links if row["ifname"] == name), {})
        leases = [
            (row.get("local"), row.get("prefixlen"))
            for row in link.get("addr_info", ())
            if row.get("family") == "inet"
            and row.get("scope") == "global"
            and row.get("dynamic")
            and row.get("label", name) == name
            and not row.get("deprecated")
        ]
        if "UP" not in link.get("flags", ()) or leases != [
            (expected["ipv4"], expected["prefixlen"])
        ]:
            raise ValueError(f"VM {role} DHCP lease changed since discovery")


def alias_is_present(links, alias):
    return any(
        row.get("family") == "inet"
        and row.get("local") == alias["ipv4"]
        and row.get("prefixlen") == 32
        and row.get("label", alias["interface"]) == alias["label"]
        for link in links
        if link["ifname"] == alias["interface"] and link["ifindex"] == alias["ifindex"]
        for row in link.get("addr_info", ())
    )


def remove_alias(data):
    alias = data.get("ownedAlias")
    if not alias or (
        alias["label"] == alias["interface"] and not data.get("aliasAdded")
    ):
        return
    if alias_is_present(live_links(), alias):
        command(
            "ip",
            "-4",
            "address",
            "del",
            alias["ipv4"] + "/32",
            "dev",
            alias["interface"],
            "label",
            alias["label"],
        )


def install_alias(data, physical, token, save):
    interface, address = physical["ifname"], data["ipv4"]
    command("arping", "-D", "-q", "-c", "2", "-w", "3", "-I", interface, address)
    links = live_links()
    require_topology_leases(links, data["lanTopology"])
    if physical_link(links, interface)["ifindex"] != physical[
        "ifindex"
    ] or address in assigned_addresses(links):
        raise RuntimeError("VM data interface or reserved alias changed before binding")
    # An IPv4 alias label is limited to 15 characters including the NIC name.
    suffix = token[: max(0, 14 - len(interface))]
    label = f"{interface}:{suffix}" if suffix else interface
    alias = {
        "interface": interface,
        "ifindex": physical["ifindex"],
        "ipv4": address,
        "label": label,
    }
    save(ownedAlias=alias)
    command(
        "ip",
        "-4",
        "address",
        "add",
        address + "/32",
        "dev",
        interface,
        "label",
        label,
        "noprefixroute",
    )
    try:
        save(aliasAdded=True)
    except OSError:
        # The add succeeded, so rollback is safe even if the receipt write failed.
        remove_alias(data)
        raise


def require_bound_ipv4(links, interface, address):
    if not any(
        row.get("family") == "inet" and row.get("local") == address
        for row in physical_link(links, interface).get("addr_info", [])
    ):
        raise ValueError(f"VM interface {interface} does not own {address}")


def role_addresses(network, role, links, active, *, owned_alias=False):
    kind = network.get("kind", "ipvlan")
    assigned = assigned_addresses(links)
    if kind == "bind":
        origins = network["bind"]
        if role.endswith("-hit"):
            origins = origins[:1]
        elif role.endswith("-miss"):
            origins = origins[1:]
        occupied = {
            item["ipv4"]
            for item in active
            if owned_alias or item["network"].get("kind") == kind
        }
        if owned_alias:
            occupied |= assigned
        for origin in origins:
            interface, address = origin["interface"], origin["ipv4"]
            if owned_alias:
                physical_link(links, interface)
            else:
                require_bound_ipv4(links, interface, address)
            if address not in occupied:
                return interface, address + "/32", "", address
        raise RuntimeError("no reusable VM origin binding is available")

    interface = network["interface"]
    if kind == "forward":
        ingress = network["ingress4"]
        if owned_alias:
            if ingress in assigned:
                raise ValueError("reserved VM proxy alias is already assigned")
        else:
            require_bound_ipv4(links, interface, ingress)
        for name in network["interfaces"]:
            physical_link(links, name)
        private = ipaddress.IPv4Network(network["private4"])
        routes = json.loads(
            command("ip", "-j", "-4", "route", "show", capture=True).stdout
        )
        if any(
            private.overlaps(ipaddress.IPv4Network(route["dst"], strict=False))
            for route in routes
            if route["dst"] != "default"
        ):
            raise ValueError("VM proxy private subnet overlaps an existing route")
        if any(
            (owned_alias or item["network"].get("kind") == kind)
            and item["ipv4"] == ingress
            for item in active
        ):
            raise RuntimeError("VM proxy ingress is already in use")
        source = list(private.hosts())[1]
        return interface, f"{source}/{private.prefixlen}", "", ingress

    physical_link(links, interface)
    occupied = assigned
    for item in active:
        occupied.update((item.get("ipv4"), item.get("ipv6"), item.get("sourceIPv4")))
    for slot, cidr in enumerate(network["ipv4"]):
        ipv6_cidr = network["ipv6"][slot] if network["ipv6"] else ""
        address = str(ipaddress.IPv4Interface(cidr).ip)
        if address not in occupied and (
            not ipv6_cidr or str(ipaddress.IPv6Interface(ipv6_cidr).ip) not in occupied
        ):
            return interface, cidr, ipv6_cidr, address
    raise RuntimeError("no reserved server VM role address is available")


def start(state, token, data):
    if "serverMachine" in data and os.uname().machine != data["serverMachine"]:
        raise RuntimeError("server VM architecture changed since discovery")
    proof = kernel_proof()
    network = data["network"]
    kind = network.get("kind", "ipvlan")
    work, stage = Path(data["work"]), Path(data["stage"])
    if (
        stage != transfer_stage(token)
        or work != stage / "work"
        or not (work / data["workRelative"]).is_dir()
    ):
        raise ValueError("server VM mount source differs from the owned work directory")
    for destination in (
        "/run/benchmark",
        "/work",
        "/benchmark",
        "/src/benchmark",
        "/cache",
    ):
        path = Path(destination)
        path.mkdir(parents=True, exist_ok=True)
        if path.resolve() != path or not path.is_dir():
            raise RuntimeError(
                f"server VM requires a local mount point at {destination}"
            )
    links = live_links()
    active = [json.loads(read(record)) for record in BASE.glob("*/state.json")]
    bindings = data.get("originBindings", ())
    topology = data.get("lanTopology")
    if topology:
        require_topology_leases(links, topology)
    if bindings:
        if not topology:
            for origin in bindings:
                require_bound_ipv4(links, origin["interface"], origin["ipv4"])
        interfaces = {origin["interface"] for origin in bindings}
        for item in active:
            previous = item.get("originBindings", ())
            previous_interfaces = {origin["interface"] for origin in previous}
            previous_topology = item.get("lanTopology")
            if (
                (topology or previous_topology)
                and interfaces & previous_interfaces
                and (previous_topology != topology or previous != bindings)
            ):
                raise RuntimeError("VM LAN topology changed while a role is active")
            if previous_interfaces == interfaces and previous != bindings:
                raise RuntimeError("VM origin bindings changed while a role is active")
    interface, ipv4_cidr, ipv6_cidr, ingress = role_addresses(
        network, data["role"], links, active, owned_alias=topology is not None
    )
    unit = f"vole-bench-server-{token[:16]}.service"
    namespace, link = "vb-" + token[:16], "vb" + token[:12]
    state.mkdir(mode=0o700)
    (state / "owner").write_text(token)
    data.update(
        ipv4=ingress,
        sourceIPv4=str(ipaddress.IPv4Interface(ipv4_cidr).ip),
        ipv6=str(ipaddress.ip_interface(ipv6_cidr).ip) if ipv6_cidr else "",
        unit=unit,
        namespace=namespace,
        link=link,
    )

    def save(**progress):
        data.update(progress)
        pending = state / "state.next"
        pending.write_text(json.dumps(data))
        pending.replace(state / "state.json")

    save()
    if topology:
        install_alias(data, physical_link(links, interface), token, save)
    shutil.copyfile("/etc/hosts", state / "hosts")
    netns = []
    if kind != "bind":
        netns = ["nsenter", "--net=/run/netns/" + namespace, "--"]
        configure_namespace(
            network, kind, interface, namespace, link, ipv4_cidr, ipv6_cidr, save
        )
    command(
        "systemd-run",
        "--quiet",
        "--collect",
        "--unit=" + unit,
        "--property=Type=exec",
        "--property=CPUQuota=500%",
        "--property=MemoryMax=4G",
        "--property=TimeoutStopSec=8s",
        "--",
        *netns,
        "unshare",
        "--mount",
        "--uts",
        "--pid",
        "--fork",
        "--kill-child",
        "--mount-proc",
        "python3",
        "-B",
        stage / "runtime.py",
        "keeper",
        token,
    )
    save(unitStarted=True)
    deadline = time.monotonic() + 10
    while not (state / "ready").is_file() and time.monotonic() < deadline:
        time.sleep(0.05)
    pid = ready_pid(state, token)
    identity = json.loads(
        command(
            "nsenter",
            "-t",
            pid,
            "--mount",
            "--net",
            "--uts",
            "--pid",
            "--",
            "python3",
            "-B",
            stage / "runtime.py",
            "inspect",
            token,
            capture=True,
        ).stdout
    )
    return {
        "ipv4": data["ipv4"],
        "ipv6": data["ipv6"],
        "sourceIPv4": data["sourceIPv4"],
        "serverVM": identity,
        "interface": interface,
        "networkMode": kind,
        "mtu": 1500,
        "kernelPreflight": proof,
        "vcpus": os.cpu_count(),
        "roleCpuQuota": 5,
        "roleMemoryLimitBytes": 4 * 1024**3,
        **({"lanTopology": topology} if topology else {}),
    }


def configure_namespace(
    network, kind, interface, namespace, link, ipv4_cidr, ipv6_cidr, save
):
    command("ip", "netns", "add", namespace)
    save(namespaceCreated=True)
    if kind == "forward":
        host = "h" + link
        command(
            "ip",
            "link",
            "add",
            host,
            "type",
            "veth",
            "peer",
            "name",
            link,
            "netns",
            namespace,
        )
        save(forwardLink=host)
        private = ipaddress.IPv4Network(network["private4"])
        gateway = str(next(private.hosts()))
        command("ip", "addr", "add", f"{gateway}/{private.prefixlen}", "dev", host)
        command("ip", "link", "set", host, "up")
        network = network | {"gateway4": gateway}
    else:
        command(
            "ip",
            "link",
            "add",
            "link",
            interface,
            "name",
            link,
            "type",
            "ipvlan",
            "mode",
            "l2",
        )
        save(interfaceCreated=True)
        command("ip", "link", "set", link, "netns", namespace)
        save(interfaceCreated=False)
    net = ["ip", "-n", namespace]
    command(*net, "link", "set", "lo", "up")
    command(*net, "link", "set", link, "name", "eth0")
    command(*net, "link", "set", "eth0", "up")
    for family, cidr in ((4, ipv4_cidr), (6, ipv6_cidr)):
        if cidr:
            command(*net, f"-{family}", "addr", "add", cidr, "dev", "eth0")
            gateway = network.get(f"gateway{family}")
            if gateway:
                command(
                    *net,
                    f"-{family}",
                    "route",
                    "add",
                    "default",
                    "via",
                    gateway,
                    "dev",
                    "eth0",
                )
    command(
        "ip",
        "netns",
        "exec",
        namespace,
        "sysctl",
        "-q",
        "-w",
        "net.mptcp.enabled=1",
        "net.ipv4.tcp_congestion_control=bbr",
    )


def main():
    action, token, *args = sys.argv[1:]
    if os.geteuid() != 0 or not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("server VM management requires an owned root scope")
    os.umask(0o077)
    state = BASE / token
    if action in {"bootstrap", "import", "export", "ack-output"}:
        transfer(transfer_stage(token), action)
    elif action == "watch":
        if get_state(state, token) is None:
            raise RuntimeError("server VM control requires a running role")
        requested = json.loads(args[0])
        watch(transfer_stage(token) / "work", requested["pull"], requested["push"])
    elif action == "discard":
        if get_state(state, token) is not None:
            raise RuntimeError("server VM staging still has an active role")
        shutil.rmtree(transfer_stage(token))
    elif action == "inspect":
        print(json.dumps(inspect()))
    elif action == "keeper":
        keeper(state, token)
    elif action == "exec":
        seconds = int(args[0])
        enter(state, token, ["timeout", "--kill-after=5", str(seconds), *args[1:]])
    elif action in {"start", "stop", "publish", "select-work"}:
        BASE.mkdir(mode=0o700, exist_ok=True)
        with (BASE / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if action == "start":
                print(json.dumps(start(state, token, json.loads(args[0]))))
            elif action == "publish":
                publish(state, token, json.loads(args[0]))
            elif action == "select-work":
                select_work(state, token, args[0])
            else:
                stop(state, token)
    else:
        raise ValueError("invalid server VM operation")


if __name__ == "__main__":
    main()
