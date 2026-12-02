"""Own one catalogue peer for an isolated macOS Network Extension window."""

from __future__ import annotations

import ipaddress
from contextlib import contextmanager
from pathlib import Path

from . import mac_full_peer, mac_full_runtime
from .geodata import witnesses
from .port_budget import validate_case_ports, validate_profile_ports
from .pressure_catalog import catalogue
from .pressure_peer_health import file_identity

PEER_EXECUTABLES = {
    "custom": (),
    "mihomo": (),
    "xray": ("xray",),
    "v2ray": ("v2ray",),
    "caddy": ("caddy", "xray"),
    "tuic": ("tuic-server",),
    "hysteria2": ("hysteria2",),
    "mieru": ("mita",),
    "shadowsocks-rust": ("ssserver",),
    "v2ray-plugin": ("v2ray-plugin",),
}


def artifact_inventory(source):
    source = Path(source).resolve(strict=True)
    mac_full_peer.reject_historical_hop_artifacts(source)
    entries = sorted(source.iterdir())
    if not 1 <= len(entries) <= 128 or any(
        not path.is_file() or path.stat().st_size == 0 for path in entries
    ):
        raise ValueError("provide a bounded directory of frozen official peer files")
    return {path.name: file_identity(path)["sha256"] for path in entries}


def required_executables(profile, inventory):
    if profile.backend in ("masque", "wireguard"):
        raise ValueError(
            f"{profile.name}: {profile.backend} requires a VM peer adapter for "
            "an attested prebuilt server; the current builder needs a container image"
        )
    if profile.backend not in PEER_EXECUTABLES:
        raise ValueError(f"{profile.name}: unsupported macOS proxy peer backend")
    names = {"mihomo", *PEER_EXECUTABLES[profile.backend]}
    if (profile.case or {}).get("ech") and profile.backend == "custom":
        names.add("xray")
    if missing := names - inventory.keys():
        raise ValueError(
            f"{profile.name}: missing frozen official --peer-artifacts "
            + ", ".join(sorted(missing))
        )
    return {"/work/artifacts/" + name: inventory[name] for name in names}


def verify_frozen_peer(identity, expected):
    """Bind attested running process identities to frozen inputs."""
    processes = [
        row
        for row in identity["processes"]
        if row["executableProvenance"] == "host-frozen-peer-artifact"
    ]
    return any(
        row["executableSHA256"] == identity["serverArtifactSHA256"] for row in processes
    ) and all(
        expected.get(row["executablePath"]) == row["executableSHA256"]
        for row in processes
    )


def _scope(vm_config):
    direct, proxy = vm_config["direct"], vm_config["proxy"]
    if direct.get("kind") != "bind" or proxy.get("kind") != "forward":
        raise ValueError("macOS PROXY requires explicit VM bindings and forwarding")
    bindings = direct["bind"]
    addresses = tuple(mac_full_runtime.private_ipv4(row["ipv4"]) for row in bindings)
    ingress = mac_full_runtime.private_ipv4(proxy["ingress4"])
    private = ipaddress.IPv4Network(proxy["private4"])
    if (
        len(set(addresses)) != 2
        or ingress in addresses
        or private.prefixlen != 30
        or any(ipaddress.IPv4Address(addr) in private for addr in (*addresses, ingress))
    ):
        raise ValueError(
            "macOS PROXY ingress must be separate from both capture routes"
        )
    source = mac_full_runtime.private_ipv4(str(private.network_address + 2))
    return addresses, ingress, source


def peer_ipv4(vm_config):
    """Return the exact protected peer ingress from already resolved settings."""
    return _scope(vm_config)[1]


@contextmanager
def serving(
    root,
    profile,
    origins,
    *,
    vm_config,
    peer_artifacts,
    peer_artifact_inventory,
    peer_executables,
    assets,
    core_files_root,
    record,
    container_image=None,
):
    """Start an exact catalogue peer and bind client and origin identities."""
    candidates = validate_profile_ports(profile)
    if profile != catalogue().get(profile.name) or profile.backend == "direct":
        raise ValueError("macOS PROXY requires an exact catalogue proxy profile")
    if container_image is None:
        addresses, ingress, source = _scope(vm_config)
        if tuple(origin.ipv4 for origin in origins) != addresses:
            raise ValueError(
                "the running origin pair differs from the frozen VM bindings"
            )
    else:
        if vm_config is not None:
            raise ValueError("macOS PROXY requires exactly one server backend")
        addresses = tuple(
            mac_full_runtime.private_ipv4(origin.ipv4) for origin in origins
        )
        if (
            len(addresses) != 2
            or len(set(addresses)) != 2
            or any(origin.record.get("network_mode") != "nat" for origin in origins)
        ):
            raise ValueError("macOS PROXY requires two distinct NAT container origins")
    root = Path(root)
    samples = witnesses(assets, positive="www.qq.com")
    mac_full_runtime.stage_peer_artifacts(
        peer_artifacts,
        root / "artifacts",
        expected_inventory=peer_artifact_inventory,
        selected_names={Path(path).name for path in peer_executables},
    )
    expected_executables = peer_executables
    if container_image is not None:
        # The container's /work is a symlink. Attestation reads canonical paths.
        expected_executables = {
            "/run/benchmark/pressure-peers" + path.removeprefix("/work"): digest
            for path, digest in peer_executables.items()
        }
    with mac_full_peer.serving(
        root,
        container_image,
        samples,
        origins,
        profile,
        core_files_root=core_files_root,
        record=record,
        apple_container=container_image is not None,
    ) as selected:
        if not verify_frozen_peer(selected["identityExpected"], expected_executables):
            raise ValueError(
                f"{profile.name}: live peer differs from frozen executable inputs"
            )
        node, env = selected["node"], selected["environment"]
        if container_image is None:
            publication = env.get("publishedPorts", {})
            if (
                selected["endpoint"] != ingress
                or selected["source"] != source
                or env.get("ipv4") != ingress
                or env.get("sourceIPv4") != source
                or env.get("networkMode") != "forward"
            ):
                raise ValueError(
                    "the launched VM proxy differs from its frozen addresses"
                )
        else:
            guest = selected["guest"]
            ingress = source = mac_full_runtime.private_ipv4(guest.ipv4)
            publication = env.get("containerPeerPorts", {})
            if (
                ingress in addresses
                or selected["endpoint"] != ingress
                or selected["source"] != source
                or env.get("network_mode") != "nat"
                or env.get("published_ports")
                or env.get("published_ports_observed")
                or any(origin.network != guest.network for origin in origins)
            ):
                raise ValueError("the container proxy escaped its owned NAT network")
        peer_ports = sorted(
            set(publication.get("tcp", ())) | set(publication.get("udp", ()))
        )
        if set(publication) != {"tcp", "udp"} or peer_ports != list(candidates):
            raise ValueError("the launched proxy differs from its frozen ports")
        if (
            node.get("server") != ingress
            or type(node.get("port")) is not int
            or node["port"] not in peer_ports
            or not set(validate_case_ports(node)) <= set(peer_ports)
        ):
            raise ValueError("the staged node differs from the launched proxy")
        if record["stagedClientTLS"]:
            raise ValueError("the current macOS test host requires inline client TLS")
        record.update(peerIngressIPv4=ingress, peerSourceIPv4=source)
        yield {
            **selected,
            "peerIPv4": ingress,
            "peerPorts": peer_ports,
            "originSources": dict.fromkeys(("hit", "miss"), source),
        }
