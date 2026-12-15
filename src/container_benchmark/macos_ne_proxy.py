"""Own one catalogue peer for an isolated macOS Network Extension window."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

from . import mac_full_inputs, mac_full_peer, mac_full_runtime
from .geodata import witnesses
from .port_budget import validate_case_ports, validate_profile_ports
from .prebuilt_peer import EXECUTABLES as NATIVE_EXECUTABLES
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
    native = NATIVE_EXECUTABLES.get(profile.backend)
    if native is not None:
        names = {"mihomo", native, native + "-build.json"}
    else:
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


def _require_node_endpoints(profile, node, ingress, source, publication, peer_ports):
    node_ports = validate_case_ports(node)
    roles = mac_full_inputs._realm_endpoint_roles(
        profile, node, node_ports, dict.fromkeys(("hit", "miss"), source), ingress
    )
    if roles is not None:
        if (
            roles["businessListener"]["port"] not in publication["udp"]
            or roles["control"]["port"] not in publication["tcp"]
            or roles["stun"][0]["port"] not in publication["udp"]
        ):
            raise ValueError("Realm lacks its owned business, control or STUN listener")
        return roles
    if (
        node.get("server") != ingress
        or type(node.get("port")) is not int
        or node["port"] not in peer_ports
        or not set(node_ports) <= set(peer_ports)
    ):
        raise ValueError("the staged node differs from the launched proxy")
    roles = mac_full_inputs._masque_dns_endpoint_roles(profile, node, source)
    if roles is not None:
        dns = roles["dns"]
        transport = "tcp" if profile.case.get("network") == "h2" else "udp"
        if (
            node["port"] not in publication[transport]
            or dns["port"] not in publication[dns["scheme"]]
        ):
            raise ValueError("MASQUE lacks its owned node DNS listener")
    return roles


@contextmanager
def serving(
    root,
    profile,
    origins,
    *,
    container_image,
    peer_artifacts,
    peer_artifact_inventory,
    peer_executables,
    assets,
    core_files_root,
    record,
    kernel_manifest=None,
):
    """Start an exact catalogue peer and bind client and origin identities."""
    candidates = validate_profile_ports(profile)
    if profile != catalogue().get(profile.name) or profile.backend == "direct":
        raise ValueError("macOS PROXY requires an exact catalogue proxy profile")
    addresses = tuple(mac_full_runtime.private_ipv4(origin.ipv4) for origin in origins)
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
        apple_container=True,
        **({"kernel_manifest": kernel_manifest} if kernel_manifest else {}),
    ) as selected:
        if not verify_frozen_peer(selected["identityExpected"], expected_executables):
            raise ValueError(
                f"{profile.name}: live peer differs from frozen executable inputs"
            )
        node, env = selected["node"], selected["environment"]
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
        roles = _require_node_endpoints(
            profile, node, ingress, source, publication, peer_ports
        )
        if roles is not None:
            record["endpointRoles"] = roles
        if record["stagedClientTLS"]:
            raise ValueError("the current macOS test host requires inline client TLS")
        record.update(peerIngressIPv4=ingress, peerSourceIPv4=source)
        yield {
            **selected,
            "peerIPv4": ingress,
            "peerPorts": peer_ports,
            "originSources": dict.fromkeys(("hit", "miss"), source),
        }
