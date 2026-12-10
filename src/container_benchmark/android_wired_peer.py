"""Publish an owned catalogue peer on the Android test LAN and retain origin sources."""

import json
import re
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path

from . import mac_full_inputs, mac_full_peer, mac_full_runtime, macos_ne_proxy
from .android_realm_publication import AndroidRealmPublication
from .android_udp_publication import peer_udp_carrier
from .geodata import witnesses
from .linux_builder import published_ports
from .port_budget import masque_dns_port, realm_fixed_ports, validate_profile_ports


def _business_services(ports, destinations):
    if type(destinations) is not int or not 1 <= destinations <= 64:
        raise ValueError("Android origins require a bounded UDP range")
    validated = mac_full_inputs._branch_ports(
        ports, (), mac_full_inputs.CONTROLLER_PORT
    )
    for branch, p in validated.items():
        yield (
            branch,
            "tcp",
            ",".join(str(p[key]) for key in ("plain", "tlsH1", "tlsH2")),
        )
        base = p["udpBase"]
        yield branch, "udp", f"{base}-{base + destinations - 1}"


def origin_nat_rules(
    lan, addresses, ports, destinations, *, tunnel=None, restrict_lan=False
):
    """Map the phone's business ports to the corresponding private origin."""
    lan = mac_full_runtime.private_ipv4(lan)
    if set(addresses) != {"hit", "miss"} or len({lan, *addresses.values()}) != 3:
        raise ValueError("two distinct owned origins are required")
    if tunnel is not None:
        name, source = tunnel
        if (
            not re.fullmatch(r"mq[1-9][0-9]{0,8}|wgpressure", name)
            or source != "192.0.2.2"
        ):
            raise ValueError("unexpected owned IP tunnel interface or client")
    services = tuple(_business_services(ports, destinations))
    rules = ["table ip android_origins {"]
    chains = [("output", "")]
    if tunnel is not None:
        chains.append(("prerouting", f' iifname "{name}" ip saddr {source}'))
        # The phone registers the return tuples before the 30-second preparation
        # interval. A downstream-only origin cannot recreate an expired DNAT.
        rules.extend(
            [
                " ct timeout business_udp {",
                "  protocol udp;",
                "  l3proto ip;",
                "  policy = { unreplied : 120, replied : 120 };",
                " }",
                " chain registration {",
                "  type filter hook prerouting priority mangle; policy accept;",
            ]
        )
        for _, protocol, service in services:
            if protocol == "udp":
                rules.append(
                    f'  iifname "{name}" ip saddr {source} ip daddr {lan}'
                    f' udp dport {service} ct timeout set "business_udp"'
                )
        rules.append(" }")
    for chain, match in chains:
        rules.extend(
            [
                f" chain {chain} {{",
                f"  type nat hook {chain} priority dstnat; policy accept;",
            ]
        )
        for branch, protocol, service in services:
            address = mac_full_runtime.private_ipv4(addresses[branch])
            if protocol == "tcp":
                service = "{ " + service.replace(",", ", ") + " }"
            rules.append(
                f" {match} ip daddr {lan} {protocol} dport {service}"
                f" counter dnat to {address}"
            )
        if restrict_lan:
            rules.append(f" {match} ip daddr {lan} counter drop")
        rules.append(" }")
    return "\n".join([*rules, "}", ""])


def _published_node(profile, node, source, lan, ingress):
    case = profile.case or {}
    if not (
        case.get("realm") or (profile.backend == "masque" and case.get("node_dns"))
    ):
        if node.get("server") != source:
            raise ValueError("the selected peer differs from its guest address")
        return node | {"server": lan}
    candidates = validate_profile_ports(profile)
    roles = macos_ne_proxy._require_node_endpoints(
        profile, node, source, source, ingress, candidates
    )
    if roles is not None and "inactiveFallback" in roles:
        control, stun = realm_fixed_ports(profile.case)
        options = node["realm-opts"] | {
            "server-url": f"https://{lan}:{control}",
            "stun-servers": [f"{lan}:{stun}"],
        }
        mapped = node | {"realm-opts": options}
    else:
        mapped = node | {"server": lan}
    macos_ne_proxy._require_node_endpoints(
        profile, mapped, lan, source, ingress, candidates
    )
    return mapped


def _tunnel_identity(profile, peer):
    if profile.backend == "wireguard":
        from .wireguard_peer import CLIENT_IP, DEVICE

        return DEVICE, CLIENT_IP
    if profile.backend == "masque" and profile.case.get("connect_ip"):
        from .interop.masque_interop import CLIENT_IP

        (pid,) = (
            row["pid"]
            for row in peer["identityReadiness"]["processes"]
            if Path(row["executablePath"]).name == "masque"
        )
        if type(pid) is not int or pid <= 1:
            raise ValueError("invalid verified MASQUE server process")
        return f"mq{pid}", CLIENT_IP
    return None


def _configure_socks_relay(guest, root, lan, port, addresses):
    # Mihomo advertises the accepted TCP socket's local address in UDP ASSOCIATE.
    # Make that socket see the published LAN address inside this peer namespace.
    peer_ip = mac_full_runtime.private_ipv4(guest.ipv4)
    origins = ", ".join(mac_full_runtime.private_ipv4(a) for a in addresses.values())
    guest.execute(
        ["ip", "-4", "address", "add", f"{lan}/32", "scope", "host", "dev", "lo"],
        root / "android-socks-loopback.log",
    )
    path = root / "android-socks-relay.nft"
    path.write_text(
        "table ip android_socks_relay {\n"
        " chain control {\n"
        "  type nat hook prerouting priority dstnat; policy accept;\n"
        f"  ip daddr {peer_ip} tcp dport {port} counter dnat to {lan}\n"
        " }\n"
        " chain origin_source {\n"
        "  type nat hook postrouting priority srcnat; policy accept;\n"
        f"  ip saddr {lan} ip daddr {{ {origins} }} ct status dnat "
        f"counter snat to {peer_ip}\n"
        " }\n}\n"
    )
    guest.execute(
        ["nft", "-f", "/run/benchmark/" + path.name],
        root / "android-socks-relay-install.log",
    )


@contextmanager
def serving(
    root,
    image,
    assets,
    origins,
    profile,
    *,
    lan,
    ports,
    ingress,
    artifact_dir,
    kernel_manifest,
    record,
    udp_publication=None,
):
    """The native manager publishes only the selected server's attested listeners."""
    lan = mac_full_runtime.private_ipv4(lan)
    candidates = set(validate_profile_ports(profile))
    case = profile.case or {}
    realm = case.get("realm") and case.get("pressure_extension") == "quic"
    if realm:
        control, stun = realm_fixed_ports(case)
        ingress = {"tcp": [control], "udp": sorted((stun, case["port"]))}
    elif profile.backend == "masque" and case.get("node_dns"):
        dns = masque_dns_port(case)
        carrier = "tcp" if case.get("network") == "h2" else "udp"
        ingress = {
            scheme: sorted({dns} | ({case["port"]} if scheme == carrier else set()))
            for scheme in ("tcp", "udp")
        }
    if (
        profile.name == "direct"
        or set(origins) != {"hit", "miss"}
        or set(ingress) != {"tcp", "udp"}
        or set(ingress["tcp"]) | set(ingress["udp"]) != candidates
    ):
        raise ValueError("peer publication must match the exact catalogue ports")
    public = published_ports(
        f"{lan}:{p}:{p}/{scheme}" for scheme in ("tcp", "udp") for p in ingress[scheme]
    )
    realm_front = isinstance(udp_publication, AndroidRealmPublication)
    carrier_port = peer_udp_carrier(profile, ingress)
    if udp_publication is None:
        native_ports = public
    elif udp_publication.lan != lan:
        raise ValueError("UDP frontend belongs to a different Android LAN")
    elif realm_front and realm:
        native_ports = tuple(p for p in public if p.endswith("/tcp"))
    elif not realm_front and carrier_port is not None:
        endpoint = f"{lan}:{carrier_port}:{carrier_port}/udp"
        native_ports = tuple(p for p in public if p != endpoint)
    else:
        raise ValueError("owned UDP publisher differs from the declared peer topology")
    guests = [origins[key].guest for key in ("hit", "miss")]
    addresses = {k: v.guest.ipv4 for k, v in origins.items()}
    inventory = macos_ne_proxy.artifact_inventory(artifact_dir)
    executables = macos_ne_proxy.required_executables(
        profile, inventory, apple_container=True
    )
    root = Path(root)
    mac_full_runtime.stage_peer_artifacts(
        artifact_dir,
        root / "artifacts",
        expected_inventory=inventory,
        selected_names={Path(p).name for p in executables},
    )
    expected = {
        "/run/benchmark/pressure-peers" + path.removeprefix("/work"): value
        for path, value in executables.items()
    }
    if profile.backend in ("xray", "caddy"):
        # Xray evaluates the logical destination before the guest's output DNAT.
        services = [
            (lan, protocol, service)
            for _, protocol, service in _business_services(
                ports, profile.udp_destinations
            )
        ]
        profile = replace(
            profile,
            case={**(profile.case or {}), "published_origin_services": services},
        )
    if realm or profile.backend in ("tuic", "masque"):
        profile = replace(
            profile,
            case=case | {"android_published_ipv4": lan, "android_origin_ports": ports},
        )
    with (
        mac_full_peer.serving(
            root,
            image,
            witnesses(assets, positive="www.qq.com"),
            guests,
            profile,
            core_files_root=root / "peer-client",
            record=record,
            apple_container=True,
            kernel_manifest=kernel_manifest,
            publish_ports=native_ports,
        ) as peer,
        ExitStack() as frontends,
    ):
        guest = peer["guest"]
        source = mac_full_runtime.private_ipv4(guest.ipv4)
        observations = guest.record.get("published_ports_observed", [])
        live = published_ports(
            f"{r['hostAddress']}:{r['hostPort']}:{r['containerPort']}/{r['proto']}"
            for r in observations
            if r.get("count") == 1
        )
        if (
            len(live) != len(observations)
            or set(live) != set(native_ports)
            or guest.record.get("network_mode") != "nat"
            or any(g.network != guest.network for g in guests)
            or source in {lan, *addresses.values()}
            or peer["source"] != source
            or peer["endpoint"] != source
            or peer["environment"].get("containerPeerPorts") != ingress
            or not macos_ne_proxy.verify_frozen_peer(peer["identityExpected"], expected)
        ):
            raise ValueError(
                "observed guest identity or listeners differ from the frozen peer"
            )
        if realm_front:
            ready = frontends.enter_context(
                udp_publication.publish_realm(
                    guest, case["port"], realm_fixed_ports(case)[1]
                )
            )
            live = published_ports(
                [*live, *(f"{lan}:{p}:{p}/udp" for p in ingress["udp"])]
            )
            record["udpPublisher"] = {
                "kind": "owned-realm-shared-udp",
                "bound": ready["front"],
                "target": ready["backend"],
                "owner": ready["run"],
            }
        elif udp_publication is not None:
            port = carrier_port
            ready = frontends.enter_context(
                udp_publication.publish("peer", guest, port)
            )
            live = published_ports([*live, f"{lan}:{port}:{port}/udp"])
            record["udpPublisher"] = {
                "kind": "owned-mac-udp",
                "bound": ready["front"],
                "target": ready["backend"],
                "owner": ready["run"],
            }
        node = _published_node(profile, peer["node"], source, lan, ingress)
        tunnel = _tunnel_identity(profile, peer)
        config_path = root / "android-origin-nat.nft"
        config_path.write_text(
            origin_nat_rules(
                lan,
                addresses,
                ports,
                profile.udp_destinations,
                tunnel=tunnel,
                restrict_lan=profile.backend in ("masque", "wireguard", "tuic"),
            )
        )
        guest.execute(
            ["nft", "-f", "/run/benchmark/" + config_path.name],
            root / "android-origin-nat-install.log",
        )
        if node["type"] == "socks5" and node.get("udp"):
            port = node["port"]
            if port not in ingress["tcp"] or port not in ingress["udp"]:
                raise ValueError("publish the SOCKS5 relay port for both TCP and UDP")
            _configure_socks_relay(guest, root, lan, port, addresses)
            record["socksUDPRelay"] = {"published": lan, "port": port, "egress": source}
        record.update(
            physicalIngress=lan, privateEgress=source, publishedListeners=list(live)
        )
        try:
            yield peer | {
                "node": node,
                "originSources": dict.fromkeys(addresses, source),
            }
        finally:
            observed = root / "android-origin-nat-observed.json"
            guest.execute(
                ["nft", "-j", "list", "table", "ip", "android_origins"], observed
            )
            if tunnel is not None:
                entries = json.loads(observed.read_bytes())["nftables"]
                (timeout,) = (
                    item
                    for entry in entries
                    if (item := entry.get("ct timeout", {})).get("name")
                    == "business_udp"
                )
                record["originUDPRegistration"] = {
                    "tunnel": tunnel[0],
                    "client": tunnel[1],
                    "protocol": timeout["protocol"],
                    "policy": timeout["policy"],
                }
