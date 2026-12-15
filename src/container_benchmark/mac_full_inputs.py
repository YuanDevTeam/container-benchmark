"""Prepare private inputs for the shared HTTP/HTTPS/UDP workload.

Preparation opens no listener and starts no workload. Runtime owners still have
to prove DNS reverse hints, routing, processing, origin receipts and cleanup.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import uuid
from copy import deepcopy
from pathlib import Path, PurePosixPath

from . import linux_lan
from .bench_tls import _read_private, stage_tls
from .geodata import contains_ip, selection_statistics, witnesses
from .inputs import save, sha256, source_identity
from .mac_driver import _private_text, _root, _save_private
from .mac_full_plan import (
    ANDROID_PACKET_PATH,
    HTTP_FAMILIES,
    LINUX_PACKET_PATH,
    LINUX_PATHS,
    OPENWRT_PACKET_PATH,
    PACKET_PATH,
    WINDOWS_PACKET_PATH,
    digest,
    manifest_for_profile,
)
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .port_budget import (
    masque_dns_port,
    realm_fixed_ports,
    validate_case_ports,
    validate_profiles_ports,
)

BRANCHES = ("hit", "miss")
DEFAULT_PORTS = {
    "control": 28200,
    "plain": 28201,
    "tlsH1": 28202,
    "tlsH2": 28203,
    "udpBase": 28300,
    "dns": 24004,
}
WINDOWS_UDP_SOURCE_BASE = 37000
NODE_DNS_NAMES = ("hit.masque-witness.invalid", "miss.masque-witness.invalid")
CONTROLLER_PORT = 29090
GUEST_ROOT = "/run/benchmark/inputs"
SCOPE = "macOS packet tunnel Network Extension with Apple Container endpoints"
NATIVE_HOP_ACK_PROFILES = frozenset(
    {"hysteria2-native-hop", "hysteria2-native-hop-salamander"}
)


def _private_ipv4(value):
    if not isinstance(value, str):
        raise ValueError("owned endpoints require explicit RFC1918 IPv4")
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not any(
        address in ipaddress.ip_network(block)
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("owned endpoints require explicit RFC1918 IPv4")
    return value


def _branch_addresses(value):
    if isinstance(value, dict):
        if set(value) != set(BRANCHES):
            raise ValueError("branch endpoints require exactly hit and miss")
        return {branch: _private_ipv4(value[branch]) for branch in BRANCHES}
    return dict.fromkeys(BRANCHES, _private_ipv4(value))


def _realm_endpoint_roles(
    profile, node, feature_ports, expected_sources, proxy_endpoint_ipv4
):
    """Verify this owned Realm factory's fixed dependencies, never punch ports.

    Its primary server:port is deliberately unreachable. The independent
    control URL selects the active endpoint; changing the unused placeholder
    would change the no-fallback witness rather than repair its interpretation.
    """
    case = profile.case or {}
    selected = profile.name == "hysteria2-realm-https-h1"
    if not selected:
        if "realm-opts" in node:
            raise ValueError("Realm node differs from the pre-resource preflight")
        return None
    if (
        profile.backend != "mihomo"
        or case.get("protocol") != "hysteria2"
        or case.get("pressure_extension") != "quic"
        or case.get("realm") != "h1"
        or case.get("id") != profile.name
        or node.get("type") != "hysteria2"
        or node.get("server") != "203.0.113.250"
        or type(node.get("port")) is not int
        or node["port"] != 1
        or feature_ports
        or validate_case_ports(case)
    ):
        raise ValueError("Realm node differs from the pre-resource preflight")
    options = node.get("realm-opts")
    if not isinstance(options, dict) or options.get("enable") is not True:
        raise ValueError("Realm node requires its selected active control options")
    control, stun = realm_fixed_ports(case)
    peer = _private_ipv4(proxy_endpoint_ipv4 or expected_sources["hit"])
    if (
        expected_sources["miss"] != expected_sources["hit"]
        or options.get("realm-id") != case["id"]
        or options.get("server-url") != f"https://{peer}:{control}"
        or options.get("stun-servers") != [f"{peer}:{stun}"]
    ):
        raise ValueError("Realm fixed dependencies differ from the owned peer")
    return {
        "kind": "owned-hysteria2-realm-fixed-dependencies-v1",
        "inactiveFallback": {"server": "203.0.113.250", "port": 1},
        # Ephemeral guest addresses belong to the hashed execution inputs.
        # Semantic scope identities retain their verified role and fixed port.
        "businessListener": {"owner": "owned-peer", "port": case["port"]},
        "control": {"scheme": "https", "owner": "owned-peer", "port": control},
        "stun": [{"owner": "owned-peer", "port": stun}],
        "fixedCandidateCoverage": "declared-listener-control-and-stun",
        "negotiatedBusinessEndpoints": "REQUIRES_RUNTIME_PROOF",
    }


def _masque_dns_endpoint_roles(profile, node, source):
    """Bind the selected node's one optional in-tunnel resolver."""
    if profile.backend != "masque":
        return None
    case = profile.case or {}
    if not case.get("node_dns"):
        if "dns" in node or "remote-dns-resolve" in node:
            raise ValueError("MASQUE node does not declare an owned resolver")
        return None
    port = masque_dns_port(case)
    address = f"{_private_ipv4(source)}:{port}"
    scheme = "udp" if case.get("connect_ip") else "tcp"
    endpoint = address if scheme == "udp" else "tcp://" + address
    if (
        node.get("type") != "masque"
        or node.get("port") != case["port"]
        or node.get("remote-dns-resolve") is not True
        or node.get("dns") != [endpoint]
    ):
        raise ValueError("MASQUE DNS differs from the owned peer resolver")
    return {
        "kind": "owned-masque-node-dns-v1",
        "dns": {"scheme": scheme, "owner": "owned-peer", "port": port},
    }


def _ports(value, candidate_ports=()):
    if value is not None and (
        not isinstance(value, dict) or set(value) - set(DEFAULT_PORTS)
    ):
        raise ValueError("origin ports contain unknown fields")
    result = DEFAULT_PORTS | (value or {})
    if any(
        type(port) is not int or not 1024 <= port <= 65535 for port in result.values()
    ):
        raise ValueError("origin ports must be nonprivileged integers")
    if result["udpBase"] > 65535 - 63:
        raise ValueError("UDP base must leave room for all 64 business destinations")
    # Business destination ports are workload resources, outside the proxy's
    # independent 50-candidate limit. Reserve all 64 before any staging.
    udp = set(range(result["udpBase"], result["udpBase"] + 64))
    auxiliary = [port for key, port in result.items() if key != "udpBase"]
    if len(set(auxiliary)) != len(auxiliary) or CONTROLLER_PORT in auxiliary:
        raise ValueError("origin and Controller ports must be distinct")
    if udp.intersection([*auxiliary, CONTROLLER_PORT]):
        raise ValueError("business UDP ports collide with an owned auxiliary endpoint")
    if set(candidate_ports).intersection([*auxiliary, *udp, CONTROLLER_PORT]):
        raise ValueError(
            "proxy candidate ports collide with an owned workload endpoint"
        )
    return result


def _branch_ports(value, candidate_ports, controller_port):
    """Reserve disjoint listeners for two origins published on one IPv4."""
    if not isinstance(value, dict) or set(value) != set(BRANCHES):
        raise ValueError("independent origin ports require exactly hit and miss")
    required = set(DEFAULT_PORTS) - {"dns"}
    if any(not isinstance(row, dict) or required - set(row) for row in value.values()):
        raise ValueError("each branch needs explicit control, HTTP, TLS and UDP ports")
    ports = {branch: _ports(value[branch], candidate_ports) for branch in BRANCHES}
    reserved = {controller_port, DEFAULT_PORTS["dns"]}
    for row in ports.values():
        if row["dns"] != DEFAULT_PORTS["dns"]:
            raise ValueError("the shared CN DNS listener must retain its declared port")
        listeners = {row[key] for key in required - {"udpBase"}} | set(
            range(row["udpBase"], row["udpBase"] + 64)
        )
        if listeners & reserved:
            raise ValueError(
                "independent origin listeners collide with another owned port"
            )
        reserved.update(listeners)
    return ports


def _port_match(network, ipv4, ports, *, geosite=False):
    clauses = [
        f"(NETWORK,{network})",
        f"(IP-CIDR,{ipv4}/32,no-resolve)",
        f"(DST-PORT,{ports})",
    ]
    reported = [f"(Network,{network})", f"(IPCIDR,{ipv4}/32)", f"(DstPort,{ports})"]
    if geosite:
        clauses.append("(GEOSITE,cn)")
        reported.append("(GeoSite,cn)")
    return "AND,(" + ",".join(clauses) + ")", {
        "rule": "AND",
        "rulePayload": "(" + ",".join(reported) + ")",
    }


def _port_routing(ipv4, branch_ports, workload):
    rules = []
    witnesses = {"http": {}, "udp": {}}
    udp_destinations = workload["udpDestinationsPerAssociation"]
    for branch, group in zip(BRANCHES, ("CN", "OTHER"), strict=True):
        ports = branch_ports[branch]
        tcp_ports = "/".join(str(ports[key]) for key in ("plain", "tlsH1", "tlsH2"))
        rule, witnesses["http"][branch] = _port_match(
            "tcp", ipv4, tcp_ports, geosite=branch == "hit"
        )
        rules.append(f"{rule},{group}")
        if branch == "hit":
            # Refuse CN TCP endpoints if GeoSite did not match this session.
            reject, _ = _port_match("tcp", ipv4, tcp_ports)
            rules.append(f"{reject},REJECT")
        if udp_destinations:
            start = ports["udpBase"]
            udp_ports = (
                f"{start}-{start + udp_destinations - 1}"
                if udp_destinations > 1
                else str(start)
            )
            rule, witnesses["udp"][branch] = _port_match("udp", ipv4, udp_ports)
            rules.append(f"{rule},{group}")
    return [*rules, "GEOIP,cn,REJECT", "MATCH,REJECT"], witnesses


def full_flows(public_manifest):
    """Expand the exact family/cell plan without creating per-flow scripts."""
    result = []
    workload = public_manifest["workload"]
    for family in workload["families"]:
        family_id = family["family"]
        for cell in family["cells"]:
            for _ in range(cell["flows"]):
                result.append(
                    {
                        "flow": len(result),
                        "family": family_id,
                        "cnBranch": cell["cnBranch"],
                        "direction": cell["direction"],
                        "targetIndex": None
                        if family_id == "udp"
                        else (
                            HTTP_FAMILIES.index(family_id) * 2
                            + BRANCHES.index(cell["cnBranch"])
                        ),
                        "associationDestinations": (
                            workload["udpDestinationsPerAssociation"]
                            if family_id == "udp"
                            else 1
                        ),
                    }
                )
    if len(result) != 64:
        raise ValueError("full workload must declare exactly 64 flows")
    return result


def http_policy(mode, targets, flows):
    """Two original-URL-selected body phases, using the existing native API.

    POST upload bodies are processed on request; GET download bodies on response.
    Empty GET requests and JSON upload ACKs never enter these body selectors.
    No Core body, workspace, script, worker or queue budget is overridden.
    """
    if mode not in ("js", "mixed"):
        raise ValueError("full processing requires js or mixed")
    origins = []
    for target in targets:
        scheme = "http" if target["family"] == "http-plain" else "https"
        origins.append(f"{scheme}://{target['host']}:{target['port']}")
    prefix = (
        "^(?:"
        + "|".join(map(re.escape, origins))
        # The origin ledger validates the exact per-window nonce. Matching its
        # shape here keeps the plugin bytes identical across platform runs.
        + ")/v1/data/w[0-9a-f]{32}/"
    )
    rules = []
    for phase, direction, native_header, js_header in (
        ("request", "up", "X-Benchmark-Request-Native", "X-Benchmark-Request-JS"),
        ("response", "down", "X-Benchmark-Native", "X-Benchmark-JS"),
    ):
        identifiers = [
            str(row["flow"])
            for row in flows
            if row["family"] != "udp" and row["direction"] == direction
        ]
        selector = prefix + "(?:" + "|".join(identifiers) + ")/[0-9]+(?:\\?.*)?$"
        guard = ""
        if mode == "mixed":
            guard = (
                "let found = false; "
                f"for (let i = 0; i < input.{phase}.headers.length; i++) {{ "
                f"if (input.{phase}.headers[i].name === "
                + json.dumps(native_header.lower())
                + f' && input.{phase}.headers[i].value === "native-v1") '
                + "{ found = true; } } "
                'if (!found) { return {type: "abort"}; } '
            )
        original = "b" if mode == "mixed" else "a"
        witness = "native-v1>js-v1" if mode == "mixed" else "js-v1"
        source = (
            "function rewrite(input) { "
            + guard
            + 'if (!input.body || input.body.kind !== "text" || '
            + 'typeof input.body.data !== "string" || '
            + "input.body.data.length !== 65536) "
            + '{ return {type: "abort"}; } let data = input.body.data; '
            + f'data = data.replaceAll({json.dumps(original)}, "c"); '
            + 'return {type: "modify", headers: [{op: "set", name: '
            + json.dumps(js_header)
            + ", values: ["
            + json.dumps(witness)
            + ']}], body: {kind: "text", data: data}}; }'
        )
        actions = {"js": {"body": "text", "source": source}}
        if mode == "mixed":
            actions["headers"] = [{"set": {native_header: "native-v1"}}]
            actions["body"] = [{"replace": {"search": "a", "replacement": "b"}}]
        rules.append(
            {
                "id": "owned-full-" + phase + "-transform",
                "match": {"url-regex": selector},
                phase: actions,
            }
        )
    return {
        "name": "Vole Full Pressure",
        "targets": [{"origins": origins, "rules": rules}],
    }


def prepare(
    root,
    source,
    profile,
    mode,
    *,
    assets,
    revision,
    origin_ipv4,
    expected_origin_source_ipv4,
    proxy_node=None,
    proxy_endpoint_ipv4=None,
    dns_upstream,
    dns_socket_priority=None,
    controller_port=CONTROLLER_PORT,
    ports=None,
    origin_ports_by_branch=None,
    guest_root=GUEST_ROOT,
    preflight_only=False,
    group_id=1,
    execution_round=None,
    native_hop_ack_witness=False,
    windows_masque_node_dns=False,
    android_masque_node_dns=False,
    packet_path=PACKET_PATH,
    linux_dns_source_ipv4=None,
    reference_pressure_receipt=None,
    windows_dns_source_ipv4=None,
    android_origin_bind_ipv4=None,
    android_dns_source_ipv4=None,
    weak_network=False,
):
    """Freeze one fresh full window; resource execution belongs to its caller."""
    # The complete profile budget is checked before even validating a destination
    # directory, and necessarily before mkdir, TLS staging or copying inputs.
    profile_ports = validate_profiles_ports([profile])[profile.name]
    if type(preflight_only) is not bool:
        raise ValueError("preflight_only must be an explicit boolean")
    if type(native_hop_ack_witness) is not bool or (
        native_hop_ack_witness
        and (
            preflight_only
            or packet_path
            not in (
                PACKET_PATH,
                WINDOWS_PACKET_PATH,
                ANDROID_PACKET_PATH,
                OPENWRT_PACKET_PATH,
            )
            or profile.backend != "hysteria2"
            or profile.name not in NATIVE_HOP_ACK_PROFILES
        )
    ):
        raise ValueError(
            "native-hop ACK witness requires a formal native HY2 hop window"
        )
    if type(controller_port) is not int or not 1024 <= controller_port <= 65535:
        raise ValueError("controller requires a private nonprivileged loopback port")
    public = manifest_for_profile(
        profile,
        mode,
        group_id=group_id,
        execution_round=execution_round,
        packet_path=packet_path,
        weak_network=weak_network,
    )
    flows = full_flows(public)
    origins = _branch_addresses(origin_ipv4)
    expected_sources = _branch_addresses(expected_origin_source_ipv4)
    linux = packet_path in LINUX_PATHS
    windows = packet_path == WINDOWS_PACKET_PATH
    android = packet_path == ANDROID_PACKET_PATH
    if (
        android_origin_bind_ipv4 is not None or android_dns_source_ipv4 is not None
    ) and (not android or not android_origin_bind_ipv4 or not android_dns_source_ipv4):
        raise ValueError("Android publication needs both backend IPs and DNS source")
    bind_addresses = _branch_addresses(android_origin_bind_ipv4 or origins)
    android_published = android_dns_source_ipv4 is not None
    if windows_masque_node_dns and (
        not windows or profile.backend != "masque" or not profile.case.get("node_dns")
    ):
        raise ValueError(
            "node DNS witness requires a scoped Windows MASQUE DNS profile"
        )
    if android_masque_node_dns and (
        packet_path != ANDROID_PACKET_PATH
        or preflight_only
        or profile.backend != "masque"
        or not profile.case.get("node_dns")
    ):
        raise ValueError("Android node DNS witness requires a formal MASQUE DNS window")
    if linux != (linux_dns_source_ipv4 is not None):
        raise ValueError("Linux DNS requires the exact owned client source IPv4")
    if windows != (windows_dns_source_ipv4 is not None):
        raise ValueError("Windows DNS requires the exact owned WSL-facing source IPv4")
    if not isinstance(dns_upstream, (tuple, list)) or len(dns_upstream) != 2:
        raise ValueError("DNS requires an explicit owned transport endpoint")
    dns_host, dns_port = dns_upstream
    dns_host = _private_ipv4(dns_host)
    if type(dns_port) is not int or not 1 <= dns_port <= 65535:
        raise ValueError("DNS transport port must be in 1..65535")
    if guest_root != GUEST_ROOT or str(PurePosixPath(guest_root)) != guest_root:
        raise ValueError(
            "guest inputs must use the explicit /run/benchmark/inputs mount"
        )
    if not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("full GeoData requires a fixed official source revision")
    if (profile.name == "direct") != (proxy_node is None):
        raise ValueError("each proxy profile requires its actual staged node")
    node_ports = ()
    endpoint_roles = None
    if proxy_node is not None:
        if (
            not isinstance(proxy_node, dict)
            or not isinstance(proxy_node.get("name"), str)
            or not proxy_node["name"]
        ):
            raise ValueError("staged proxy node requires its actual name")
        node_ports = validate_case_ports(proxy_node)
        endpoint_roles = _realm_endpoint_roles(
            profile, proxy_node, node_ports, expected_sources, proxy_endpoint_ipv4
        )
        if endpoint_roles is not None:
            node_ports = (
                endpoint_roles["businessListener"]["port"],
                endpoint_roles["control"]["port"],
                endpoint_roles["stun"][0]["port"],
            )
        elif "port" in proxy_node:
            port = proxy_node["port"]
            if (
                type(port) is not int
                or not 0 <= port <= 65535
                or (port == 0 and not node_ports)
            ):
                raise ValueError("staged node requires a concrete primary port")
            if port:
                node_ports = (*node_ports, port)
        if profile.backend == "masque":
            if expected_sources["hit"] != expected_sources["miss"]:
                raise ValueError("MASQUE requires a common owned peer resolver")
            endpoint_roles = _masque_dns_endpoint_roles(
                profile, proxy_node, expected_sources["hit"]
            )
            if endpoint_roles is not None:
                node_ports = (*node_ports, endpoint_roles["dns"]["port"])
        if not node_ports or not set(node_ports) <= set(profile_ports):
            raise ValueError(
                "actual proxy candidates differ from the pre-resource preflight"
            )
    candidate_ports = (*profile_ports, *node_ports)
    split_ports = origin_ports_by_branch is not None
    if split_ports:
        if (
            ports is not None
            or linux
            or windows
            or weak_network
            or (native_hop_ack_witness and packet_path != ANDROID_PACKET_PATH)
            or origins["hit"] != origins["miss"]
        ):
            raise ValueError(
                "independent origin ports require one owned IPv4 and no other port plan"
            )
        branch_ports = _branch_ports(
            origin_ports_by_branch, candidate_ports, controller_port
        )
        selected_ports = branch_ports["hit"]
        rules, port_witnesses = _port_routing(
            origins["hit"], branch_ports, public["workload"]
        )
    else:
        selected_ports = _ports(ports, candidate_ports)
        branch_ports = dict.fromkeys(BRANCHES, selected_ports)
    if split_ports and (dns_host, dns_port) != (origins["hit"], selected_ports["dns"]):
        raise ValueError(
            "independent origin ports require the shared IPv4 CN DNS listener"
        )
    if (linux or windows) and (dns_host, dns_port) != (
        origins["hit"],
        selected_ports["dns"],
    ):
        raise ValueError("native pressure DNS must use its owned CN origin")
    if windows:
        from .windows_private import private_windows_path

        root = private_windows_path(Path(root))
        if root.exists():
            raise ValueError("Windows UWP inputs require a fresh directory")
    else:
        root = _root(root, new=True)
    source_record = source_identity(Path(source))
    benchmark_record = source_identity(BENCHMARK_ROOT)
    if not preflight_only and (
        source_record.get("dirty") is not False
        or benchmark_record.get("dirty") is not False
    ):
        raise ValueError(
            "formal full preparation requires clean Core and benchmark sources"
        )
    assets = Path(assets).resolve(strict=True)
    asset_hashes = {}
    for name in ("geosite.dat", "geoip.dat"):
        path = assets / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            raise ValueError("complete non-lite geosite.dat and geoip.dat are required")
        asset_hashes[name] = sha256(path)
    geo = witnesses(assets, positive="www.qq.com")
    statistics = selection_statistics(assets)
    if any(contains_ip(assets, address) for address in set(origins.values())):
        raise ValueError("owned origin IPv4 must be outside the full CN GeoIP category")
    names = {"hit": geo["domain_positive"], "miss": geo["domain_negative"]}
    run_id, driver_window_id = uuid.uuid4().hex, "w" + uuid.uuid4().hex
    dns_nonce = hashlib.sha256((run_id + driver_window_id).encode()).hexdigest()[:16]
    window_token = secrets.token_hex(32)
    controller_token = secrets.token_hex(32)
    tokens = {branch: secrets.token_hex(32) for branch in BRANCHES}
    if origins["hit"] == origins["miss"] and not split_ports:
        tokens["miss"] = tokens["hit"]
    root.mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    for child in ("geodata", "origins"):
        (root / child).mkdir(mode=0o700)
    for name, expected in asset_hashes.items():
        target = root / "geodata" / name
        shutil.copyfile(assets / name, target)
        if sha256(target) != expected:
            raise ValueError("frozen full GeoData changed while being copied")
    tls = dict(stage_tls(root, tuple(names.values())))
    tls.update(enabled=True, mitm=True, alpn="h12")

    def read_tls(name):
        path = root / "tls" / name
        return _read_private(path).decode("ascii") if windows else _private_text(path)

    targets = []
    for family, key in zip(HTTP_FAMILIES, ("plain", "tlsH1", "tlsH2"), strict=True):
        for branch in BRANCHES:
            port = branch_ports[branch][key]
            targets.append(
                {
                    "name": family + "-" + branch,
                    "family": family,
                    "transport": family,
                    "cnBranch": branch,
                    "host": names[branch],
                    "port": port,
                    "ipv4": origins[branch],
                    "address": f"{origins[branch]}:{port}",
                    "originLeafSHA256": tls["originLeafSHA256"],
                    "expectedSourceIPv4": expected_sources[branch],
                    "expectedSourceSHA256": hashlib.sha256(
                        expected_sources[branch].encode()
                    ).hexdigest(),
                    "originalBodySHA256": hashlib.sha256(b"a" * 65536).hexdigest(),
                    "finalBodySHA256": hashlib.sha256(b"c" * 65536).hexdigest(),
                }
            )
    origin_listeners = {
        branch: {
            "control": ports["control"],
            "http1": ports["plain"],
            "tls_h1": ports["tlsH1"],
            "tls_h2": ports["tlsH2"],
        }
        for branch, ports in branch_ports.items()
    }
    origin_ports = origin_listeners["hit"]
    origin_records, origin_configs = [], []
    for branch in BRANCHES:
        ports = branch_ports[branch]
        origin_config = {
            "schema_version": 1,
            "run_id": run_id,
            "control_token": tokens[branch],
            "bind_ip": bind_addresses[branch],
            "allowed_branch": branch,
            "ports": origin_listeners[branch],
            "udp_base_port": ports["udpBase"],
            "udp_destinations": profile.udp_destinations,
            "tls_cert_file": guest_root + "/tls/origin-leaf.pem",
            "tls_key_file": guest_root + "/tls/origin-leaf.key",
            "guest_root": guest_root,
            "window_limit": 64,
            "prepare_route_hold_ms": 250,
            "output_dir": "/run/benchmark/origin-" + branch + "-result",
            "ready_file": "/run/benchmark/origin-" + branch + "-ready.json",
            **({"weak_network": True} if weak_network else {}),
        }
        path = root / "origins" / (branch + ".json")
        _save_private(path, origin_config)
        if branch == "hit":
            _save_private(root / "origin-config.json", origin_config)
        origin_configs.append(
            {
                "cnBranch": branch,
                "file": str(path),
                "guestFile": guest_root + "/origins/" + branch + ".json",
            }
        )
        origin_records.append(
            {
                "cnBranch": branch,
                "ipv4": origins[branch],
                "controlAddress": f"{origins[branch]}:{ports['control']}",
                "controlToken": tokens[branch],
                "expectedSourceIPv4": expected_sources[branch],
                **({"udpBasePort": ports["udpBase"]} if split_ports else {}),
            }
        )
    dns_config = {
        "names": {names[branch]: origins[branch] for branch in BRANCHES},
        # Pressure-only DNS names must not replace either business reverse hint.
        # The fixture validates this answer but never sends business to this IP.
        "pressure_address": "192.0.2.254",
    }
    if dns_socket_priority is not None:
        dns_config["socket_priority"] = dns_socket_priority
    if linux or windows or android_published:
        dns_config["pressure_receipt"] = {
            "run_id": run_id,
            "nonce": dns_nonce,
            "source_ipv4": _private_ipv4(
                android_dns_source_ipv4
                or windows_dns_source_ipv4
                or linux_dns_source_ipv4
            ),
            "result_path": "/run/benchmark/dns-origin-result.json",
        }
    if reference_pressure_receipt is not None:
        dns_config["reference_pressure_receipt"] = reference_pressure_receipt
    _save_private(root / "dns-origin.json", dns_config)
    _save_private(root / "dns-config.json", dns_config)
    compound = {
        "version": 1,
        "caseID": profile.name,
        "h1Port": selected_ports["tlsH1"],
        "h2Port": selected_ports["tlsH2"],
        "dnsServerPort": selected_ports["dns"],
        "dnsQPS": public["workload"]["dns"]["qps"],
        "dnsNonce": dns_nonce,
        "dnsExpectedIPv4": "192.0.2.254",
    }
    carrier = {
        "kind": "android-owned-dns-origin-v1"
        if android_published
        else "wsl-owned-dns-origin-v1"
        if windows
        else "linux-owned-dns-origin-v1"
        if linux
        else "mac-owned-dns-udp-relay-v1",
        "frontAddress": [dns_host, dns_port],
        "backendAddress": [bind_addresses["hit"], selected_ports["dns"]],
        **(
            {"sourceIPv4": dns_config["pressure_receipt"]["source_ipv4"]}
            if linux or windows or android_published
            else {}
        ),
        "fixtureSHA256": sha256(
            FIXTURE_ROOT
            / "workload"
            / (
                "dns_origin.py"
                if linux or windows or android_published
                else "dns_relay.py"
            )
        ),
        "scope": "direct DNS to the isolated CN origin owner"
        if linux or windows or android_published
        else "owned relay to explicitly configured isolated DNS owner",
    }
    manifest = {
        "schemaVersion": 1,
        "runID": run_id,
        "windowID": driver_window_id,
        "acceptanceWindowID": public["windowID"],
        "token": window_token,
        "profileID": profile.name,
        "mode": mode,
        "operation": "pressure",
        "kind": "text",
        "transport": "http-https-udp-full",
        "workloadVersion": public["workloadVersion"],
        **({"weakNetwork": public["weakNetwork"]} if weak_network else {}),
        "path": packet_path,
        **({"executionDriver": "linux-vole"} if packet_path in LINUX_PATHS else {}),
        "serverBackend": "docker-desktop" if windows else "apple-container",
        "offeredMbps": public["workload"]["rateMbps"],
        "flows": 64,
        "bodyBytes": 65536,
        "seconds": public["workload"]["activeSeconds"],
        "drainSeconds": public["workload"]["drainSeconds"],
        "diagnostic": preflight_only,
        "preflightOnly": preflight_only,
        **({"nativeHopAckWitness": True} if native_hop_ack_witness else {}),
        "mitmEnabled": True,
        "generatorThreadPolicy": "inherit",
        "generatorTimerBackend": "ordinary",
        "generatorTimerScheduling": "qos",
        "generatorDnsRuntime": "dedicated",
        "targets": targets,
        "fullFlows": flows,
        "fullWorkload": deepcopy(public["workload"]),
        "origins": origin_records,
        "originIPv4": origins["hit"],
        "originHost": names["hit"],
        "originPort": selected_ports["plain"],
        "originAddress": f"{origins['hit']}:{selected_ports['plain']}",
        "originControlAddress": origin_records[0]["controlAddress"],
        "originControlToken": tokens["hit"],
        "originPorts": origin_ports,
        **(
            {
                "originPortsByBranch": origin_listeners,
                "portRoutingWitnesses": port_witnesses,
            }
            if split_ports
            else {}
        ),
        "originDataPathTemplate": "/v1/data/{window_id}/{flow}/{sequence}",
        "expectedOriginSourceIPv4": expected_sources["hit"],
        "expectedOriginSourceIPv4ByBranch": expected_sources,
        "businessHostnames": names,
        "businessOriginIPv4": origins,
        "udpBasePort": selected_ports["udpBase"],
        **({"udpSourceBasePort": WINDOWS_UDP_SOURCE_BASE} if windows else {}),
        "udpDestinations": profile.udp_destinations,
        "compound": compound,
        "dnsCarrier": carrier,
        "caCertFile": str(root / "tls/mitm-ca.pem"),
        "caFile": str(root / "tls/mitm-ca.pem"),
        "originalBodySHA256": hashlib.sha256(b"a" * 65536).hexdigest(),
        "finalBodySHA256": hashlib.sha256(b"c" * 65536).hexdigest(),
        "originLeafSHA256": tls["originLeafSHA256"],
        "originCASHA256": tls["originCASHA256"],
        "mitmCASHA256": tls["mitmCASHA256"],
        "coreConfigFile": str(root / "core-config.json"),
        "outputFile": str(root / "driver-result.json"),
        "measurementBarrierFile": str(root / "measurement-barrier.json"),
        "fixtureClientIPv4": "198.18.0.2",
        "acceptanceManifestFile": str(root / "acceptance-manifest.json"),
        "controllerPort": controller_port,
        "controllerToken": controller_token,
    }
    node_name = proxy_node["name"] if proxy_node is not None else "DIRECT"
    config = {
        "log-level": "silent",
        "external-controller": f"127.0.0.1:{controller_port}",
        "secret": controller_token,
        "geodata-mode": True,
        "geo-auto-update": False,
        "ipv6": False,
        "proxy-groups": [
            {"name": group, "type": "select", "proxies": [node_name]}
            for group in ("CN", "OTHER")
        ],
        "dns": {
            "enable": True,
            "use-hosts": False,
            "use-system-hosts": False,
            "nameserver": [f"udp://{dns_host}:{dns_port}#DIRECT"],
            "nameserver-policy": {
                name: [f"udp://{origins['hit']}:{selected_ports['dns']}#DIRECT"]
                for name in names.values()
            },
        },
        "hosts": {names[branch]: origins[branch] for branch in BRANCHES},
        "sniffer": {
            "enable": True,
            **({"force-dns-mapping": True} if split_ports else {}),
            "parse-pure-ip": True,
            "override-destination": False,
            "sniff": {
                "HTTP": {
                    "ports": list(
                        dict.fromkeys(row["plain"] for row in branch_ports.values())
                    ),
                    "override-destination": False,
                },
                "TLS": {
                    "ports": list(
                        dict.fromkeys(
                            row[key]
                            for row in branch_ports.values()
                            for key in ("tlsH1", "tlsH2")
                        )
                    ),
                    "override-destination": False,
                },
            },
        },
        "tun": linux_lan.tun_config(profile.name)
        if linux
        else {
            "enable": True,
            "mtu": 1400 if windows else 9000 if android else 1500,
            "auto-route": False,
            "auto-detect-interface": False,
            "dns-hijack": ["198.18.0.1:53"],
        },
        "tls": {"custom-certifactes": [read_tls("origin-ca.pem")]},
        "rules": rules
        if split_ports
        else [
            "GEOSITE,cn,CN",
            f"DOMAIN,{names['hit']},REJECT",
            "GEOIP,cn,REJECT",
            *[
                f"IP-CIDR,{address}/32,OTHER,no-resolve"
                for address in dict.fromkeys(origins.values())
            ],
            "MATCH,REJECT",
        ],
    }
    if linux:
        # Keep the CLI's interface subnet separate from LAN and hijacked DNS.
        config["dns"]["fake-ip-range"] = linux_lan.FAKE_IP_RANGE
    if proxy_node is not None:
        config["proxies"] = [deepcopy(proxy_node)]
        manifest["proxyNodeName"] = node_name
    if windows_masque_node_dns or android_masque_node_dns:
        config["profile"] = {"store-fake-ip": False}
        config["dns"].update(
            {
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.19.254.1/29",
                "fake-ip-range6": "",
                "fake-ip-filter-mode": "whitelist",
                "fake-ip-filter": list(NODE_DNS_NAMES),
            }
        )
        config["rules"][0:0] = [
            f"DOMAIN,{name},{group}"
            for name, group in zip(NODE_DNS_NAMES, ("CN", "OTHER"), strict=True)
        ]
        manifest["masqueNodeDnsWitness"] = list(NODE_DNS_NAMES)
        if android_masque_node_dns:
            manifest["androidMasqueNodeDnsPorts"] = [
                branch_ports[branch]["plain"] for branch in ("hit", "miss")
            ]
            # The VPN routes only the allocatable addresses in this fixture's /29.
            manifest["androidMasqueNodeDnsAliases"] = [
                f"198.19.254.{octet}" for octet in (4, 5, 6)
            ]
    plugin = json.dumps(http_policy(mode, targets, flows))
    _save_private(
        root / "core-config.json",
        {
            "config": config,
            "httpPluginYaml": plugin,
            "dataDir": str(root),
            "httpContext": {
                "mitmEnabled": True,
                "rewriteEnabled": True,
                "ca": {
                    "certificate": read_tls("mitm-ca.pem"),
                    "privateKey": read_tls("mitm-ca.key"),
                },
            },
        },
    )
    save(root / "acceptance-manifest.json", public)
    manifest["acceptanceManifestSHA256"] = sha256(root / "acceptance-manifest.json")
    _save_private(root / "manifest.json", manifest)
    frozen = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("prepared inputs cannot contain symlinks")
        if path.is_file():
            frozen[path.relative_to(root).as_posix()] = sha256(path)
    prepared = {
        "schemaVersion": 1,
        "runID": run_id,
        "scope": "Windows UWP VPN with owned Docker Desktop endpoints"
        if windows
        else "Android VpnService with wired Apple Container endpoints"
        if android
        else "OpenWrt LAN with Core-owned TUN and Apple Container endpoints"
        if packet_path == OPENWRT_PACKET_PATH
        else "Linux LAN with CLI-owned TUN and Apple Container endpoints"
        if packet_path in LINUX_PATHS
        else SCOPE,
        "workloadVersion": public["workloadVersion"],
        "source": source_record,
        "benchmarkSource": benchmark_record,
        "profileID": profile.name,
        "mode": mode,
        "preparedOnly": True,
        "networkExecuted": False,
        "status": "PREPARED_NOT_MEASURED",
        "diagnostic": preflight_only,
        "preflightOnly": preflight_only,
        "path": packet_path,
        "serverBackend": manifest["serverBackend"],
        "ports": selected_ports,
        **({"portsByBranch": branch_ports} if split_ports else {}),
        "acceptanceManifest": public,
        "acceptanceManifestSHA256": frozen["acceptance-manifest.json"],
        "windowIdentity": {
            "driverWindowID": driver_window_id,
            "acceptanceWindowID": public["windowID"],
        },
        "manifestSHA256": frozen["manifest.json"],
        "originManifestSHA256": frozen["origin-config.json"],
        "originConfigFiles": origin_configs,
        "originPorts": origin_ports,
        "dnsOriginConfigFile": str(root / "dns-origin.json"),
        "dnsOriginGuestConfigFile": guest_root + "/dns-origin.json",
        "origin": {
            "backend": "docker-desktop" if windows else "container",
            "publishAddress": origins["hit"],
            "hostPort": selected_ports["plain"],
        },
        "origins": [
            {
                "cnBranch": branch,
                "ipv4": origins[branch],
                "expectedSourceIPv4": expected_sources[branch],
            }
            for branch in BRANCHES
        ],
        "inputMount": {"hostRoot": str(root), "guestRoot": guest_root},
        "frozenInputs": frozen,
        "inputsSHA256": digest(frozen),
        "httpPluginSHA256": hashlib.sha256(plugin.encode()).hexdigest(),
        "proxyPorts": {
            "declaredCandidates": list(profile_ports),
            "actualCandidates": sorted(set(node_ports)),
            "maximumCandidatePorts": 50,
            **({"endpointRoles": endpoint_roles} if endpoint_roles is not None else {}),
        },
        "geoData": {
            "revision": revision,
            "selection": "complete supplied non-lite DAT files; no filtering",
            "files": [
                {"name": name, "sha256": value} for name, value in asset_hashes.items()
            ],
            "witnesses": geo,
        },
        "geoDataStatistics": statistics,
        "tls": tls,
        "dnsCarrier": carrier,
        "dnsBackend": {
            "kind": "owned-full-dns-origin-v1",
            "fixtureSHA256": sha256(FIXTURE_ROOT / "workload/dns_origin.py"),
            **(
                {"socketPriority": dns_socket_priority}
                if dns_socket_priority is not None
                else {}
            ),
        },
        **({"udpSourceBasePort": WINDOWS_UDP_SOURCE_BASE} if windows else {}),
        "buildIdentityStatus": "PENDING_EXPLICIT_BINARY_AND_BUILD_RECORD",
        "runtimeRequirements": {
            "businessHostDNSQueriesThroughTun": "REQUIRED_BEFORE_UDP",
            "uniqueBranchReverseHints": (
                "PORT_ROUTING_AND_SNIFFED_HTTP_HOST_REQUIRED"
                if split_ports
                else "REQUIRES_RUNTIME_PROOF"
                if origins["hit"] != origins["miss"]
                else "UNAVAILABLE_SHARED_ORIGIN_IPV4"
            ),
            "controllerCNAndOtherRoutes": "REQUIRES_RUNTIME_PROOF",
            "activeOriginReceiptsAndStopJoin": "REQUIRES_RUNTIME_PROOF",
            "pacingOwnerLifecycle": "REQUIRES_NATIVE_OWNER_RECEIPTS",
        },
        "reference": {
            "backend": "linux",
            "samePlatform": packet_path == LINUX_PACKET_PATH,
            "packetPath": "isolated Linux real TUN",
            "status": "NOT_RUN",
            "scope": "protocol capacity measured by stock Mihomo in a separate guest",
        },
    }
    save(root / "preparation.json", prepared)
    return prepared
