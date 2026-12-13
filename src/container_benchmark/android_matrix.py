"""Run the shared pressure window in the Android VpnService test application."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path

from . import (
    android_matrix_host,
    android_wired_peer,
    device_window,
    mac_full_inputs,
    mac_full_runtime,
)
from .android_realm_publication import AndroidRealmPublication
from .android_udp_publication import AndroidUdpPublication, peer_udp_carrier
from .interop.mihomo_interop import udp_listener
from .mac_driver import _json
from .mac_full_plan import ANDROID_PACKET_PATH, build_plan
from .mac_full_runtime import private_ipv4
from .port_budget import masque_dns_port, realm_fixed_ports, validate_profile_ports
from .pressure_catalog import catalogue

PORTS = {
    "hit": dict(mac_full_inputs.DEFAULT_PORTS),
    "miss": {
        "control": 28210,
        "plain": 28211,
        "tlsH1": 28212,
        "tlsH2": 28213,
        "udpBase": 28400,
    },
}


def peer_ports(profile):
    """Plan physical listeners. PeerLab independently verifies actual listeners."""
    ports = sorted(validate_profile_ports(profile))
    case = profile.case or {}
    protocol = case.get("protocol")
    if case.get("realm") and case.get("pressure_extension") == "quic":
        control, stun = realm_fixed_ports(case)
        return {"tcp": [control], "udp": sorted((stun, case["port"]))}
    if profile.backend == "masque":
        dns = [masque_dns_port(case)] if case.get("node_dns") else []
        carrier = "tcp" if case.get("network") == "h2" else "udp"
        return {
            kind: sorted(dns + ([case["port"]] if kind == carrier else []))
            for kind in ("tcp", "udp")
        }
    udp = (
        profile.backend in ("wireguard", "hysteria2", "tuic", "caddy")
        or (protocol and udp_listener(case))
        or case.get("variant", "").startswith("xhttp-h3-")
    )
    node = case.get("node_overrides", {})
    both = protocol == "socks5" or (
        protocol in ("ss", "shadowsocks")
        and not case.get("uot")
        and not node.get("udp-over-tcp")
        and node.get("udp", True)
    )
    return {"tcp": [] if udp else ports, "udp": ports if udp or both else []}


def origin_ports(lan, branch, direct):
    ports = PORTS[branch]
    for key in ("control", "plain", "tlsH1", "tlsH2") if direct else ("control",):
        yield f"{lan}:{ports[key]}:{ports[key]}/tcp"
    if direct:
        for port in range(ports["udpBase"], ports["udpBase"] + 64):
            yield f"{lan}:{port}:{port}/udp"


def map_reference_origins(value, inputs_root):
    addresses = {
        key: private_ipv4(_json(inputs_root / f"origins/{key}.json")["bind_ip"])
        for key in PORTS
    }
    value["businessOriginIPv4"] = addresses
    value.pop("portRoutingWitnesses", None)
    for target in value["targets"]:
        target["ipv4"] = addresses[target["cnBranch"]]
        target["address"] = f"{target['ipv4']}:{target['port']}"
    for origin in value["origins"]:
        key = origin["cnBranch"]
        origin["ipv4"] = addresses[key]
        origin["controlAddress"] = f"{addresses[key]}:{PORTS[key]['control']}"
    value.update(
        originAddress=f"{addresses['hit']}:{PORTS['hit']['plain']}",
        originControlAddress=f"{addresses['hit']}:{PORTS['hit']['control']}",
    )
    carrier = value["dnsCarrier"]
    carrier["frontAddress"] = carrier["backendAddress"]
    carrier["kind"] = "linux-owned-dns-origin-v1"


def reference_peer(peer, root, lan):
    if peer is None:
        return None
    node = deepcopy(peer["node"])
    if node.get("server") == lan:
        node["server"] = peer["source"]
    if options := node.get("realm-opts"):
        options["server-url"] = options["server-url"].replace(lan, peer["source"])
        options["stun-servers"] = [
            s.replace(lan, peer["source"]) for s in options["stun-servers"]
        ]
    for field, filename in (
        ("certificate", "client.pem"),
        ("private-key", "client.key"),
    ):
        original = root / "peer-client/peer-tls" / filename
        if node.get(field) == str(original):
            target = root / "peer-core-files/peer-tls" / filename
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copy2(original, target)
            node[field] = str(target)
    return peer | {"node": node}


def verify_wired(lan, phone):
    if lan == phone or mac_full_runtime.route_source(phone, 24004) != lan:
        raise RuntimeError("phone route differs from the selected wired IPv4")
    route = subprocess.check_output(["route", "-n", "get", phone], text=True)
    (interface,) = (
        line.split(":")[1].strip()
        for line in route.splitlines()
        if line.strip().startswith("interface:")
    )
    detail = subprocess.check_output(["ifconfig", interface], text=True)
    if (
        not any(
            line.strip().startswith("media:") and ("base" in line or "Ethernet" in line)
            for line in detail.splitlines()
        )
        or "status: active" not in detail
    ):
        raise RuntimeError("select an active Ethernet path to the wired Android client")


def run_window(args):
    root = mac_full_runtime._run_root(args.output)
    profile = catalogue()[args.profile]
    direct = profile.name == "direct"
    group = device_window.selected_group(ANDROID_PACKET_PATH, profile)
    record = device_window.device_record(
        args.source, profile, args.mode, args.app_build, args.preflight_only
    )
    build = record["build"]["record"]
    if build["kind"] != "android-matrix":
        raise ValueError("Android needs the signed matrix APK record")
    lan, phone = private_ipv4(args.lan), private_ipv4(args.phone)
    device = android_matrix_host.Device(args.serial)
    verify_wired(lan, phone)
    if device.apk_digest() != build["binarySHA256"] or device.vpn_pid():
        raise RuntimeError(
            "install the exact APK in place and stop the previous test VPN"
        )
    if not direct and args.peer_artifacts is None:
        raise ValueError("proxy profiles require --peer-artifacts")
    origin_build = _json(args.origin_build)
    root.mkdir(mode=0o700, parents=True)
    inputs = root / "inputs"
    with ExitStack() as stack:
        origins = {
            key: stack.enter_context(
                mac_full_runtime.Origin(
                    root,
                    args.image,
                    key,
                    origin_build,
                    kernel_manifest=args.kernel_manifest,
                    publish_ports=tuple(origin_ports(lan, key, direct)),
                )
            )
            for key in PORTS
        }
        addresses = {k: o.guest.ipv4 for k, o in origins.items()}
        if len(set(addresses.values()) | {phone, lan}) != 4:
            raise RuntimeError("origin addresses overlap the physical wired LAN")
        record["origins"] = {k: o.record for k, o in origins.items()}
        source = {
            k: mac_full_runtime.route_source(o.guest.ipv4, PORTS[k]["control"])
            for k, o in origins.items()
        }
        publication = AndroidUdpPublication(
            root / "udp", build["udpPublisher"], lan, phone
        )
        peer = None
        if not direct:
            ingress = peer_ports(profile)
            publisher = None
            if (profile.case or {}).get("realm"):
                publisher = AndroidRealmPublication(
                    root / "realm", build["realmPublisher"], lan, phone
                )
            elif peer_udp_carrier(profile, ingress):
                publisher = publication
            peer = stack.enter_context(
                android_wired_peer.serving(
                    root,
                    args.image,
                    args.geodata,
                    origins,
                    profile,
                    lan=lan,
                    ports=PORTS,
                    ingress=ingress,
                    artifact_dir=args.peer_artifacts,
                    kernel_manifest=args.kernel_manifest,
                    record=record["peer"],
                    udp_publication=publisher,
                )
            )
        reservation = receipt = None
        if args.linux_reference_build and not args.preflight_only:
            reservation, receipt = device_window.reserve_reference(
                stack, root, args.image, args.kernel_manifest
            )
        prepared = mac_full_inputs.prepare(
            inputs,
            args.source,
            profile,
            args.mode,
            assets=args.geodata,
            revision=args.revision,
            origin_ipv4=lan,
            expected_origin_source_ipv4=peer["originSources"] if peer else source,
            proxy_node=peer["node"] if peer else None,
            proxy_endpoint_ipv4=lan if peer else None,
            dns_upstream=(lan, PORTS["hit"]["dns"]),
            android_dns_source_ipv4=source["hit"],
            android_origin_bind_ipv4=addresses,
            reference_pressure_receipt=receipt,
            origin_ports_by_branch=PORTS,
            packet_path=ANDROID_PACKET_PATH,
            group_id=group["groupID"],
            execution_round=group["executionRound"],
            preflight_only=args.preflight_only,
            android_masque_node_dns=not args.preflight_only
            and profile.backend == "masque"
            and bool((profile.case or {}).get("node_dns")),
        )
        record["preparation"] = prepared
        manifest = _json(inputs / "manifest.json")
        for origin in origins.values():
            origin.start(prepared, manifest)
        device_window.boundary(root, profile, peer, manifest, origins, record, "before")
        with publication.publish("dns", origins["hit"].guest, PORTS["hit"]["dns"]):
            device.run(inputs, manifest, build, phone, root / "peer-client", record)
        device_window.boundary(root, profile, peer, manifest, origins, record, "after")
        verify_wired(lan, phone)
        record["executionStatus"] = "DIAGNOSTIC" if args.preflight_only else "MEASURED"
        if reservation is not None:
            device_window.compare(
                root,
                args.image,
                record,
                manifest,
                origins,
                reference_peer(peer, root, lan),
                reservation,
                args.linux_reference_build,
                build["coreSHA256"],
            )
    device_window.attach_device(root, manifest, record)
    mac_full_runtime.finalize_window(
        root, manifest, prepared, record, build["coreSHA256"]
    )
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true")
    action.add_argument("--build", action="store_true")
    action.add_argument("--install", action="store_true")
    parser.add_argument("--version", type=int)
    parser.add_argument("--source", type=device_window.core_source)
    parser.add_argument("--profile")
    parser.add_argument("--mode", choices=("js", "mixed"))
    parser.add_argument("--image")
    parser.add_argument("--revision")
    parser.add_argument("--serial")
    parser.add_argument("--lan")
    parser.add_argument("--phone")
    for key in (
        "app-build",
        "origin-build",
        "geodata",
        "peer-artifacts",
        "output",
        "kernel-manifest",
        "linux-reference-build",
    ):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args(argv)
    if args.list:
        plan = build_plan(packet_path=ANDROID_PACKET_PATH)
        print(
            json.dumps({k: plan[k] for k in ("counts", "groups", "rounds")}, indent=2)
        )
        return 0
    required = (
        ("source", "output", "version")
        if args.build
        else ("app_build", "serial")
        if args.install
        else (
            "source",
            "output",
            "profile",
            "mode",
            "image",
            "revision",
            "geodata",
            "serial",
            "app_build",
            "origin_build",
            "lan",
            "phone",
        )
    )
    for field in required:
        if not getattr(args, field):
            parser.error("missing --" + field.replace("_", "-"))
    if args.build:
        android_matrix_host.build(args.output, args.source, version=args.version)
    elif args.install:
        android_matrix_host.Device(args.serial).install(_json(args.app_build))
    else:
        record = run_window(args)
        print(json.dumps(device_window.device_summary(record), indent=2))
        passed = (
            record["diagnosticCheck"]["passed"]
            if args.preflight_only
            else record["formalGatePassed"]
        )
        return 0 if passed else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
