"""Official Itsusinn TUIC v5 server inputs for owned native-TUN fixtures."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from ..download_cache import daily
from ..guest_architecture import architecture, machine_name
from ..releases import _read, release_asset
from .mihomo_lab import download, save, sha256
from .native_peer_releases import MAX_DOWNLOAD, _check_binary, _copy_cached

REPOSITORY = "Itsusinn/tuic"
ASSET = "tuic-server-" + machine_name() + "-linux"


def latest_stable():
    """Ignore development tags even when GitHub labels them non-prerelease."""

    def resolve(_):
        candidates = []
        for page in range(1, 11):
            raw, _ = _read(
                f"https://api.github.com/repos/{REPOSITORY}/releases"
                f"?per_page=100&page={page}",
                limit=4 * 1024**2,
            )
            releases = json.loads(raw)
            if not isinstance(releases, list):
                raise ValueError("official TUIC release list is unavailable")
            for release in releases:
                if not isinstance(release, dict):
                    continue
                tag = release.get("tag_name", "")
                version = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag)
                if (
                    release.get("draft") is not False
                    or release.get("prerelease") is not False
                    or version is None
                ):
                    continue
                candidates.append((tuple(map(int, version.groups())), release))
            if len(releases) < 100:
                break
        else:
            raise ValueError("official TUIC release history exceeds metadata bounds")
        if not candidates:
            raise ValueError("official TUIC stable release is unavailable")
        _, release = max(candidates, key=lambda item: item[0])
        tag = release["tag_name"]
        if release.get("html_url") != (
            f"https://github.com/{REPOSITORY}/releases/tag/{tag}"
        ) or not isinstance(release.get("assets"), list):
            raise ValueError("official TUIC release location or assets differ")
        return {
            "repository": REPOSITORY,
            "release": tag,
            "assets": [
                {
                    "name": asset["name"],
                    "url": asset["browser_download_url"],
                    **({"digest": asset["digest"]} if "digest" in asset else {}),
                }
                for asset in release["assets"]
                if isinstance(asset, dict)
                and isinstance(asset.get("name"), str)
                and isinstance(asset.get("browser_download_url"), str)
            ],
        }

    return daily("github-stable-releases-" + REPOSITORY, resolve)


def official_tuic(root):
    """Copy the current official native GNU/Linux server; run version in guest."""
    release = latest_stable()
    url = release_asset(REPOSITORY, release, ASSET)

    def prepare(staging):
        binary = staging / "tuic-server"
        download(url, binary, limit=MAX_DOWNLOAD)
        _check_binary(binary)
        checksum = sha256(binary)
        return {
            "peer": "Itsusinn TUIC v5",
            "release": release["release"],
            "url": url,
            "architecture": "linux-" + architecture(),
            "archive_sha256": checksum,
            "binary_sha256": checksum,
        }

    return _copy_cached(root, "tuic-server", prepare, release=release["release"])


def _restrict_mac_origins(guest, root, allowed, listener_port, udp_destinations):
    from ..mac_full_inputs import DEFAULT_PORTS, _private_ipv4

    owner = guest.guest
    if (
        owner.role != "protocol-peer"
        or owner.record.get("network_mode") != "nat"
        or len(allowed) != 2
        or not 1 <= udp_destinations <= 64
    ):
        raise ValueError("TUIC private origins require one isolated Mac fixture peer")
    origins = ", ".join(str(_private_ipv4(address)) for address in allowed)
    tcp = tuple(DEFAULT_PORTS[name] for name in ("plain", "tlsH1", "tlsH2"))
    tcp_set = ", ".join(map(str, tcp))
    start = DEFAULT_PORTS["udpBase"]
    end = start + udp_destinations - 1
    udp = str(start) if end == start else f"{start}-{end}"
    rules = root / "peer/tuic-mac-origins.nft"
    rules.write_text(
        "table inet vole_tuic_origins {\n"
        " chain output { type filter hook output priority 0; policy drop;\n"
        '  oifname "lo" accept\n'
        f"  ct direction reply udp sport {listener_port} accept\n"
        f"  ip daddr {{ {origins} }} tcp dport {{ {tcp_set} }} accept\n"
        f"  ip daddr {{ {origins} }} udp dport {udp} accept\n"
        " }\n}\n"
    )
    guest.execute(
        ["nft", "-f", "/work/peer/tuic-mac-origins.nft"],
        root / "peer/tuic-mac-origins.log",
        timeout=30,
    )
    return ",".join([*(f"tcp/{port}" for port in tcp), f"udp/{udp}"])


def _restrict_android_origins(guest, root, addresses, case, destinations):
    from ..android_wired_peer import _business_services
    from ..mac_full_runtime import private_ipv4

    owner = guest.guest
    if (
        owner.role != "protocol-peer"
        or owner.record.get("network_mode") != "nat"
        or len(addresses) != 2
        or len(set(addresses)) != 2
    ):
        raise ValueError("Android TUIC requires an owned peer and two private origins")
    host = private_ipv4(case["android_published_ipv4"])
    branches = dict(zip(("hit", "miss"), map(private_ipv4, addresses), strict=True))
    if host in branches.values():
        raise ValueError("published host overlaps a private origin")
    acl = {host: []}
    lines = [
        "table inet vole_tuic_origins {",
        " chain output { type filter hook output priority 0; policy drop;",
        '  oifname "lo" accept',
        f"  ct direction reply udp sport {case['port']} accept",
    ]
    for branch, proto, services in _business_services(
        case["android_origin_ports"], destinations
    ):
        target = branches[branch]
        ports = services.split(",")
        limit = "{ " + ", ".join(ports) + " }" if len(ports) > 1 else ports[0]
        lines.append(f"  ip daddr {target} {proto} dport {limit} accept")
        accepted = [f"{proto}/{p}" for p in ports]
        acl[host].extend(accepted)
        acl.setdefault(target, []).extend(accepted)
    rules = root / "peer/tuic-android-origins.nft"
    rules.write_text("\n".join([*lines, " }", "}", ""]))
    guest.execute(
        ["nft", "-f", "/work/peer/" + rules.name],
        root / "peer/tuic-android-origins.log",
        timeout=30,
    )
    return [
        {"outbound": "default", "addr": address + "/32", "ports": ",".join(ports)}
        for address, ports in acl.items()
    ] + [{"outbound": "drop", "addr": "*"}]


def _release_version(release):
    if not isinstance(release, str):
        return None
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", release)
    return tuple(map(int, match.groups())) if match is not None else None


def uses_private_drop_policy(release):
    """Official TUIC v2.0.0+ drops private destinations unless opted out."""
    version = _release_version(release)
    return version is not None and version >= (2, 0, 0)


def configure(
    selected,
    root,
    origin_ip,
    pin,
    guest,
    *,
    allowed_origin_ips=None,
    mac_udp_destinations=None,
    release=None,
):
    """Write normal servers and exact owned-origin ACLs, preserving QUIC defaults."""
    from . import mihomo_interop as reference

    root = Path(root)
    peer = str(ipaddress.ip_address(guest.ipv4))
    origin = str(ipaddress.ip_address(origin_ip))
    allowed = tuple(
        dict.fromkeys(
            str(ipaddress.ip_address(value))
            for value in (
                allowed_origin_ips if allowed_origin_ips is not None else (origin,)
            )
        )
    )
    if not allowed or re.fullmatch(r"[0-9a-fA-F]{64}", pin) is None:
        raise ValueError("TUIC requires owned origins and a SHA256 certificate pin")
    if mac_udp_destinations is not None and len(selected) != 1:
        raise ValueError("TUIC private origins require one owned listener")
    (root / "peer").mkdir(parents=True, exist_ok=True)
    commands = []
    used = set()
    for case in selected:
        if (
            case.get("protocol") != "tuic"
            or case.get("backend") != "tuic"
            or re.fullmatch(r"[A-Za-z0-9_-]+", case.get("id", "")) is None
            or type(case.get("port")) is not int
            or not 1 <= case["port"] <= 65535
            or case["port"] in used
        ):
            raise ValueError(
                "official TUIC server requires distinct declared TUIC listeners"
            )
        if (
            case.get("input_lifecycle") in ("mtls", "quic-mtls")
            or case.get("mtls")
            or case.get("variant", "").startswith("mtls")
        ):
            raise ValueError(
                "official TUIC server has no client-certificate authentication"
            )
        if case.get("uot"):
            raise ValueError("official TUIC server has no Sing UoT v2 decoder")
        used.add(case["port"])
        ipv6 = bool(case.get("ipv6_case"))
        config = {
            "server": f"[::]:{case['port']}" if ipv6 else f"0.0.0.0:{case['port']}",
            "dual_stack": ipv6,
            "users": {reference.UUID: reference.PASSWORD},
            "tls": {
                "self_sign": False,
                "certificate": "/work/peer/cert.pem",
                "private_key": "/work/peer/key.pem",
                "alpn": ["h3"],
            },
            "acl": [
                {
                    "outbound": "default",
                    "addr": value + ("/128" if ":" in value else "/32"),
                }
                for value in allowed
            ]
            + [{"outbound": "drop", "addr": "*"}],
            "log_level": "warn",
        }
        if mac_udp_destinations is not None:
            policy = {"drop_private": False, "drop_loopback": True}
            version = _release_version(release)
            if version is not None and version >= (2, 3, 0):
                config["security"] = policy
            else:
                config["experimental"] = policy
            if "android_published_ipv4" in case:
                config["acl"] = _restrict_android_origins(
                    guest, root, allowed, case, mac_udp_destinations
                )
            else:
                ports = _restrict_mac_origins(
                    guest, root, allowed, case["port"], mac_udp_destinations
                )
                for rule in config["acl"][:-1]:
                    rule["ports"] = ports
        path = root / "peer" / (case["id"] + "-tuic.json")
        save(path, config)
        path.chmod(0o600)
        overrides = case.setdefault("node_overrides", {})
        for field, value in {
            "server": peer,
            "port": case["port"],
            "uuid": reference.UUID,
            "password": reference.PASSWORD,
            "sni": reference.CERTIFICATE_NAME,
            "fingerprint": pin,
            "skip-cert-verify": False,
            "alpn": ["h3"],
        }.items():
            overrides.setdefault(field, value)
        commands.append(
            {
                "argv": [
                    "/work/artifacts/tuic-server",
                    "-c",
                    "/work/peer/" + path.name,
                ],
                "ready_ports": [],
                "udp_ports": [case["port"]],
            }
        )
    return commands
