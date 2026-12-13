"""Stable cross-platform group and round coordinates, including filtered runs."""

from .mac_full_plan import ANDROID_PACKET_PATH, GROUPS_PER_ROUND, WINDOWS_PACKET_PATH
from .pressure_planning import MAX_PROFILES_PER_GROUP

MAX_PROFILES_PER_ROUND = 20

# Each pair is an inclusive range in the shared profile catalogue.
_V3_ROUNDS = (
    (
        "direct-vless-xhttp-baseline",
        "runnable",
        (("direct", "vless-xray-xhttp-h3-packetaddr"),),
    ),
    (
        "xhttp-h3-extended",
        "runnable",
        (
            ("vless-xray-xhttp-h3-h2mux", "vless-xray-xhttp-h3-yamux"),
            ("vless-caddy-xhttp-h3-mtls", "vless-caddy-xhttp-h3-mtls"),
            ("vless-xray-xhttp-h3-smux", "vless-xray-xhttp-h3-smux"),
        ),
    ),
    (
        "xhttp-h1",
        "runnable",
        (("vless-xhttp-h1-plain-packet-up", "vless-xhttp-h1-jls-stream-one"),),
    ),
    (
        "xhttp-h2",
        "runnable",
        (("vless-xhttp-h2-plain-packet-up", "vless-xhttp-h2-jls-stream-one"),),
    ),
    (
        "vless-tcp-ws-grpc-cover",
        "runnable",
        (
            ("vless-xray-http-cover", "vless-xray-http-cover"),
            ("vless-tcp-plain", "vless-grpc-jls"),
        ),
    ),
    (
        "vless-httpupgrade-vision",
        "runnable",
        (("vless-httpupgrade-plain-normal", "vless-vision-reality"),),
    ),
    (
        "vless-encryption-mux-ech",
        "runnable",
        (("vless-encryption-native-1rtt", "vless-xray-tcp-ech-chrome"),),
    ),
    (
        "socks-anytls-shadowsocks-connect",
        "runnable",
        (
            ("socks5", "2022-blake3-chacha20-poly1305-shadowtls-v3-uot-v2"),
            ("ss2022-obfs-http", "ss2022-obfs-tls"),
            ("http-connect", "https-connect"),
        ),
    ),
    ("trojan", "runnable", (("trojan", "trojan-grpc-tls"),)),
    (
        "vmess-http-transports",
        "runnable",
        (("vmess", "vmess-v2ray-ws-ed-path"),),
    ),
    ("vmess-tcp-ws-grpc", "runnable", (("vmess-tcp-plain", "vmess-tcp-none"),)),
    (
        "hysteria-tuic-trusttunnel",
        "runnable",
        (
            ("hysteria2", "hysteria2-native-mtls"),
            ("hysteria2-native-brutal", "hysteria2-gecko"),
            ("tuic-uot-v2", "tuic-uot-v2"),
            ("trusttunnel-h2-tcp", "trusttunnel-h3-udp-health"),
        ),
    ),
    (
        "tcp-mptcp-brutal",
        "platform-unsupported",
        (("vless-tcp-plain-mptcp", "vless-tcp-tls-h2mux-brutal"),),
    ),
    (
        "shadowsocks-hysteria-tuic-peers",
        "runnable",
        (
            ("ss-rust-eih-aes128", "ss-rust-eih-aes256"),
            ("ss2022-v2ray-plugin-mux", "ss2022-v2ray-plugin-mux"),
            ("hysteria2-native-hop", "hysteria2-native-hop-salamander"),
            ("hysteria2-realm-https-h1", "hysteria2-realm-https-h1"),
            ("tuic", "tuic-quic"),
        ),
    ),
    (
        "mieru-masque-wireguard",
        "runnable",
        (("mieru-tcp-standard", "masque-h2-ip-dns"), ("wireguard", "wireguard")),
    ),
)


def _select_profiles(ranges, profiles, positions, scheduled):
    selected = set()
    for first, last in ranges:
        try:
            start, finish = positions[first], positions[last]
        except KeyError as error:
            raise ValueError(
                f"unknown matrix schedule boundary {error.args[0]}"
            ) from error
        if start > finish:
            raise ValueError(f"reversed matrix schedule range {first} through {last}")
        batch = set(profiles[start : finish + 1])
        if batch & selected or batch & scheduled:
            raise ValueError(
                f"overlapping matrix schedule range {first} through {last}"
            )
        selected.update(batch)
    return selected


def schedule(catalogue_groups, manifests, packet_path, requested):
    profiles = [
        profile for group in catalogue_groups for profile in group["profileIDs"]
    ]
    positions = {profile: index for index, profile in enumerate(profiles)}
    windows_by_id = {window["windowID"]: window for window in manifests}
    scheduled = set()
    groups, windows, rounds = [], [], []
    for round_id, (name, readiness, ranges) in enumerate(_V3_ROUNDS, 1):
        selected = _select_profiles(ranges, profiles, positions, scheduled)
        if len(selected) > MAX_PROFILES_PER_ROUND:
            raise ValueError(
                f"matrix schedule round {name} exceeds "
                f"{MAX_PROFILES_PER_ROUND} profiles"
            )
        scheduled.update(selected)
        round_groups, round_windows = [], []
        for original in catalogue_groups:
            profile_ids = [
                profile for profile in original["profileIDs"] if profile in selected
            ]
            if not profile_ids:
                continue
            group_id = len(groups) + 1
            coordinates = {"groupID": group_id, "executionRound": round_id}
            window_ids = [
                key
                for key in original["windowIDs"]
                if windows_by_id[key]["profileID"] in selected
            ]
            groups.append(
                original
                | coordinates
                | {"profileIDs": profile_ids, "windowIDs": window_ids}
            )
            windows.extend(windows_by_id[key] | coordinates for key in window_ids)
            if len(profile_ids) > MAX_PROFILES_PER_GROUP:
                raise ValueError(
                    f"matrix schedule group {group_id} exceeds its size limit"
                )
            round_groups.append(group_id)
            round_windows.extend(window_ids)
        if len(round_groups) > GROUPS_PER_ROUND:
            raise ValueError(f"matrix schedule round {name} exceeds its group limit")
        rounds.append(
            {
                "executionRound": round_id,
                "name": name,
                "readiness": readiness
                if packet_path == WINDOWS_PACKET_PATH
                else "requires-device-preflight"
                if packet_path == ANDROID_PACKET_PATH
                else "runnable",
                "groupIDs": round_groups,
                "windowIDs": round_windows,
            }
        )
    if missing := positions.keys() - scheduled:
        raise ValueError(
            f"matrix schedule leaves out profiles: {', '.join(sorted(missing))}"
        )

    if requested is not None:
        unknown = set(requested) - scheduled
        if unknown:
            raise ValueError(f"unknown profiles: {sorted(unknown)}")
        windows = [row for row in windows if row["profileID"] in requested]
        ids = {row["windowID"] for row in windows}
        groups = [
            g
            | {
                "profileIDs": [k for k in g["profileIDs"] if k in requested],
                "windowIDs": [k for k in g["windowIDs"] if k in ids],
            }
            for g in groups
            if ids.intersection(g["windowIDs"])
        ]
        keep = {g["groupID"] for g in groups}
        rounds = [
            r
            | {
                "groupIDs": [g for g in r["groupIDs"] if g in keep],
                "windowIDs": [k for k in r["windowIDs"] if k in ids],
            }
            for r in rounds
            if keep.intersection(r["groupIDs"])
        ]
    return groups, windows, rounds
