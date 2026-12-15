"""Qualify HY2 hop business proofs without modifying the official peer."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .mac_full_plan import OPENWRT_PACKET_PATH

SOURCE = "owned-apple-hy2-path-origin-ack-v1"
CORE_FEATURE = "interop-test-hy2-hop"
PEER_COUNTER_BASIS = "mac-window-pre-nat-udp-counter-delta-v1"
ROUTER_SOURCE = "owned-openwrt-hy2-path-origin-ack-v1"
ROUTER_COUNTER_BASIS = "openwrt-window-pre-nat-udp-counter-delta-v1"
PATH_RECEIPT = "hy2-hop-paths.jsonl"
PROFILES = {
    "hysteria2-native-hop": tuple(range(25020, 25036)),
    "hysteria2-native-hop-salamander": tuple(range(25040, 25056)),
}
_MAX_PATH_EVENTS = 4096
_MAX_EVENT_BYTES = 256
_MAX_ACK_SAMPLES = 4 * 768
_MAX_NS = (1 << 64) - 1
_EPOCH_FIELDS = ("pid", "processStartSeconds", "processStartMicroseconds")
_CLOCK = "CLOCK_MONOTONIC"


class _Unqualified(ValueError):
    """A missing or conflicting witness must leave this gate unknown."""


def _require(condition, reason):
    if not condition:
        raise _Unqualified(reason)


def _map(value):
    return value if isinstance(value, dict) else {}


def _count(value, *, maximum=_MAX_NS):
    return type(value) is int and 0 <= value <= maximum


def _socket_address(value):
    if not isinstance(value, str):
        raise _Unqualified("socket_identity")
    host, separator, port = value.rpartition(":")
    try:
        address = ipaddress.IPv4Address(host)
        number = int(port)
    except ValueError:
        raise _Unqualified("socket_identity") from None
    _require(
        bool(separator) and 0 < number <= 65535 and value == f"{address}:{number}",
        "socket_identity",
    )
    return str(address), number


def _same_scope(row, scope):
    return all(row.get(key) == value for key, value in scope.items())


def _scope(record, driver_manifest, public_manifest, router):
    profile = public_manifest.get("profileID")
    mode = public_manifest.get("processingMode")
    window = public_manifest.get("windowID")
    run = driver_manifest.get("runID")
    driver_window = driver_manifest.get("windowID")
    ports = PROFILES.get(profile)
    if router:
        _require(
            driver_manifest.get("path") == OPENWRT_PACKET_PATH
            and driver_manifest.get("serverBackend") == "apple-container"
            and record.get("linuxGuestJoined") is True
            and _map(record.get("cleanup")).get("exactResourcesClosed") is True,
            "router_isolation",
        )
    else:
        _require(
            _map(record.get("serverTopology")).get("backend") == "apple-container"
            and _map(record.get("isolation")).get("restored") is True,
            "scope",
        )
    _require(
        ports is not None
        and mode in ("js", "mixed")
        and window == f"{profile}::{mode}"
        and isinstance(run, str)
        and re.fullmatch(r"[0-9a-f]{32}", run) is not None
        and isinstance(driver_window, str)
        and re.fullmatch(r"w[0-9a-f]{32}", driver_window) is not None
        and driver_manifest.get("profileID") == profile
        and driver_manifest.get("mode") == mode
        and driver_manifest.get("acceptanceWindowID") == window
        and driver_manifest.get("preflightOnly") is False
        and driver_manifest.get("nativeHopAckWitness") is True
        and record.get("preflightOnly") is False
        and record.get("executionStatus") == "MEASURED"
        and record.get("networkExecuted") is True
        and all(
            _map(record.get("inputVerification")).get(phase) is True
            for phase in ("before", "after")
        )
        and record.get("candidatePorts") == list(ports),
        "scope",
    )
    return {
        "runID": run,
        "windowID": driver_window,
        "acceptanceWindowID": window,
        "profileID": profile,
        "processingMode": mode,
    }, ports


def _peer(record, driver_manifest, scope, ports, router):
    peer = _map(record.get("peer"))
    topology = _map(record.get("serverTopology"))
    ingress = peer.get("peerIngressIPv4")
    endpoint = peer.get("peerIPv4") if router else topology.get("peerIngressIPv4")
    _require(
        isinstance(ingress, str)
        and ipaddress.IPv4Address(ingress).is_private
        and ingress == peer.get("peerSourceIPv4") == endpoint
        and driver_manifest.get("expectedOriginSourceIPv4ByBranch")
        == {"hit": ingress, "miss": ingress}
        and peer.get("status") == "PASS"
        and peer.get("joined") is True
        and peer.get("identityVerified") is True,
        "owned_peer",
    )
    identity = _map(peer.get("identity"))
    expected = _map(identity.get("expected"))
    server = _map(_map(peer.get("environment")).get("server"))
    binary = server.get("binary_sha256")
    _require(
        server.get("peer") == "Hysteria2"
        and server.get("official_release_binary") is True
        and server.get("architecture") == "linux-arm64"
        and isinstance(binary, str)
        and re.fullmatch(r"[0-9a-f]{64}", binary) is not None
        and expected.get("serverArtifactSHA256") == binary,
        "peer_binary",
    )
    window_scope = {key: scope[key] for key in ("runID", "windowID")}
    kind = "linux" if router else "mac"
    window_key = f"{kind}:{scope['runID']}:{scope['windowID']}"
    window = _map(_map(identity.get("windows")).get(window_key))
    snapshots = _map(peer.get(kind + "HopPortSnapshots"))
    counts = {}
    for phase in ("before", "after"):
        boundary = {**window_scope, "kind": kind, "phase": phase}
        proof = _map(window.get(phase + "Verification"))
        _require(
            _same_scope(proof, boundary) and proof.get("verified") is True,
            "peer_window_identity",
        )
        nft = _map(snapshots.get(phase))
        raw_counts = _map(nft.get("destination_port_packets"))
        # In-memory nft reports use integer keys. JSON round trips use strings.
        canonical = {str(port): count for port, count in raw_counts.items()}
        _require(
            _same_scope(nft, boundary)
            and nft.get("status") in ("PASS", "FAIL_WITNESS")
            and len(canonical) == len(raw_counts)
            and set(canonical) == {str(port) for port in ports}
            and all(_count(count) for count in canonical.values()),
            "peer_port_counters",
        )
        counts[phase] = canonical
    deltas = {
        port: counts["after"][str(port)] - counts["before"][str(port)] for port in ports
    }
    observed = {port for port, count in deltas.items() if count > 0}
    _require(
        len(observed) >= 2 and all(count >= 0 for count in deltas.values()),
        "peer_port_counters",
    )
    return ingress, observed


def _client_owner(record, scope, ingress, ports):
    driver = _map(record.get("driver"))
    extension = _map(driver.get("networkExtension"))
    path_receipt = _map(record.get("hy2HopClientWitness"))
    provider = _map(path_receipt.get("provider"))
    build = _map(_map(record.get("build")).get("record"))
    verified = _map(record.get("identityVerification"))
    pid, started, micros = (provider.get(key) for key in _EPOCH_FIELDS)
    _require(
        all(_count(value) for value in (pid, started, micros))
        and pid > 0
        and started > 0
        and micros < 1_000_000
        and all(provider[key] == extension.get(key) for key in _EPOCH_FIELDS)
        and all(
            extension.get(key) is True
            for key in ("freshWindow", "joined", "disconnected")
        )
        and extension.get("forcedTermination") is False
        and build.get("hy2HopWitnessFeature") == CORE_FEATURE
        and verified.get("freshExtension") is True
        and verified.get("nativeTunVerified") is True
        and all(
            _map(driver.get("coreLifecycle")).get(key) is True
            for key in ("stopOK", "destroyOK")
        )
        and _map(driver.get("tun")).get("kind") == "macos-ne-utun"
        and _map(record.get("driverProcess")).get("joined") is True
        and _map(driver.get("nativeIO")).get("joined") is True,
        "client_owner",
    )
    _require(
        _same_scope(path_receipt, scope)
        and path_receipt.get("schemaVersion") == 1
        and path_receipt.get("clock") == _CLOCK
        and path_receipt.get("peerIPv4") == ingress
        and path_receipt.get("candidatePorts") == list(ports)
        and path_receipt.get("sourceFile") == PATH_RECEIPT
        and all(
            path_receipt.get(key) is True
            for key in ("observerJoined", "owned", "stopped")
        ),
        "path_receipt_scope",
    )
    return path_receipt


def _router_owner(record, scope):
    from .linux_compound_guest import CLEANUP_REQUIREMENTS
    from .mac_full_collect import _linux_tun_verified

    guest = _map(record.get("linuxGuest"))
    execution = _map(guest.get("execution"))
    memory = _map(guest.get("memory"))
    owner = _map(execution.get("coreProcess"))
    image = _map(memory.get("identity")).get("executable_device_inode")
    build = _map(_map(record.get("build")).get("record"))
    pid = memory.get("pid")
    _require(
        guest.get("status") == "GUEST_MEASURED"
        and guest.get("runID") == scope["runID"]
        and guest.get("windowID") == scope["windowID"]
        and guest.get("processingMode") == scope["processingMode"]
        and execution.get("packetPath") == OPENWRT_PACKET_PATH
        and execution.get("inputsVerified") is True
        and build.get("hy2HopWitnessFeature") == CORE_FEATURE
        and execution.get("coreSHA256") == build.get("binarySHA256")
        and _count(pid)
        and pid > 0
        and owner.get("pid") == pid
        and image
        and owner.get("executableDeviceInode") == image
        and _linux_tun_verified(
            _map(guest.get("tun")), execution, pid, scope["profileID"]
        )
        is True
        and all(
            _map(guest.get("cleanup")).get(key) is True for key in CLEANUP_REQUIREMENTS
        ),
        "router_owner",
    )
    return {"sha256": guest.get("hy2HopPathSHA256")}


def read_owned_paths(root):
    """Load the exact file exported by the stopped, owner-checked client."""
    root = Path(root)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(root, flags)
    try:
        metadata = os.fstat(directory)
        _require(
            stat.S_IMODE(metadata.st_mode) == 0o700 and metadata.st_uid == os.geteuid(),
            "path_directory_owner",
        )
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        descriptor = os.open(PATH_RECEIPT, flags, dir_fd=directory)
    finally:
        os.close(directory)
    limit = _MAX_PATH_EVENTS * _MAX_EVENT_BYTES
    with os.fdopen(descriptor, "rb") as receipt:
        before = os.fstat(receipt.fileno())
        _require(
            stat.S_ISREG(before.st_mode)
            and stat.S_IMODE(before.st_mode) == 0o600
            and before.st_uid == os.geteuid()
            and 0 < before.st_size <= limit,
            "path_receipt_owner",
        )
        raw = receipt.read(limit + 1)
        after = os.fstat(receipt.fileno())
        fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        _require(
            len(raw) == before.st_size
            and all(getattr(before, key) == getattr(after, key) for key in fields),
            "path_receipt_changed",
        )
    return raw


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "event_shape")
        result[key] = value
    return result


@dataclass
class _Path:
    port: int
    started: int
    ended: int | None = None


@dataclass
class _Generation:
    started: int
    authenticated: int | None = None
    ended: int | None = None
    paths: dict[int, _Path] = field(default_factory=dict)
    sources: dict[str, int] = field(default_factory=dict)


def _read_generations(raw, receipt, ingress, ports):
    _require(
        isinstance(raw, bytes)
        and 0 < len(raw) <= _MAX_PATH_EVENTS * _MAX_EVENT_BYTES
        and raw.endswith(b"\n")
        and hashlib.sha256(raw).hexdigest() == receipt.get("sha256"),
        "path_receipt_hash",
    )
    lines = raw.splitlines()
    _require(
        0 < len(lines) <= _MAX_PATH_EVENTS
        and all(0 < len(row) < _MAX_EVENT_BYTES for row in lines),
        "event_bound",
    )
    generations = {}
    path_ids = set()
    previous = 0
    event_fields = {
        "generation_start": {"peer"},
        "authenticated": set(),
        "generation_end": set(),
        "path_start": {"path", "destination"},
        "path_end": {"path"},
        "udp_registered": {"source"},
    }
    for line in lines:
        row = _map(json.loads(line, object_pairs_hook=_unique_pairs))
        event, generation, timestamp = (
            row.get(key) for key in ("event", "generation", "timeNS")
        )
        _require(
            isinstance(event, str)
            and event in event_fields
            and set(row) == event_fields[event] | {"event", "generation", "timeNS"}
            and _count(generation)
            and generation > 0
            and _count(timestamp)
            and timestamp >= previous
            and timestamp > 0,
            "event_shape",
        )
        previous = timestamp
        if event == "generation_start":
            _require(
                generation not in generations and row["peer"] == ingress,
                "generation_identity",
            )
            generations[generation] = _Generation(timestamp)
            continue
        owner = generations.get(generation)
        _require(owner is not None and owner.ended is None, "generation_lifecycle")
        if event == "authenticated":
            _require(
                owner.authenticated is None and bool(owner.paths), "authentication"
            )
            owner.authenticated = timestamp
        elif event == "generation_end":
            _require(
                all(path.ended is not None for path in owner.paths.values()),
                "unjoined_path",
            )
            owner.ended = timestamp
        elif event == "path_start":
            path_id = row["path"]
            address, port = _socket_address(row["destination"])
            _require(
                _count(path_id)
                and path_id > 0
                and path_id not in path_ids
                and address == ingress
                and port in ports,
                "path_identity",
            )
            path_ids.add(path_id)
            owner.paths[path_id] = _Path(port, timestamp)
        elif event == "path_end":
            path_id = row["path"]
            _require(_count(path_id) and path_id in owner.paths, "path_identity")
            path = owner.paths[path_id]
            _require(path.ended is None and timestamp >= path.started, "path_lifecycle")
            path.ended = timestamp
        elif event == "udp_registered":
            _socket_address(row["source"])
            _require(owner.authenticated is not None, "unauthenticated_source")
            owner.sources.setdefault(row["source"], timestamp)
    _require(
        bool(generations)
        and all(owner.ended is not None for owner in generations.values()),
        "unjoined_generation",
    )
    return generations


def _origin_udp_uploads(driver_manifest, origins, receipt_identity, scope):
    _require(
        receipt_identity is True and set(origins) == {"hit", "miss"}, "origin_identity"
    )
    declared = driver_manifest.get("fullFlows")
    _require(isinstance(declared, list) and len(declared) == 64, "workload_flows")
    expected = {
        flow["flow"]: flow["cnBranch"]
        for flow in declared
        if flow.get("family") == "udp" and flow.get("direction") == "up"
    }
    _require(
        len(expected) == 8 and list(expected.values()).count("miss") == 4,
        "workload_flows",
    )
    rows = {}
    for branch, receipt in origins.items():
        _require(
            receipt.get("sealed") is True
            and receipt.get("state") == "sealed"
            and receipt.get("schema_version") == 1
            and receipt.get("run_id") == scope["runID"]
            and receipt.get("window_id") == scope["windowID"]
            and receipt.get("mode") == scope["processingMode"]
            and receipt.get("allowed_branch") == branch
            and receipt.get("preflight_only") is False
            and receipt.get("in_flight") == 0
            and isinstance(receipt.get("flows"), list)
            and _count(receipt.get("max_sequence"), maximum=(1 << 32) - 1),
            "unsealed_origin",
        )
        for row in receipt["flows"]:
            flow = row.get("flow")
            if expected.get(flow) != branch:
                continue
            _require(
                flow not in rows
                and row.get("family") == "udp"
                and row.get("direction") == "up"
                and row.get("branch") == branch
                and _count(row.get("accepted"))
                and row["accepted"] > 0
                and row.get("completed")
                == row.get("unique_sequences")
                == row["accepted"]
                and _count(row.get("active_rx_bytes"))
                and row["active_rx_bytes"] >= 1200
                and all(
                    row.get(key) == 0
                    for key in (
                        "in_flight",
                        "incomplete",
                        "duplicates",
                        "invalid_bodies",
                        "invalid_stages",
                        "source_mismatches",
                    )
                ),
                "origin_udp_flow",
            )
            rows[flow] = (branch, receipt["max_sequence"])
    _require(set(rows) == set(expected), "origin_udp_flow")
    return {
        flow: maximum for flow, (branch, maximum) in rows.items() if branch == "miss"
    }


def _generation_port(generations, source, send, ack):
    # Treat a retiring path as possible until its driver has joined. Every
    # possible owner throughout the send-to-ACK interval must lead to one port.
    possible = [
        (key, owner)
        for key, owner in generations.items()
        if source in owner.sources
        and owner.sources[source] <= ack
        and owner.ended >= send
    ]
    if len(possible) != 1:
        return None
    key, owner = possible[0]
    if owner.sources[source] > send or owner.ended < ack:
        return None

    paths = sorted(
        (
            path
            for path in owner.paths.values()
            if path.started <= ack and path.ended >= send
        ),
        key=lambda path: path.started,
    )
    candidates = {path.port for path in paths}
    if len(candidates) != 1:
        return None
    frontier = send
    for path in paths:
        if path.started > frontier:
            return None
        frontier = max(frontier, path.ended)
    if frontier < ack:
        return None
    return key, candidates.pop()


def _ack_ports(
    record,
    manifest,
    scope,
    generations,
    uploads,
    observed_ports,
    *,
    clock=_CLOCK,
    source_port_base=54000,
):
    if manifest.get("path") == OPENWRT_PACKET_PATH:
        client = _map(_map(record.get("linuxGuest")).get("driver"))
    else:
        client = _map(_map(record.get("driver")).get("client"))
    witness = _map(client.get("nativeHopAckWitness"))
    samples = witness.get("samples")
    _require(
        client.get("status") == "MEASURED"
        and client.get("formalWindow") is True
        and client.get("windowID") == scope["windowID"]
        and _same_scope(witness, scope)
        and witness.get("schemaVersion") == 1
        and witness.get("clock") == clock
        and witness.get("observerJoined") is True
        and witness.get("scope") == "miss-up"
        and witness.get("sendTimestampBasis") == "before-successful-native-send"
        and witness.get("ackTimestampBasis")
        == "after-validation-of-first-origin-business-ack"
        and _count(witness.get("timestampErrors"))
        and witness["timestampErrors"] == 0
        and isinstance(samples, list)
        and 0 < len(samples) <= _MAX_ACK_SAMPLES,
        "ack_receipt_scope",
    )
    fixture = manifest.get("fixtureClientIPv4")
    _require(fixture == "198.18.0.2", "client_address")
    seen = set()
    proven = {}
    for sample in samples:
        flow, sequence, source, send, ack = (
            sample.get(key) for key in ("flow", "sequence", "source", "sendNS", "ackNS")
        )
        _require(
            _count(flow, maximum=63)
            and flow in uploads
            and _count(sequence, maximum=(1 << 32) - 1)
            and sequence < uploads[flow]
            and (flow, sequence) not in seen
            and source == f"{fixture}:{source_port_base + flow}"
            and _count(send)
            and send > 0
            and sample.get("sendInActive") is True,
            "ack_sample",
        )
        seen.add((flow, sequence))
        if ack is None:
            _require(sample.get("ackInActive") is None, "ack_sample")
            continue
        _require(
            _count(ack) and ack > send and type(sample.get("ackInActive")) is bool,
            "ack_sample",
        )
        if sample["ackInActive"] is not True:
            continue
        identity = _generation_port(generations, source, send, ack)
        if identity is None:
            continue
        generation, port = identity
        if port in observed_ports:
            ports = proven.setdefault(generation, {})
            ports[port] = ports.get(port, 0) + 1
    return proven


def verify_native_hop_business(
    root,
    record,
    driver_manifest,
    public_manifest,
    verified_origins,
    origin_receipt_identity,
):
    """Return only the bounded joined proof, never paths, tuples or ACK records."""
    scope = {}
    router = public_manifest.get("packetPath") == OPENWRT_PACKET_PATH
    source = ROUTER_SOURCE if router else SOURCE
    try:
        scope, candidates = _scope(record, driver_manifest, public_manifest, router)
        owners = _map(record.get("origins"))
        _require(
            set(owners) == {"hit", "miss"}
            and all(
                _map(owner).get("started") is True and owner.get("joined") is True
                for owner in owners.values()
            ),
            "origin_owners",
        )
        ingress, observed = _peer(record, driver_manifest, scope, candidates, router)
        path_receipt = (
            _router_owner(record, scope)
            if router
            else _client_owner(record, scope, ingress, candidates)
        )
        generations = _read_generations(
            read_owned_paths(root), path_receipt, ingress, candidates
        )
        uploads = _origin_udp_uploads(
            driver_manifest, verified_origins, origin_receipt_identity, scope
        )
        paths = _ack_ports(
            record, driver_manifest, scope, generations, uploads, observed
        )
        proofs = [
            {"generation": generation, "acceptedSamplesByPort": counts}
            for generation, counts in paths.items()
            if len(counts) >= 2
        ]
        _require(bool(proofs), "no_unambiguous_cross_port_business")
    except (
        OSError,
        TypeError,
        ValueError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as error:
        return {
            **scope,
            "schemaVersion": 1,
            "source": source,
            "coreFeature": CORE_FEATURE,
            "status": "UNKNOWN",
            "businessAcrossHops": None,
            "reason": str(error)
            if isinstance(error, _Unqualified)
            else "receipt_unavailable",
        }
    return {
        **scope,
        "schemaVersion": 1,
        "source": source,
        "coreFeature": CORE_FEATURE,
        "peerCounterBasis": ROUTER_COUNTER_BASIS if router else PEER_COUNTER_BASIS,
        "status": "PASS",
        "businessAcrossHops": True,
        "observerJoined": True,
        "coverage": "existing validated UDP-up business only",
        **({"actualTrafficPorts": sorted(observed)} if router else {}),
        "generationProofs": proofs,
    }
