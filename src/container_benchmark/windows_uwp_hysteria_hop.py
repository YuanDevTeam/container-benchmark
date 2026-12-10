"""Join the fixed post-Stop Windows HY2 receipt to actual timed origin ACKs."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .mac_full_inputs import WINDOWS_UDP_SOURCE_BASE
from .mac_full_plan import WINDOWS_PACKET_PATH
from .mac_native_hop import (
    CORE_FEATURE,
    PROFILES,
    _ack_ports,
    _origin_udp_uploads,
    _read_generations,
    _require,
    _unique_pairs,
    _Unqualified,
)
from .port_budget import validate_profile_ports
from .pressure_catalog import catalogue
from .windows_uwp_docker_net import PEER

COUNTER_BASIS = "windows-uwp-pre-nat-udp-counter-delta-v1"
RECIPES = {
    name: (validate_profile_ports(catalogue()[name]), name.endswith("-salamander"))
    for name in sorted(PROFILES)
}

SOURCE = "owned-windows-uwp-hy2-path-origin-ack-v1"
PREFIX = b"hy2 hop witness: "
LOG_LIMIT = 1 << 20
TAIL_GUARD = 256
FIELDS = {
    "schemaVersion",
    "clock",
    "peerIPv4",
    "candidatePorts",
    "sessionHostPID",
    "rowCount",
    "sha256",
    "receiptBase64",
}


def scope_for(manifest):
    profile = manifest["profileID"]
    mode = manifest["mode"]
    run = manifest["runID"]
    window = manifest["windowID"]
    acceptance = f"{profile}::{mode}"
    _require(
        profile in RECIPES
        and mode in ("js", "mixed")
        and manifest.get("path") == WINDOWS_PACKET_PATH
        and manifest.get("preflightOnly") is False
        and manifest.get("nativeHopAckWitness") is True
        and manifest.get("acceptanceWindowID") == acceptance
        and re.fullmatch(r"[0-9a-f]{32}", run) is not None
        and re.fullmatch(r"w[0-9a-f]{32}", window) is not None,
        "windows_hop_scope",
    )
    return {
        "runID": run,
        "windowID": window,
        "acceptanceWindowID": acceptance,
        "profileID": profile,
        "processingMode": mode,
    }


@dataclass(frozen=True)
class LogBoundary:
    identity: tuple[int, int] | None
    offset: int
    guard: bytes


def _log_stat(info):
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_ino > 0
        and not getattr(info, "st_file_attributes", 0) & 0x400
        and info.st_size <= LOG_LIMIT,
        "fixed_session_log",
    )
    return info.st_dev, info.st_ino


def mark_log(path):
    """Remember the owned log identity and byte boundary before starting the VPN."""
    path = Path(path)
    _require(path.name == "windows-vpn-session.log", "fixed_session_log")
    try:
        expected = _log_stat(path.lstat())
    except FileNotFoundError:
        return LogBoundary(None, 0, b"")
    with path.open("rb") as stream:
        observed = os.fstat(stream.fileno())
        _require(_log_stat(observed) == expected, "changed_session_log")
        offset = observed.st_size
        stream.seek(max(0, offset - TAIL_GUARD))
        guard = stream.read(min(offset, TAIL_GUARD))
        _require(len(guard) == min(offset, TAIL_GUARD), "changed_session_log")
    return LogBoundary(expected, offset, guard)


def read_stopped_log(path, marker, scope, pid):
    """Read exactly one same-owner record appended after the saved byte boundary."""
    path = Path(path)
    _require(path.name == "windows-vpn-session.log", "fixed_session_log")
    expected = _log_stat(path.lstat())
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        _require(
            _log_stat(before) == expected
            and marker.identity in (None, expected)
            and marker.offset <= before.st_size,
            "changed_session_log",
        )
        stream.seek(marker.offset - len(marker.guard))
        _require(stream.read(len(marker.guard)) == marker.guard, "changed_session_log")
        data = stream.read(LOG_LIMIT + 1)
        after = os.fstat(stream.fileno())
        _require(
            _log_stat(after) == expected == _log_stat(path.lstat())
            and before.st_size == after.st_size == marker.offset + len(data),
            "changed_session_log",
        )
    # Exclude a partial line that started before this exact window.
    if marker.guard and not marker.guard.endswith(b"\n"):
        data = data.partition(b"\n")[2]
    _require(bool(data) and data.endswith(b"\n"), "missing_or_torn_hop_log")
    lines = [
        line[len(PREFIX) :] for line in data.splitlines() if line.startswith(PREFIX)
    ]
    _require(len(lines) == 1, "missing_or_duplicate_hop_log")
    receipt = json.loads(lines[0], object_pairs_hook=_unique_pairs)
    candidates, _ = RECIPES[scope["profileID"]]
    _require(
        isinstance(receipt, dict)
        and set(receipt) == set(scope) | FIELDS
        and all(receipt.get(key) == value for key, value in scope.items())
        and type(receipt["schemaVersion"]) is int
        and receipt["schemaVersion"] == 1
        and receipt["clock"] == "QPC"
        and receipt["peerIPv4"] == PEER
        and receipt["candidatePorts"] == list(candidates)
        and type(pid) is int
        and pid > 0
        and type(receipt["sessionHostPID"]) is int
        and receipt["sessionHostPID"] == pid
        and type(receipt["rowCount"]) is int
        and 1 <= receipt["rowCount"] <= 4096
        and isinstance(receipt["receiptBase64"], str)
        and isinstance(receipt["sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", receipt["sha256"]) is not None,
        "windows_hop_log_scope",
    )
    raw = base64.b64decode(receipt.pop("receiptBase64"), validate=True)
    _require(
        raw.endswith(b"\n")
        and raw.count(b"\n") == receipt["rowCount"]
        and hashlib.sha256(raw).hexdigest() == receipt["sha256"],
        "windows_hop_log_payload",
    )
    return raw, receipt


def audit_business(raw_receipt, report, manifest, origins, origin_identity):
    scope = scope_for(manifest)
    summary = {
        **scope,
        "schemaVersion": 1,
        "source": SOURCE,
        "coreFeature": CORE_FEATURE,
        "peerCounterBasis": COUNTER_BASIS,
    }
    try:
        raw, receipt = raw_receipt
        _require(
            report.get("generatorExitCode") == 0
            and report["driverProcess"].get("joined") is True
            and report["driver"]["nativeIO"].get("joined") is True,
            "windows_hop_generator_owner",
        )
        peer = report["peer"]
        hop = peer["hopWitness"]
        candidates, _ = RECIPES[scope["profileID"]]
        counts = hop["destination_port_packets"]
        observed = hop["observedPorts"]
        _require(
            peer.get("identityVerified") is True
            and peer.get("joined") is True
            and peer.get("profileID") == scope["profileID"]
            and peer.get("peerIPv4") == PEER
            and peer.get("candidatePorts") == list(candidates)
            and hop.get("observation") == COUNTER_BASIS
            and set(counts) == {str(port) for port in candidates}
            and all(type(value) is int and value >= 0 for value in counts.values())
            and observed == [port for port in candidates if counts[str(port)] > 0]
            and len(observed) >= 2,
            "windows_hop_peer_counters",
        )
        owners = report["origins"]
        _require(
            set(owners) == {"hit", "miss"}
            and all(
                row.get("started") is True and row.get("joined") is True
                for row in owners.values()
            ),
            "windows_hop_origin_owners",
        )
        generations = _read_generations(raw, receipt, PEER, candidates)
        uploads = _origin_udp_uploads(manifest, origins, origin_identity, scope)
        samples = _ack_ports(
            report,
            manifest,
            scope,
            generations,
            uploads,
            observed,
            clock="QPC",
            source_port_base=WINDOWS_UDP_SOURCE_BASE,
        )
        proofs = [
            {"generation": generation, "acceptedSamplesByPort": counts}
            for generation, counts in samples.items()
            if len(counts) >= 2
        ]
        _require(bool(proofs), "no_unambiguous_cross_port_business")
    except (
        OSError,
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
        OverflowError,
    ) as error:
        return summary | {
            "status": "UNKNOWN",
            "businessAcrossHops": None,
            "reason": str(error)
            if isinstance(error, _Unqualified)
            else "receipt_unavailable",
        }
    return summary | {
        "status": "PASS",
        "businessAcrossHops": True,
        "observerJoined": True,
        "coverage": "existing validated UDP-up business only",
        "generationProofs": proofs,
        "pathReceiptSHA256": receipt["sha256"],
        "sessionHostPID": receipt["sessionHostPID"],
    }
