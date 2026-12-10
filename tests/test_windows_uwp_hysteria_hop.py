"""Offline Windows QPC, Session Host and pre-NAT receipt tests."""

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from container_benchmark import windows_uwp_hysteria_hop as hop
from container_benchmark.mac_full_collect import hop_business_evidence
from container_benchmark.windows_uwp_compound import (
    _published_report,
    _stopped_hop_receipt,
)


def vector(profile, mode):
    candidates, _ = hop.RECIPES[profile]
    source = "198.18.0.2:37004"
    manifest = {
        "runID": "a" * 32,
        "windowID": "w" + "b" * 32,
        "profileID": profile,
        "mode": mode,
        "acceptanceWindowID": f"{profile}::{mode}",
        "path": "windows-uwp",
        "preflightOnly": False,
        "nativeHopAckWitness": True,
        "fixtureClientIPv4": "198.18.0.2",
        "fullFlows": [
            {
                "flow": flow,
                "family": "udp" if flow < 8 else "https-h1",
                "direction": "up",
                "cnBranch": "hit" if flow < 4 else "miss",
            }
            for flow in range(64)
        ],
    }
    scope = hop.scope_for(manifest)
    events = [
        (1, "generation_start", {"peer": hop.PEER}),
        (2, "path_start", {"path": 1, "destination": f"{hop.PEER}:{candidates[0]}"}),
        (3, "authenticated", {}),
        (4, "udp_registered", {"source": source}),
        (10, "path_start", {"path": 2, "destination": f"{hop.PEER}:{candidates[1]}"}),
        (14, "path_end", {"path": 1}),
        (30, "path_end", {"path": 2}),
        (31, "generation_end", {}),
    ]
    raw = b"".join(
        json.dumps(dict(timeNS=time, event=event, generation=1, **fields)).encode()
        + b"\n"
        for time, event, fields in events
    )
    envelope = {
        **scope,
        "schemaVersion": 1,
        "clock": "QPC",
        "peerIPv4": hop.PEER,
        "candidatePorts": list(candidates),
        "sessionHostPID": 31,
        "rowCount": len(events),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "receiptBase64": base64.b64encode(raw).decode(),
    }
    ack = {
        **scope,
        "schemaVersion": 1,
        "clock": "QPC",
        "scope": "miss-up",
        "observerJoined": True,
        "timestampErrors": 0,
        "sendTimestampBasis": "before-successful-native-send",
        "ackTimestampBasis": "after-validation-of-first-origin-business-ack",
        "samples": [
            {
                "flow": 4,
                "sequence": sequence,
                "source": source,
                "sendNS": send,
                "ackNS": receive,
                "sendInActive": True,
                "ackInActive": True,
            }
            for sequence, send, receive in ((0, 5, 7), (128, 16, 17))
        ],
    }
    report = {
        "generatorExitCode": 0,
        "driverProcess": {"joined": True},
        "peer": {
            "joined": True,
            "identityVerified": True,
            "profileID": profile,
            "peerIPv4": hop.PEER,
            "candidatePorts": list(candidates),
            "hopWitness": {
                "observation": hop.COUNTER_BASIS,
                "destination_port_packets": {
                    str(port): int(port in candidates[:2]) for port in candidates
                },
                "observedPorts": list(candidates[:2]),
            },
        },
        "driver": {
            "nativeIO": {"joined": True},
            "client": {
                "status": "MEASURED",
                "formalWindow": True,
                "windowID": scope["windowID"],
                "nativeHopAckWitness": ack,
            },
        },
        "origins": {
            branch: {"joined": True, "started": True} for branch in ("hit", "miss")
        },
    }
    origins = {
        branch: {
            "sealed": True,
            "state": "sealed",
            "schema_version": 1,
            "run_id": scope["runID"],
            "window_id": scope["windowID"],
            "mode": mode,
            "allowed_branch": branch,
            "preflight_only": False,
            "in_flight": 0,
            "max_sequence": 4096,
            "flows": [
                {
                    "flow": flow,
                    "family": "udp",
                    "direction": "up",
                    "branch": branch,
                    "accepted": 2,
                    "completed": 2,
                    "unique_sequences": 2,
                    "active_rx_bytes": 2400,
                    "in_flight": 0,
                    "incomplete": 0,
                    "duplicates": 0,
                    "invalid_bodies": 0,
                    "invalid_stages": 0,
                    "source_mismatches": 0,
                }
                for flow in range(start, start + 4)
            ],
        }
        for branch, start in (("hit", 0), ("miss", 4))
    }
    return scope, manifest, raw, envelope, ack, report, origins


def line(receipt):
    return hop.PREFIX + json.dumps(receipt).encode() + b"\n"


class WindowsHysteriaHopTests(unittest.TestCase):
    def test_read_waits_for_normal_stop_and_exact_owner_exit(self):
        scope, *_ = vector("hysteria2-native-hop", "mixed")
        owner = {"sessionHost": {"pid": 31}}
        report = {
            **{
                key: {"data": {"status": value}}
                for key, value in (
                    ("providerBefore", "disconnected"),
                    ("providerStart", "connected"),
                    ("sessionAtStartVpn", "connected"),
                    ("sessionAtEndVpn", "connected"),
                    ("providerAfter", "disconnected"),
                )
            },
            "providerStop": {"exit": 0},
            "sessionAtStart": owner,
            "sessionAtEnd": owner,
            "hostResourcesAfter": {"processes": []},
            "ras": [
                {"event": 20225, "rasId": "owned", "reason": None},
                {"event": 20226, "rasId": "owned", "reason": 631},
            ],
        }
        path = Path("windows-vpn-session.log")
        boundary = hop.LogBoundary(None, 0, b"")
        with patch(
            "container_benchmark.windows_uwp_hysteria_hop.read_stopped_log"
        ) as read:
            for mutation in (
                {"providerStop": {"exit": 1}},
                {"hostResourcesAfter": {"processes": [{"pid": 31}]}},
                {"sessionAtEnd": {"sessionHost": {"pid": 32}}},
            ):
                with self.assertRaisesRegex(RuntimeError, "joined Session Host"):
                    _stopped_hop_receipt(report | mutation, path, boundary, scope)
            read.assert_not_called()
            _stopped_hop_receipt(report, path, boundary, scope)
            read.assert_called_once_with(path, boundary, scope, 31)

    def test_exact_two_profiles_and_both_modes_can_qualify_same_generation(self):
        for profile in sorted(hop.RECIPES):
            for mode in ("js", "mixed"):
                with (
                    self.subTest(profile=profile, mode=mode),
                    tempfile.TemporaryDirectory() as root,
                ):
                    scope, manifest, raw, receipt, _, report, origins = vector(
                        profile, mode
                    )
                    path = Path(root) / "windows-vpn-session.log"
                    path.write_bytes(line(receipt))
                    marker = hop.mark_log(path)
                    with path.open("ab") as file:
                        file.write(b"same session stopped\n" + line(receipt))
                    decoded = hop.read_stopped_log(path, marker, scope, 31)
                    self.assertEqual(decoded[0], raw)
                    proof = hop.audit_business(decoded, report, manifest, origins, True)
                    self.assertEqual(proof["status"], "PASS")
                    self.assertEqual(len(proof["generationProofs"]), 1)
                    self.assertEqual(
                        set(proof["generationProofs"][0]["acceptedSamplesByPort"]),
                        set(hop.RECIPES[profile][0][:2]),
                    )
                    report["peer"]["hopBusiness"] = proof
                    public = {
                        "packetPath": "windows-uwp",
                        "profileID": profile,
                        "windowID": scope["acceptanceWindowID"],
                        "processingMode": mode,
                    }
                    self.assertTrue(
                        hop_business_evidence(report["peer"], manifest, public)
                    )
                    report["peer"]["hopBusiness"]["source"] = (
                        "owned-server-application-port-accounting-v1"
                    )
                    self.assertIsNone(
                        hop_business_evidence(report["peer"], manifest, public)
                    )
                    self.assertNotIn(
                        "nativeHopAckWitness",
                        _published_report(report)["driver"]["client"],
                    )

    def test_receipt_rejects_wrong_owner_scope_clock_torn_and_duplicate(self):
        scope, _, _, valid, _, _, _ = vector("hysteria2-native-hop", "js")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "windows-vpn-session.log"
            for payload in (
                line(valid | {"sessionHostPID": 32}),
                line(valid | {"clock": "CLOCK_MONOTONIC"}),
                line(valid | {"runID": "c" * 32}),
                line(valid | {"sha256": "0" * 64}),
                line(valid) + line(valid),
                line(valid)[:-1],
            ):
                with self.subTest(payload=payload[:60]):
                    path.write_bytes(b"start\n")
                    marker = hop.mark_log(path)
                    with path.open("ab") as file:
                        file.write(payload)
                    with self.assertRaises(ValueError):
                        hop.read_stopped_log(path, marker, scope, 31)
            path.write_bytes(b"original\n")
            marker = hop.mark_log(path)
            path.write_bytes(b"replaced\n" + line(valid))
            with self.assertRaisesRegex(ValueError, "changed_session_log"):
                hop.read_stopped_log(path, marker, scope, 31)

    def test_counter_presence_cannot_replace_origin_ack_or_resolve_ambiguous_paths(
        self,
    ):
        for change in ("clock", "source", "overlap", "origin", "counter"):
            with self.subTest(change=change):
                _, manifest, raw, receipt, ack, report, origins = vector(
                    "hysteria2-native-hop", "js"
                )
                identity = True
                if change == "clock":
                    ack["clock"] = "CLOCK_MONOTONIC"
                elif change == "source":
                    ack["samples"][1]["source"] = "198.18.0.2:54004"
                elif change == "overlap":
                    ack["samples"][1]["sendNS"] = 12
                elif change == "origin":
                    identity = False
                else:
                    report["peer"]["hopWitness"]["observedPorts"] = [25020]
                self.assertEqual(
                    hop.audit_business(
                        (raw, receipt), report, manifest, origins, identity
                    )["status"],
                    "UNKNOWN",
                )
