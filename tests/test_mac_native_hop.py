"""Synthetic proof vectors for the Apple Container HY2 hop evidence gate."""

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark import mac_full_peer
from container_benchmark.mac_full_collect import hop_business_evidence
from container_benchmark.mac_native_hop import (
    CORE_FEATURE,
    PATH_RECEIPT,
    PROFILES,
    verify_native_hop_business,
)

PEER = "192.168.64.6"
CLIENT = "198.18.0.2"
SOURCE = CLIENT + ":54004"


class NativeHopProofTests(unittest.TestCase):
    def test_mac_counters_use_the_owned_profile_guest(self):
        name = "hysteria2-native-hop"
        guest = SimpleNamespace(root=Path("/pressure-peers/profiles") / name)
        owner = SimpleNamespace(apple_container=True, root=guest.root, guest=guest)
        peer = {"_identityOwner": owner, "_identityRecord": {}}
        profile = SimpleNamespace(name=name, case={"id": name})
        identity = {
            "runID": "run",
            "windowID": "window",
            "kind": "mac",
            "verified": True,
        }
        for phase in ("before", "after"):
            counters = {"status": "PASS", "destination_port_packets": {25020: 7}}
            with patch.object(
                mac_full_peer, "collect_hop_witness", return_value=counters
            ) as read:
                mac_full_peer.observe_macos_hop_ports(
                    peer, profile, {**identity, "phase": phase}
                )
            read.assert_called_once_with(guest, profile.case, mac_boundary=phase)
            record = peer["_identityRecord"]["macHopPortSnapshots"][phase]
            self.assertEqual(record["windowID"], "window")
            self.assertEqual(record["phase"], phase)
            self.assertEqual(record["destination_port_packets"], {25020: 7})

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.profile = "hysteria2-native-hop"
        first, second, *_ = PROFILES[self.profile]
        self.scope = {
            "runID": "1" * 32,
            "windowID": "w" + "2" * 32,
            "acceptanceWindowID": self.profile + "::js",
            "profileID": self.profile,
            "processingMode": "js",
        }
        self.public = {
            "profileID": self.profile,
            "windowID": self.scope["acceptanceWindowID"],
            "processingMode": "js",
        }
        ids = {key: self.scope[key] for key in ("runID", "windowID")}
        self.manifest = {
            **ids,
            "profileID": self.profile,
            "acceptanceWindowID": self.scope["acceptanceWindowID"],
            "mode": "js",
            "expectedOriginSourceIPv4ByBranch": {"hit": PEER, "miss": PEER},
            "preflightOnly": False,
            "nativeHopAckWitness": True,
            "fixtureClientIPv4": CLIENT,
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
        ports = list(PROFILES[self.profile])
        observed = {port: int(port in (first, second)) for port in ports}
        epoch = {"pid": 31, "processStartSeconds": 59, "processStartMicroseconds": 12}
        binary = "a" * 64
        self.ack = {
            **self.scope,
            "schemaVersion": 1,
            "scope": "miss-up",
            "clock": "CLOCK_MONOTONIC",
            "sendTimestampBasis": "before-successful-native-send",
            "ackTimestampBasis": "after-validation-of-first-origin-business-ack",
            "observerJoined": True,
            "timestampErrors": 0,
            "samples": [
                {
                    "flow": 4,
                    "sequence": sequence,
                    "source": SOURCE,
                    "sendNS": sent,
                    "ackNS": received,
                    "sendInActive": True,
                    "ackInActive": True,
                }
                for sequence, sent, received in [(0, 5, 7), (128, 16, 17)]
            ],
        }
        self.client = {
            **self.scope,
            "schemaVersion": 1,
            "peerIPv4": PEER,
            "candidatePorts": ports,
            "sourceFile": PATH_RECEIPT,
            "clock": "CLOCK_MONOTONIC",
            "observerJoined": True,
            "owned": True,
            "stopped": True,
            "provider": epoch,
        }
        self.record = {
            "candidatePorts": ports,
            "preflightOnly": False,
            "executionStatus": "MEASURED",
            "networkExecuted": True,
            "serverTopology": {"backend": "apple-container", "peerIngressIPv4": PEER},
            "isolation": {"restored": True},
            "inputVerification": {"before": True, "after": True},
            "identityVerification": {"freshExtension": True, "nativeTunVerified": True},
            "build": {"record": {"hy2HopWitnessFeature": CORE_FEATURE}},
            "origins": {
                branch: {"started": True, "joined": True} for branch in ("hit", "miss")
            },
            "peer": {
                "peerIngressIPv4": PEER,
                "peerSourceIPv4": PEER,
                "identityVerified": True,
                "status": "PASS",
                "joined": True,
                "environment": {
                    "server": {
                        "peer": "Hysteria2",
                        "official_release_binary": True,
                        "architecture": "linux-arm64",
                        "binary_sha256": binary,
                    }
                },
                "identity": {
                    "expected": {"serverArtifactSHA256": binary},
                    "windows": {
                        f"mac:{ids['runID']}:{ids['windowID']}": {
                            phase + "Verification": {
                                **ids,
                                "kind": "mac",
                                "phase": phase,
                                "verified": True,
                            }
                            for phase in ("before", "after")
                        }
                    },
                },
                "hopWitness": {"status": "PASS", "destination_port_packets": observed},
                "macHopPortSnapshots": {
                    phase: {
                        **ids,
                        "kind": "mac",
                        "phase": phase,
                        "status": "PASS" if phase == "after" else "FAIL_WITNESS",
                        "destination_port_packets": observed.copy()
                        if phase == "after"
                        else dict.fromkeys(ports, 0),
                    }
                    for phase in ("before", "after")
                },
            },
            "driver": {
                "networkExtension": {
                    **epoch,
                    "freshWindow": True,
                    "joined": True,
                    "disconnected": True,
                    "forcedTermination": False,
                },
                "coreLifecycle": {"stopOK": True, "destroyOK": True},
                "nativeIO": {"joined": True},
                "tun": {"kind": "macos-ne-utun"},
                "client": {
                    "status": "MEASURED",
                    "formalWindow": True,
                    "windowID": ids["windowID"],
                    "nativeHopAckWitness": self.ack,
                },
            },
            "driverProcess": {"joined": True},
            "hy2HopClientWitness": self.client,
        }
        self.origins = {
            branch: {
                "schema_version": 1,
                "state": "sealed",
                "sealed": True,
                "run_id": ids["runID"],
                "window_id": ids["windowID"],
                "mode": "js",
                "allowed_branch": branch,
                "preflight_only": False,
                "in_flight": 0,
                "max_sequence": 262144,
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
                        "incomplete": 0,
                        "in_flight": 0,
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
        self.events = [
            self.event(1, "generation_start", peer=PEER),
            self.event(2, "path_start", path=1, destination=f"{PEER}:{first}"),
            self.event(3, "authenticated"),
            self.event(4, "udp_registered", source=SOURCE),
            self.event(10, "path_start", path=2, destination=f"{PEER}:{second}"),
            self.event(14, "path_end", path=1),
            self.event(30, "path_end", path=2),
            self.event(31, "generation_end"),
        ]
        self.write_events()

    @staticmethod
    def event(time_ns, kind, *, generation=1, **fields):
        return {"timeNS": time_ns, "event": kind, "generation": generation, **fields}

    def write_events(self):
        path = self.root / PATH_RECEIPT
        data = b"".join(json.dumps(event).encode() + b"\n" for event in self.events)
        path.write_bytes(data)
        path.chmod(0o600)
        self.client["sha256"] = hashlib.sha256(data).hexdigest()

    def qualify(self):
        return verify_native_hop_business(
            self.root, self.record, self.manifest, self.public, self.origins, True
        )

    def assert_unknown(self, reason):
        proof = self.qualify()
        self.assertEqual(proof["status"], "UNKNOWN")
        self.assertIsNone(proof["businessAcrossHops"])
        self.assertEqual(proof["reason"], reason)

    def test_first_status_one_acks_prove_two_ports_on_the_same_generation(self):
        proof = self.qualify()
        self.assertEqual(proof["status"], "PASS")
        self.assertTrue(proof["businessAcrossHops"])
        self.assertEqual(
            proof["generationProofs"],
            [{"generation": 1, "acceptedSamplesByPort": {25020: 1, 25021: 1}}],
        )
        self.record["peer"]["hopBusiness"] = proof
        self.assertTrue(
            hop_business_evidence(self.record["peer"], self.manifest, self.public)
        )

    def test_old_and_new_ports_during_grace_are_ambiguous(self):
        self.ack["samples"][1]["sendNS"] = 13
        self.assert_unknown("no_unambiguous_cross_port_business")

    def test_path_gap_cannot_be_spanned_even_when_the_port_is_unchanged(self):
        self.events[6:6] = [
            self.event(16, "path_end", path=2),
            self.event(18, "path_start", path=3, destination=f"{PEER}:25021"),
        ]
        self.events[8]["path"] = 3
        self.ack["samples"][1].update(sendNS=15, ackNS=20)
        self.write_events()
        self.assert_unknown("no_unambiguous_cross_port_business")

    def test_ports_from_two_distinct_generations_cannot_be_combined(self):
        self.events[4:6] = []
        self.events[4]["path"] = 1
        self.events += [
            self.event(33, "generation_start", generation=2, peer=PEER),
            self.event(
                34, "path_start", generation=2, path=3, destination=f"{PEER}:25021"
            ),
            self.event(35, "authenticated", generation=2),
            self.event(36, "udp_registered", generation=2, source=SOURCE),
            self.event(40, "path_end", generation=2, path=3),
            self.event(41, "generation_end", generation=2),
        ]
        self.ack["samples"][1].update(sendNS=37, ackNS=38)
        self.write_events()
        self.assert_unknown("no_unambiguous_cross_port_business")

    def test_ack_during_drain_cannot_prove_the_second_port(self):
        self.ack["samples"][1]["ackInActive"] = False
        self.assert_unknown("no_unambiguous_cross_port_business")

    def test_unsealed_origin_and_receipt_replay_stay_unknown(self):
        self.origins["miss"]["sealed"] = False
        self.assert_unknown("unsealed_origin")
        self.origins["miss"]["sealed"] = True
        self.ack["windowID"] = "w" + "3" * 32
        self.assert_unknown("ack_receipt_scope")

    def test_non_owner_mode_and_missing_nft_port_stay_unknown(self):
        (self.root / PATH_RECEIPT).chmod(0o644)
        self.assert_unknown("path_receipt_owner")
        (self.root / PATH_RECEIPT).chmod(0o600)
        snapshots = self.record["peer"]["macHopPortSnapshots"]
        snapshots["after"]["destination_port_packets"].pop(25021)
        self.assert_unknown("peer_port_counters")

    def test_late_peer_counters_cannot_supply_a_mac_window_port(self):
        snapshots = self.record["peer"]["macHopPortSnapshots"]
        snapshots["after"]["destination_port_packets"][25021] = 0
        snapshots["after"]["status"] = "FAIL_WITNESS"
        self.assert_unknown("peer_port_counters")
