"""Resource-free Linux comparison contracts and provenance checks."""

import tomllib
import unittest
from copy import deepcopy
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from container_benchmark import mac_full_linux_reference as subject
from container_benchmark import mac_full_runtime
from container_benchmark.mac_http_h2_source import REGISTRY, VERSION


class LinuxReferenceTests(unittest.TestCase):
    def test_split_origin_udp_receipt_requires_the_observed_branch_port_and_rule(self):
        ip = "192.168.8.242"
        payload = f"((Network,udp),(IPCIDR,{ip}/32),(DstPort,28400-28463))"
        manifest = {
            "targets": [{"cnBranch": "miss", "ipv4": ip, "host": "miss.example"}],
            "origins": [{"cnBranch": "miss", "udpBasePort": 28400}],
            "udpBasePort": 28300,
            "fullFlows": [
                {
                    "family": "udp",
                    "flow": 60,
                    "cnBranch": "miss",
                    "associationDestinations": 64,
                }
            ],
            "proxyNodeName": "peer",
            "portRoutingWitnesses": {
                "udp": {"miss": {"rule": "AND", "rulePayload": payload}}
            },
        }
        connection = {
            "metadata": {
                "sourceIP": subject.CLIENT_ADDRESS,
                "sourcePort": 54060,
                "network": "udp",
                "destinationIP": ip,
                "destinationPort": 28463,
            },
            "chains": ["peer", "OTHER"],
            "rule": "AND",
            "rulePayload": payload.replace("),(", ") && ("),
        }
        self.assertTrue(subject._routing_connection(manifest, connection)["valid"])
        connection["rulePayload"] = connection["rulePayload"].replace("28400", "28300")
        self.assertFalse(subject._routing_connection(manifest, connection)["valid"])
        connection["metadata"]["destinationPort"] = 28300
        self.assertIsNone(subject._routing_connection(manifest, connection))
        samples = {}
        subject._unmatched_udp_sample(manifest, connection, samples)
        self.assertFalse(samples["miss"]["hostPresent"])
        self.assertEqual(samples["miss"]["groups"], ["OTHER"])
        connection["metadata"]["host"] = "unrecognized.example"
        subject._unmatched_udp_sample(manifest, connection, samples)
        self.assertFalse(samples["miss"]["hostPresent"])

    def test_reference_manifest_stages_guest_paths_on_a_windows_host(self):
        original = {"runID": "test-run", "windowID": "direct::mixed"}
        with patch.object(subject, "NATIVE_RUNTIME_ROOT", PureWindowsPath(r"\run")):
            prepared = subject._reference_guest_manifest(
                original, guest_mount="/run/benchmark/reference"
            )
        self.assertRegex(
            prepared["outputFile"], r"^/run/mac-full-reference-.+/driver\.json$"
        )
        self.assertRegex(
            prepared["measurementBarrierFile"],
            r"^/run/mac-full-reference-.+/prepared\.json$",
        )

    def test_cargo_package_matches_the_staged_load_generator(self):
        manifest = tomllib.loads((subject.FIXTURE / "Cargo.toml").read_text())
        name = manifest["package"]["name"]
        self.assertEqual(name, "vole-load-generator")
        self.assertEqual(subject.LOAD_GENERATOR_ARTIFACT, f"artifacts/{name}")

    def test_binding_rejects_even_matching_legacy_vendor_records(self):
        selected = {"kind": "vendor", "version": VERSION, "source": None}
        reference = {
            "sharedSources": {"full_client.rs": "c" * 64},
            "h2Source": selected,
            "stagedH2": {"guestPath": "/synthetic/vendor/h2"},
        }
        mac = {
            "fixtureSources": {"src/full_client.rs": "c" * 64},
            "h2Source": deepcopy(selected),
        }
        self.assertFalse(subject.bind_mac_build(reference, mac)["sameH2SourceAsMac"])
        official = {"kind": "registry", "version": VERSION, "source": REGISTRY}
        reference["h2Source"] = mac["h2Source"] = official
        self.assertFalse(subject.bind_mac_build(reference, mac)["sameH2SourceAsMac"])
        reference["stagedH2"] = None
        self.assertTrue(subject.bind_mac_build(reference, mac)["sameH2SourceAsMac"])
        other_registry = official | {"source": "registry+https://example.invalid"}
        reference["h2Source"] = mac["h2Source"] = other_registry
        self.assertFalse(subject.bind_mac_build(reference, mac)["sameH2SourceAsMac"])

    def test_raw_delivery_uses_each_directional_endpoint_and_observed_prefix(self):
        client = {
            "rawIO": {
                "actualSentBytes": 100,
                "actualReceivedBytes": 70,
                "activeSentBytes": 90,
                "activeReceivedBytes": 60,
                "sentPackets": 10,
                "receivedPackets": 7,
            },
            "payloadValid": False,
        }
        origin = {
            "rawIO": {
                "actualSentBytes": 80,
                "actualReceivedBytes": 90,
                "activeSentBytes": 70,
                "activeReceivedBytes": 80,
                "sentPackets": 8,
                "receivedPackets": 9,
            },
            "stageValid": False,
        }
        up = subject._directional_raw_io(client, origin, "up", udp=True)
        down = subject._directional_raw_io(client, origin, "down", udp=True)
        self.assertEqual((up["sentPackets"], up["receivedPackets"]), (10, 9))
        self.assertEqual((down["sentPackets"], down["receivedPackets"]), (8, 7))
        self.assertEqual(
            subject._delivery_totals([up, down]),
            {
                "actualSentBytes": 180,
                "actualReceivedBytes": 160,
                "activeSentBytes": 160,
                "activeReceivedBytes": 140,
                "deliveryRatio": 160 / 180,
            },
        )
        del origin["rawIO"]["actualReceivedBytes"]
        self.assertIsNone(subject._directional_raw_io(client, origin, "up", udp=True))

    def test_raw_reference_cannot_rerun_valid_or_adverse_measurements(self):
        for valid, stop in (
            (True, "valid-measurement-fixed"),
            (False, "raw-measurement-invalid"),
        ):
            with self.subTest(valid=valid):
                record = {}

                def measure(*_args, record=record, valid=valid, **_options):
                    record["referenceExecution"] = {
                        "report": {
                            "metricPolicy": subject.RAW_DELIVERY_POLICY,
                            "measurementValid": valid,
                            "referenceUsable": valid,
                        },
                        "public": {"capacity": {"referenceRawMbps": 950}},
                    }

                with patch.object(
                    mac_full_runtime, "_run_failure_reference", side_effect=measure
                ) as measure_once:
                    mac_full_runtime._run_reference_series(
                        Path("/synthetic/window"), "image", {}, {}, record, None, {}, {}
                    )
                measure_once.assert_called_once()
                observed = record["referenceAttemptHistory"][0]
                self.assertEqual(observed["retryStopReason"], stop)
                self.assertEqual(observed["capacity"]["referenceRawMbps"], 950)

    def test_route_witnesses_cover_slow_preparation_before_active_start(self):
        ip = "192.168.8.242"
        payload = f"((Network,udp),(IPCIDR,{ip}/32),(DstPort,28400-28463))"
        manifest = {
            "runID": "run-1rtt",
            "windowID": "vless-encryption-native-1rtt::js",
            "targets": [
                {
                    "family": "http-plain",
                    "cnBranch": "miss",
                    "host": "miss.example",
                    "ipv4": ip,
                    "port": 28201,
                }
            ],
            "origins": [{"cnBranch": "miss", "udpBasePort": 28400}],
            "udpBasePort": 28300,
            "fullFlows": [
                {
                    "family": "udp",
                    "flow": 48,
                    "cnBranch": "miss",
                    "associationDestinations": 64,
                }
            ],
            "proxyNodeName": "peer",
            "portRoutingWitnesses": {
                "http": {"miss": {"rule": "IPCIDR", "rulePayload": f"{ip}/32"}},
                "udp": {"miss": {"rule": "AND", "rulePayload": payload}},
            },
        }
        launch = 10_000_000_000
        wall_base = 1_700_000_000_000_000_000
        active_start = wall_base + 8_030_000_000
        uncertainty = 50
        clock_ns = [launch + 5_500_000_000]
        barrier_record = {
            "schemaVersion": 1,
            "runID": manifest["runID"],
            "windowID": manifest["windowID"],
            "activeStartUnixNS": active_start,
            "uncertaintyNS": uncertainty,
        }
        barrier = {
            "record": barrier_record,
            "parentIdentity": {"device": 1, "inode": 2, "uid": 0},
            "fileIdentity": {"device": 1, "inode": 3, "uid": 0},
        }

        def mono():
            return clock_ns[0]

        def unix():
            return wall_base + (clock_ns[0] - launch)

        def advance(_seconds):
            clock_ns[0] += 1_850_000_000

        def read_barrier(_manifest):
            return barrier if clock_ns[0] >= launch + 7_300_000_000 else None

        http_conn = {
            "metadata": {
                "sourceIP": subject.CLIENT_ADDRESS,
                "sourcePort": 50001,
                "network": "tcp",
                "host": "miss.example",
                "destinationIP": ip,
                "destinationPort": 28201,
            },
            "chains": ["peer", "OTHER"],
            "rule": "IPCIDR",
            "rulePayload": f"{ip}/32",
        }
        udp_conn = {
            "metadata": {
                "sourceIP": subject.CLIENT_ADDRESS,
                "sourcePort": 54048,
                "network": "udp",
                "destinationIP": ip,
                "destinationPort": 28400,
            },
            "chains": ["peer", "OTHER"],
            "rule": "AND",
            "rulePayload": payload.replace("),(", ") && ("),
        }

        def fetch():
            if clock_ns[0] < launch + 7_300_000_000:
                clock_ns[0] += 2_000_000
                return {"connections": [http_conn]}
            clock_ns[0] += 2_000_000
            return {"connections": [http_conn, udp_conn]}

        class Running:
            def poll(self):
                return None

        with (
            patch.object(subject.time, "monotonic_ns", side_effect=mono),
            patch.object(subject.time, "time_ns", side_effect=unix),
            patch.object(subject.time, "sleep", side_effect=advance),
            patch.object(subject, "_read_native_barrier", side_effect=read_barrier),
        ):
            routing = subject._observe_routes(
                manifest, Running(), launch, fetch_connections=fetch
            )

        self.assertEqual(routing["actualWitnesses"], ["http-plain-miss", "udp-48"])
        self.assertEqual(
            [row["phase"] for row in routing["queries"]],
            ["early-preparation", "after-native-barrier"],
        )
        report = {
            "routing": routing,
            "controllerSchedule": {"clientLaunchMonotonicNS": launch},
            "nativePreparation": {
                "createdFresh": True,
                "cleanup": True,
                "identity": barrier["parentIdentity"],
                "files": {"prepared.json": barrier["fileIdentity"]},
            },
            "workload": {
                "driver": {
                    "activeStartUnixNS": active_start,
                    "activeStartUncertaintyNS": uncertainty,
                    "preparation": {"measurementBarrier": barrier_record},
                },
                "nativeIO": {
                    "tcp": [
                        {
                            "actualLocalAddress": f"{subject.CLIENT_ADDRESS}:50001",
                            "actualRemoteAddress": f"{ip}:28201",
                        }
                    ],
                    "businessUDP": {
                        "actualLocalAddresses": [f"{subject.CLIENT_ADDRESS}:54048"]
                    },
                },
            },
        }
        self.assertEqual(
            subject._routing_checks(report, manifest),
            {"actualCNAndOtherRouting": True, "controllerIdleBeforeActive": True},
        )
        report["routing"]["queries"][-1]["finishedUnixNS"] = active_start
        self.assertEqual(
            subject._routing_checks(report, manifest),
            {"actualCNAndOtherRouting": True, "controllerIdleBeforeActive": False},
        )
