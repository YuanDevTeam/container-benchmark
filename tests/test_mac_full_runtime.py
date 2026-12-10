"""Offline owner and evidence regressions; no sockets, threads or lab resources."""

import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import MagicMock, Mock, call, patch, sentinel

from container_benchmark import mac_full_peer, server_vm_files, windows_uwp_compound
from container_benchmark import mac_full_runtime as subject
from container_benchmark.server_vm import ServerGuest


class StopAfterOneSample:
    """Permit one observer sample without a real Event, timer or wait."""

    def __init__(self):
        self.stopped = False
        self.waits = []

    def is_set(self):
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, seconds):
        self.waits.append(seconds)
        self.stopped = True


def route_manifest():
    names = {"hit": "positive.load.test", "miss": "negative.load.test"}
    targets = [
        {
            "name": family + "-" + branch,
            "family": family,
            "cnBranch": branch,
            "host": names[branch],
            "port": port,
        }
        for family, port in (
            ("http-plain", 28201),
            ("https-h1", 28202),
            ("https-h2", 28203),
        )
        for branch in ("hit", "miss")
    ]
    flows = [
        {
            "flow": 48 + index,
            "family": "udp",
            "cnBranch": branch,
            "direction": direction,
            "associationDestinations": 64,
        }
        for index, (direction, branch, _) in enumerate(
            (direction, branch, index)
            for direction in ("up", "down")
            for branch in ("hit", "miss")
            for index in range(4)
        )
    ]
    return {
        "runID": "owned-run",
        "windowID": "owned-window",
        "targets": targets,
        "fullFlows": flows,
        "businessHostnames": names,
        "udpBasePort": 28300,
        "proxyNodeName": "OWNED",
    }


def route_documents(manifest):
    def connection(host, port, branch, source):
        return {
            "metadata": {
                "host": host,
                "destinationPort": port,
                "sourcePort": source,
            },
            "rule": "GeoSite" if branch == "hit" else "IP-CIDR",
            "rulePayload": "cn" if branch == "hit" else "10.23.2.2/32",
            "chains": ["CN" if branch == "hit" else "OTHER", "OWNED"],
        }

    connections = [
        connection(row["host"], row["port"], row["cnBranch"], 52000 + index)
        for index, row in enumerate(manifest["targets"])
    ]
    connections.extend(
        connection(
            manifest["businessHostnames"][row["cnBranch"]],
            manifest["udpBasePort"] + row["flow"] % 64,
            row["cnBranch"],
            54000 + row["flow"],
        )
        for row in manifest["fullFlows"]
    )
    return {
        "connections": {"connections": connections},
        "rules": {
            "rules": [
                {
                    "type": "GeoSite",
                    "payload": "cn",
                    "proxy": "CN",
                    "extra": {"hitCount": 10},
                },
                {
                    "type": "IP-CIDR",
                    "payload": "10.23.2.2/32",
                    "proxy": "OTHER",
                    "extra": {"hitCount": 12},
                },
            ]
        },
    }


def observer_without_resources(manifest, documents):
    # Exercise the actual observation loop without RouteObserver.__enter__ or
    # its real threading.Event constructor.
    observer = subject.FullRouteObserver.__new__(subject.FullRouteObserver)
    observer.manifest = manifest
    observer.stop = StopAfterOneSample()
    observer.record = {
        "started": False,
        "joined": False,
        "samples": 0,
        "connections": [],
        "rules": [],
        "lastQueryFinishedUnixNS": None,
        "stoppedBeforeActive": None,
    }
    observer._get = Mock(side_effect=lambda resource: deepcopy(documents[resource]))
    return observer


def observation_record():
    manifest = {
        "runID": "owned-run",
        "windowID": "owned-window",
        "measurementBarrierFile": "/owned/inputs/measurement-barrier.json",
        "status": "PREFLIGHT_PASSED",  # A declaration is not a native receipt.
    }
    rows = [
        {
            "family": family,
            "direction": direction,
            "cnBranch": branch,
            "requests": 1,
            "payloadValid": True,
            "stageValid": True,
            "sourceValid": True,
            "originalURLSelectionVerified": True,
        }
        for family in ("http-plain", "https-h1", "https-h2")
        for direction in ("up", "down")
        for branch in ("hit", "miss")
    ]
    record = {
        "environment": {},
        "preflightOnly": True,
        "driverProcess": {"processID": 100, "joined": True, "exit_code": 0},
        "driver": {
            "networkExtension": {
                "pid": 101,
                "freshWindow": True,
                "joined": True,
                "disconnected": True,
                "forcedTermination": False,
            },
            "tun": {
                "kind": "macos-ne-utun",
                "interfaceName": "utun55",
                "extensionPID": 101,
                "ingressPackets": 20,
                "egressPackets": 20,
            },
            "client": {
                "status": "PREFLIGHT_PASSED",
                "owners": {"joined": True},
                "preparation": {"pressureDNS": {"prepared": True}},
                "httpFlows": rows,
            },
        },
        "origins": {"hit": {"joined": True}, "miss": {"joined": True}},
        "routing": {
            "measurementBarrier": {
                "schemaVersion": 1,
                "runID": manifest["runID"],
                "windowID": manifest["windowID"],
                "activeStartUnixNS": 10_000_000_000,
                "uncertaintyNS": 100,
            },
            "lastQueryFinishedUnixNS": 1000,
            "joined": True,
            "witnessesComplete": True,
        },
        "dnsRelay": {
            "result": {
                "receivedQueries": 1,
                "forwardedQueries": 1,
                "receivedResponses": 1,
                "deliveredResponses": 1,
                "invalidQueries": 0,
                "invalidResponses": 0,
            },
            "healthy": True,
            "joined": True,
        },
        "inputVerification": {"before": True, "after": True},
    }
    return record, manifest


def attach_without_files(record, manifest, *, actual_sends=False):
    with patch.object(subject, "Path") as path:
        path.return_value.is_file.return_value = False
        subject.attach_observations(record, manifest, actual_sends=actual_sends)
    return record


class MacFullRuntimeOwnerTests(unittest.TestCase):
    def test_native_window_uploads_each_role_only_its_workspace_paths(self):
        origins = {
            branch: {
                f"inputs/origins/{branch}.json",
                f"origin-owner-{branch}/peer-processes.json",
                "artifacts/mac-full-origin",
                "inputs/tls/origin-leaf.pem",
                "inputs/tls/origin-leaf.key",
            }
            for branch in ("hit", "miss")
        }
        origins["hit"].add("inputs/dns-origin.json")
        peer = {
            "pressure-peers/artifacts/xray",
            "pressure-peers/host-names.json",
            "pressure-peers/profiles/exact/artifacts/xray",
            "pressure-peers/profiles/exact/peer-processes.json",
            "pressure-peers/profiles/exact/peer/identity-request.json",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "window"
            for name in (
                peer
                | set.union(*origins.values())
                | {
                    "artifacts/xray",
                    "inputs/geodata/geoip.dat",
                    "inputs/manifest.json",
                    "inputs/tls/ca.key",
                    "peer-core-files/client.key",
                }
            ):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic fixture")
            guests = {
                branch: subject.Origin(root, None, branch, {}).guest
                for branch in origins
            }
            guests["peer"] = ServerGuest(
                root,
                None,
                role="protocol-peer",
                upload_paths=mac_full_peer.PEER_UPLOAD_PATHS,
            )
            for branch, guest in guests.items():
                with self.subTest(role=branch):
                    guest.staging.mkdir(parents=True)
                    remote = Path(directory) / branch
                    remote.mkdir()
                    with (
                        patch.object(
                            guest,
                            "_upload",
                            side_effect=lambda archive, _, target=remote: (
                                server_vm_files.unpack(target, archive)
                            ),
                        ) as upload,
                        patch.object(guest, "_manage") as manage,
                    ):
                        guest._push()
                        installed = {
                            str(path.relative_to(remote))
                            for path in remote.rglob("*")
                            if path.is_file()
                        }
                        self.assertEqual(installed, origins.get(branch, peer))
                        # Pulling an extra result must never turn it into a delete.
                        receipt = "remote-only-lifecycle.json"
                        (remote / receipt).write_text("sealed")
                        guest._local_files[receipt] = server_vm_files.stamp(
                            remote / receipt
                        )
                        guest._push()
                        self.assertTrue((remote / receipt).is_file())
                    upload.assert_called_once()
                    manage.assert_called_once_with("import", timeout=180)
                    self.assertEqual(guest.record["workspaceUpload"]["archives"], 1)
                    self.assertGreater(
                        guest.record["workspaceUpload"]["archiveBytes"], 0
                    )

    def test_origin_stop_failure_still_exits_exact_guest_with_original_exception(self):
        guest = MagicMock()
        guest.record = {"joined": False}
        guest.__exit__.side_effect = lambda *_arguments: guest.record.update(
            joined=True
        )
        with (
            patch.object(subject, "ServerGuest", return_value=guest) as create,
            patch.object(subject.Path, "is_file", return_value=False),
        ):
            origin = subject.Origin("/owned/scratch", sentinel.image, "miss", {})
            origin.owner = Mock()
            origin.owner.stop.side_effect = RuntimeError("owned stop failed")
            original = ValueError("original body failure")
            with self.assertRaisesRegex(RuntimeError, "owned stop failed"):
                origin.__exit__(ValueError, original, sentinel.traceback)
        self.assertEqual(
            create.call_args.args, (Path("/owned/scratch"), sentinel.image)
        )
        self.assertEqual(create.call_args.kwargs["role"], "full-origin-miss")
        create.assert_called_once()
        origin.owner.stop.assert_called_once_with()
        guest.__exit__.assert_called_once_with(ValueError, original, sentinel.traceback)
        self.assertTrue(origin.record["joined"])


class MacFullRouteObserverTests(unittest.TestCase):
    def test_windows_captures_short_lived_h1_other_before_active(self):
        manifest = route_manifest()
        documents = route_documents(manifest)
        missing = ("negative.load.test", 28202)
        elapsed_ms = 0
        observer = windows_uwp_compound.WindowsRouteObserver(manifest)
        observer.stop = Mock()
        observer.stop.is_set.side_effect = lambda: elapsed_ms >= 400

        def advance(seconds):
            nonlocal elapsed_ms
            elapsed_ms += round(seconds * 1000)

        def sample(resource):
            if resource == "rules" or 40 <= elapsed_ms <= 110:
                return documents[resource]
            return {
                "connections": [
                    row
                    for row in documents["connections"]["connections"]
                    if (row["metadata"]["host"], row["metadata"]["destinationPort"])
                    != missing
                ]
            }

        observer.stop.wait.side_effect = advance
        with patch.object(observer, "_get", side_effect=sample):
            observer._observe()
        self.assertIn("https-h1-miss", observer.record["actualWitnesses"])
        self.assertEqual(
            observer.record["actualWitnesses"], observer.record["requiredWitnesses"]
        )
        self.assertLessEqual(elapsed_ms, 110)

    def test_windows_keeps_both_query_deadlines_clear_of_active(self):
        manifest = route_manifest()
        barrier = dict(
            runID=manifest["runID"],
            windowID=manifest["windowID"],
            activeStartUnixNS=2_100_000_000,
            uncertaintyNS=10_000_000,
        )
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "barrier.json"
            path.touch()
            manifest["measurementBarrierFile"] = str(path)
            observer = windows_uwp_compound.WindowsRouteObserver(manifest)
            with (
                patch.object(subject.mac_driver, "_json", return_value=barrier),
                patch.object(subject.time, "time_ns", return_value=990_000_000),
                patch.object(observer, "_get") as query,
            ):
                observer._observe()
        query.assert_not_called()
        self.assertEqual(observer.record["samples"], 0)

    def test_all_six_http_and_sixteen_udp_sources_stop_after_two_controller_calls(self):
        manifest = route_manifest()
        observer = observer_without_resources(manifest, route_documents(manifest))
        with patch.object(subject.time, "time_ns", return_value=1000):
            observer._observe()
        self.assertEqual(
            observer._get.call_args_list, [call("connections"), call("rules")]
        )
        self.assertTrue(observer.record["witnessesComplete"])
        self.assertEqual(len(observer.record["actualWitnesses"]), 22)
        self.assertEqual(
            observer.record["actualWitnesses"], observer.record["requiredWitnesses"]
        )
        self.assertEqual(observer.record["samples"], 1)
        self.assertEqual(observer.stop.waits, [])
        self.assertEqual(observer.record["lastQueryFinishedUnixNS"], 1000)

    def test_shared_origin_uses_port_and_sniffed_host_for_branch_witness(self):
        manifest = route_manifest()
        address = "10.23.1.2"
        bases = {"hit": 28300, "miss": 28400}
        manifest["origins"] = [
            {"cnBranch": branch, "ipv4": address, "udpBasePort": base}
            for branch, base in bases.items()
        ]
        witnesses = {
            family: {
                branch: {"rule": "AND", "rulePayload": f"{family}-{branch}"}
                for branch in bases
            }
            for family in ("http", "udp")
        }
        manifest["portRoutingWitnesses"] = witnesses
        documents = route_documents(manifest)
        rows = documents["connections"]["connections"]
        targets = manifest["targets"]
        for target, row in zip(targets, rows[: len(targets)], strict=True):
            row["metadata"]["sniffHost"] = target["host"]
            row.update(witnesses["http"][target["cnBranch"]])
        for flow, row in zip(manifest["fullFlows"], rows[len(targets) :], strict=True):
            branch = flow["cnBranch"]
            row["metadata"].update(
                host=manifest["businessHostnames"]["miss"],
                destinationIP=address,
                destinationPort=bases[branch] + flow["flow"] % 64,
            )
            row.update(witnesses["udp"][branch])

        observer = observer_without_resources(manifest, documents)
        observer._observe()
        self.assertTrue(observer.record["witnessesComplete"])

        rows[0]["metadata"]["sniffHost"] = ""
        rows[-1]["metadata"]["destinationPort"] = bases["hit"]
        observer = observer_without_resources(manifest, documents)
        observer._observe()
        self.assertNotIn(targets[0]["name"], observer.record["actualWitnesses"])
        self.assertNotIn(
            f"udp-{manifest['fullFlows'][-1]['flow']}",
            observer.record["actualWitnesses"],
        )


class MacFullAttachedObservationsTests(unittest.TestCase):
    def test_formal_dns_route_uses_actual_sends_and_preserves_relay_conservation(self):
        record, manifest = observation_record()
        record["preflightOnly"] = False
        client = record["driver"]["client"]
        client["dns"] = {"sent": 59969}
        relay = record["dnsRelay"]["result"]
        for key in (
            "receivedQueries",
            "forwardedQueries",
            "receivedResponses",
            "deliveredResponses",
        ):
            relay[key] = 59970
        attach_without_files(record, manifest)
        self.assertFalse(record["dnsRouteObservation"]["directSelected"])
        attach_without_files(record, manifest, actual_sends=True)
        self.assertTrue(record["dnsRouteObservation"]["directSelected"])
        self.assertTrue(record["dnsRouteObservation"]["pressureNamesOnly"])
        self.assertEqual(record["dnsRouteObservation"]["expectedCarrierQueries"], 59970)
        relay["deliveredResponses"] -= 1
        attach_without_files(record, manifest, actual_sends=True)
        self.assertFalse(record["dnsRouteObservation"]["directSelected"])
        relay["deliveredResponses"] += 1
        client["dns"]["sent"] = True
        attach_without_files(record, manifest, actual_sends=True)
        self.assertIsNone(record["dnsRouteObservation"]["expectedCarrierQueries"])
        self.assertFalse(record["dnsRouteObservation"]["directSelected"])


class ReferenceGuestCleanupTests(unittest.TestCase):
    def test_only_an_attempted_manager_launch_requires_guest_cleanup(self):
        for launched in (False, True):
            with self.subTest(launched=launched), tempfile.TemporaryDirectory() as root:
                guest = MagicMock(record={"launchAttempted": launched, "joined": False})
                guest.__enter__.side_effect = ValueError("preflight rejected")
                record = {"build": {"record": {}}}
                manifest = {
                    "origins": [{"cnBranch": "hit", "ipv4": "192.0.2.1"}],
                    "compound": {"dnsServerPort": 24004},
                }
                with (
                    patch.object(subject, "_reference_build", return_value={}),
                    patch.object(subject, "LinuxGuest", return_value=guest),
                ):
                    subject._run_failure_reference(
                        root, "prepared", manifest, {}, record, None, {}, {}
                    )
                reference = record["referenceExecution"]
                self.assertEqual(reference["guestOwnerAttempted"], launched)
                self.assertEqual(reference["public"]["cleanupRequired"], launched)
                self.assertEqual(record["referenceStatus"], "REF_UNAVAILABLE")


class PrivateCleanupTests(unittest.TestCase):
    def test_conclusion_failure_or_live_vm_preserves_private_material(self):
        for condition in (
            "live-ne",
            "live-vm",
            "live-reference",
            "persist-failed",
            "all-joined",
        ):
            with (
                self.subTest(condition=condition),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                for name in ("inputs", "peer-core-files", "proxy-owner"):
                    (root / name).mkdir()
                    (root / name / "synthetic-private").write_text("fixture-only")
                record = {
                    "preflightOnly": True,
                    "isolation": {"restored": True},
                    "origins": {
                        "hit": {"joined": condition != "live-vm"},
                        "miss": {"joined": True},
                    },
                    "build": {},
                    "driverProcess": {
                        "joined": True,
                        "processGroupEmpty": True,
                    },
                    "driver": {
                        "networkExtension": {
                            "joined": condition != "live-ne",
                            "disconnected": condition != "live-ne",
                            "forcedTermination": False,
                        },
                    },
                    "peer": {"joined": True},
                    "dnsRelay": {"joined": True},
                    "referenceExecution": {
                        "cleanupRequired": condition == "live-reference"
                    },
                    "diagnosticCheck": {"checks": {"finite": True}},
                }
                prepared = {
                    "workloadVersion": "test",
                    "acceptanceManifest": {"windowID": "direct::js"},
                }
                bound = {"actualExecutionContext": {}, "windowID": "direct::js"}
                with (
                    patch(
                        "container_benchmark.mac_full_collect.bind_window",
                        return_value=bound,
                    ),
                    patch(
                        "container_benchmark.mac_full_collect.collect", return_value={}
                    ),
                    patch(
                        "container_benchmark.mac_full_collect.public_record",
                        return_value={},
                    ),
                    patch(
                        "container_benchmark.mac_full_acceptance.assess_window",
                        return_value={"accepted": False},
                    ),
                    patch.object(
                        subject.os,
                        "fsync",
                        side_effect=OSError("disk failure")
                        if condition == "persist-failed"
                        else None,
                    ),
                ):
                    if condition == "persist-failed":
                        with self.assertRaises(OSError):
                            subject.finalize_window(
                                root, {"runID": "test"}, prepared, record, "a" * 64
                            )
                    else:
                        subject.finalize_window(
                            root, {"runID": "test"}, prepared, record, "a" * 64
                        )
                self.assertEqual(
                    (root / "inputs/synthetic-private").exists(),
                    condition != "all-joined",
                )
