"""Offline tests for the unified Windows UWP Docker IPvlan & shared framework hooks."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from container_benchmark import (
    container_backend,
    linux_builder,
    mac_full_peer,
    mac_full_runtime,
    pressure_peers,
    windows_load_generator,
)
from container_benchmark import windows_uwp_docker_net as docker_net


class WindowsUwpUnifiedIntegrationTests(unittest.TestCase):
    def test_docker_net_owner_accepts_unified_benchmark_containers(self):
        cid = "a" * 64
        valid = json.dumps(
            [
                {
                    "Id": cid,
                    "Name": "/benchmark-0123456789ab-protocol-peer",
                    "Config": {
                        "Labels": {
                            "purpose": "benchmark-workload",
                            "benchmark-run": "0123456789ab",
                        }
                    },
                    "State": {"Running": True},
                    "HostConfig": {"NetworkMode": "none"},
                }
            ]
        )
        with patch.object(docker_net, "_run", return_value=valid):
            docker_net._owner(cid, (docker_net.PEER,))
            docker_net._owner(cid, (docker_net.ORIGIN_HOSTS[0],))
            docker_net._owner(cid, (docker_net.REFERENCE,))
            with self.assertRaises(ValueError):
                docker_net._owner(cid, ("172.24.63.1",))

        unlabeled = json.dumps(
            [
                {
                    "Id": cid,
                    "Name": "/benchmark-0123456789ab-protocol-peer",
                    "Config": {"Labels": {}},
                    "State": {"Running": True},
                    "HostConfig": {"NetworkMode": "none"},
                }
            ]
        )
        with (
            patch.object(docker_net, "_run", return_value=unlabeled),
            self.assertRaises(ValueError),
        ):
            docker_net._owner(cid, (docker_net.PEER,))

    def test_linux_guest_ipvlan_requires_windows_and_uses_network_none(self):
        with tempfile.TemporaryDirectory() as root:
            with (
                patch.object(container_backend, "is_windows", return_value=False),
                self.assertRaisesRegex(ValueError, "requires Windows"),
            ):
                linux_builder.LinuxGuest(
                    root,
                    "ubuntu@sha256:" + "0" * 64,
                    role="protocol-peer",
                    ipvlan_addresses=(docker_net.PEER,),
                )
            with patch.object(container_backend, "is_windows", return_value=True):
                guest = linux_builder.LinuxGuest(
                    root,
                    "ubuntu@sha256:" + "0" * 64,
                    role="protocol-peer",
                    ipvlan_addresses=(docker_net.PEER,),
                )
                self.assertEqual(guest.network, "none")
                self.assertEqual(guest.ipvlan_addresses, (docker_net.PEER,))

    def test_origin_uses_linux_guest_for_ipvlan(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(container_backend, "is_windows", return_value=True),
        ):
            origin = mac_full_runtime.Origin(
                root,
                "ubuntu@sha256:" + "0" * 64,
                "hit",
                {"binaryPath": "unused", "binarySHA256": "0" * 64},
                ipvlan_addresses=(docker_net.ORIGIN_HOSTS[0],),
            )
            self.assertIsInstance(origin.guest, linux_builder.LinuxGuest)
            self.assertEqual(origin.guest.network, "none")
            self.assertEqual(
                origin.guest.ipvlan_addresses, (docker_net.ORIGIN_HOSTS[0],)
            )

    def test_pressure_peers_lab_rejects_ipvlan_on_non_windows(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(container_backend, "is_windows", return_value=False),
            self.assertRaisesRegex(ValueError, "Windows guest image"),
            pressure_peers.lab(
                Path(root),
                "ubuntu@sha256:" + "0" * 64,
                {"domain_positive": "a.test", "domain_negative": "b.test"},
                (),
                None,
                ipvlan_addresses=(docker_net.PEER,),
            ),
        ):
            pass

    def test_observe_peer_window_accepts_windows_kind(self):
        manifest = {"runID": "a" * 32, "windowID": "w" + "b" * 32}
        result = mac_full_peer.observe_peer_window(
            None, manifest, "before", kind="windows"
        )
        self.assertEqual(result["kind"], "windows")
        self.assertTrue(result["verified"])
        self.assertEqual(result["status"], "NOT_APPLICABLE")

    def test_windows_load_generator_stages_and_verifies_digest(self):
        with tempfile.TemporaryDirectory() as root:
            root_path = Path(root)
            source = root_path / "source.exe"
            payload = b"synthetic-windows-generator"
            source.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            private_dir = root_path / "private"
            private_dir.mkdir()
            with (
                patch.object(
                    windows_load_generator,
                    "private_windows_root",
                    return_value=private_dir,
                ),
                patch.object(
                    windows_load_generator,
                    "private_windows_path",
                    side_effect=lambda p: Path(p),
                ),
            ):
                with windows_load_generator.windows_load_generator(
                    source, digest
                ) as staged:
                    self.assertTrue(staged.is_file())
                    self.assertEqual(staged.read_bytes(), payload)
                with (
                    self.assertRaisesRegex(ValueError, "changed before execution"),
                    windows_load_generator.windows_load_generator(source, "0" * 64),
                ):
                    pass
