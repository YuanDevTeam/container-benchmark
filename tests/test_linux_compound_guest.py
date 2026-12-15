"""Offline contracts for the strict Linux compound runner."""

import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from container_benchmark import linux_compound_guest as guest
from container_benchmark.linux_lan import FAKE_IP_RANGE, RouterLAN, tun_config
from container_benchmark.mac_full_inputs import http_policy
from container_benchmark.mac_full_plan import LINUX_PACKET_PATH


class LinuxCompoundGuestTests(unittest.TestCase):
    def test_shared_plugin_covers_owned_window_ids_with_the_same_bytes(self):
        targets = [{"family": "https-h2", "host": "fixture.invalid", "port": 28203}]
        flows = [
            {"family": "https-h2", "direction": "up", "flow": 1},
            {"family": "https-h2", "direction": "down", "flow": 3},
        ]
        plugin = json.dumps(http_policy("mixed", targets, flows)).encode()
        matcher = json.loads(plugin)["targets"][0]["rules"][1]["match"]["url-regex"]
        for nonce in ("1" * 32, "2" * 32):
            self.assertRegex(
                f"https://fixture.invalid:28203/v1/data/w{nonce}/3/1", matcher
            )
        self.assertNotRegex("https://fixture.invalid:28203/v1/data/w1/3/1", matcher)

    def test_inputs_reject_unchanged_contents_replaced_by_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for name in guest.INPUTS.values():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name)
            request = {
                field: guest.sha256(root / name) for field, name in guest.INPUTS.items()
            }
            self.assertEqual(guest._verify_inputs(root, request), request)

            path = root / guest.INPUTS["driverSHA256"]
            copy = root / "same-content"
            path.rename(copy)
            path.symlink_to(copy)
            with self.assertRaisesRegex(ValueError, "driverSHA256"):
                guest._verify_inputs(root, request)

    def test_stock_cli_preserves_plugin_and_rejects_inherited_tun(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("ca", "geodata"):
                (root / name).mkdir()
            (root / "geodata" / "geoip.dat").write_bytes(b"geoip")
            (root / "geodata" / "geosite.dat").write_bytes(b"geosite")
            cert, key = "synthetic certificate\n", "synthetic private material\n"
            (root / "ca" / "ca-cert.pem").write_text(cert)
            (root / "ca" / "ca-key.pem").write_text(key)
            token = "a" * 64
            plugin = "name: café\r\n# empty lines are preserved\r\n\r\n"
            config = {
                "external-controller": guest.CONTROLLER,
                "secret": token,
                "tun": tun_config("direct"),
                "dns": {
                    "nameserver": ["udp://10.0.0.1:53#DIRECT"],
                    "fake-ip-range": FAKE_IP_RANGE,
                },
            }
            input_data = {
                "config": config,
                "httpPluginYaml": plugin,
                "httpContext": {
                    "mitmEnabled": True,
                    "rewriteEnabled": True,
                    "ca": {"certificate": cert, "privateKey": key},
                },
            }
            manifest = {"controllerToken": token, "profileID": "direct"}
            config["tun"]["file-descriptor"] = 97
            with self.assertRaisesRegex(ValueError, "Core-owned"):
                guest._stage_core(root, manifest, input_data)
            del config["tun"]["file-descriptor"]
            prepared = guest._stage_core(root, manifest, input_data)
            args = prepared["argv"]
            plugin_file = Path(args[args.index("-http-config") + 1])
            core_config = Path(args[args.index("-f") + 1])
            self.assertEqual(plugin_file.read_bytes(), plugin.encode())
            self.assertEqual(stat.S_IMODE(plugin_file.stat().st_mode), 0o600)
            self.assertEqual(json.loads(core_config.read_text()), config)
            self.assertEqual(prepared["authorization"], "Bearer " + token)
            self.assertTrue(prepared["directDNSConfigured"])

    def test_ubuntu_lan_only_translates_validated_control_endpoints(self):
        manifest = {
            "targets": [{"port": 28080}],
            "udpBasePort": 28100,
            "udpDestinations": 4,
            "controllerPort": 29090,
            "compound": {"dnsServerPort": 28553},
            "origins": [
                {"ipv4": "10.0.0.1", "controlAddress": "10.0.0.1:28200"},
                {"ipv4": "10.0.0.2", "controlAddress": "10.0.0.2:28101"},
            ],
        }
        with self.assertRaisesRegex(ValueError, "overlaps business"):
            guest._management_bypass(manifest)

        manifest["origins"][1]["controlAddress"] = "10.0.0.2:28200"
        self.assertEqual(
            guest._management_bypass(manifest),
            [{"ipv4": ip, "tcpPort": 28200} for ip in ("10.0.0.1", "10.0.0.2")],
        )
        lan = RouterLAN(LINUX_PACKET_PATH, guest._management_bypass(manifest))
        with patch("container_benchmark.linux_lan.subprocess.run") as run:
            lan._firewall()
        policy = run.call_args.kwargs["input"]
        self.assertIn("policy drop;", policy)
        translated = [line for line in policy.splitlines() if "masquerade" in line]
        self.assertEqual(len(translated), 2)
        for rule, host in zip(translated, ("10.0.0.1", "10.0.0.2"), strict=True):
            self.assertIn(f"ip daddr {host} tcp dport 28200 masquerade", rule)
        self.assertNotIn("fw4", policy)


if __name__ == "__main__":
    unittest.main()
