"""Offline contracts for the strict Linux compound runner."""

import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from container_benchmark import linux_compound_guest as guest
from container_benchmark.mac_full_inputs import http_policy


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

    def test_stock_cli_uses_exact_private_plugin_and_borrowed_tun(self):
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
                "tun": {"auto-route": False, "auto-detect-interface": False},
                "dns": {"nameserver": ["udp://10.0.0.1:53#DIRECT"]},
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
            tun = Mock()
            tun.configure.return_value = {"tun": {"file-descriptor": 97}}
            prepared = guest._stage_core(
                root, {"controllerToken": token}, input_data, tun
            )
            args = prepared["argv"]
            plugin_file = Path(args[args.index("-http-config") + 1])
            core_config = Path(args[args.index("-f") + 1])
            self.assertEqual(plugin_file.read_bytes(), plugin.encode())
            self.assertEqual(stat.S_IMODE(plugin_file.stat().st_mode), 0o600)
            self.assertEqual(
                json.loads(core_config.read_text()), tun.configure.return_value
            )
            self.assertEqual(prepared["authorization"], "Bearer " + token)
            self.assertTrue(prepared["directDNSConfigured"])
            tun.configure.assert_called_once_with(config)

    def test_control_routes_replace_generic_bypass_only_after_full_validation(self):
        tun = Mock()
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
            guest._management_bypass(tun, manifest)
        tun.tun._client.assert_not_called()

        manifest["origins"][1]["controlAddress"] = "10.0.0.2:28200"
        self.assertEqual(
            guest._management_bypass(tun, manifest),
            [{"ipv4": ip, "tcpPort": 28200} for ip in ("10.0.0.1", "10.0.0.2")],
        )
        deleted_v4, deleted_v6, rule_v4, other_rule = [
            call.args for call in tun.tun._client.call_args_list
        ]
        self.assertEqual(deleted_v4[:3], ("-4", "rule", "del"))
        self.assertEqual(deleted_v6[:3], ("-6", "rule", "del"))
        self.assertEqual(
            rule_v4[5:],
            ("to", "10.0.0.1/32", "ipproto", "tcp", "dport", "28200", "lookup", "100"),
        )
        self.assertEqual(other_rule[6], "10.0.0.2/32")


if __name__ == "__main__":
    unittest.main()
