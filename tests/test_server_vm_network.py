import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark.server_vm import configuration, resolve_configuration
from container_benchmark.server_vm_runtime import check_host_ports, role_addresses


class ServerVmNetworkTests(unittest.TestCase):
    def test_dhcp_roles_follow_live_leases_in_configured_interface_order(self):
        config = {
            "ssh": "lab",
            "direct": {"bind": [{"interface": "lan0"}, {"interface": "lan1"}]},
            "proxy": {
                "interface": "lan1",
                "private4": "10.254.252.0/30",
                "clients4": ["192.168.8.243"],
            },
        }

        def link(interface, address):
            return {
                "ifname": interface,
                "flags": ["UP"],
                "addr_info": [
                    {"family": "inet", "local": "192.168.8.2", "scope": "global"},
                    {
                        "family": "inet",
                        "local": address,
                        "scope": "global",
                        "dynamic": True,
                    },
                    {
                        "family": "inet",
                        "local": "192.168.8.31",
                        "scope": "global",
                        "dynamic": True,
                        "label": interface + ":vne",
                    },
                ],
            }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(json.dumps(config))
            with patch("container_benchmark.server_vm.subprocess.run") as ssh:
                self.assertNotIn("ingress4", configuration(path)["proxy"])
                ssh.assert_not_called()
                for suffix in ("224", "226"):
                    ingress = f"192.168.8.{suffix}"
                    links = [link("lan1", ingress), link("lan0", "192.168.8.225")]
                    ssh.return_value = SimpleNamespace(
                        returncode=0, stdout=json.dumps(links)
                    )
                    resolved = resolve_configuration(path)
                    self.assertEqual(
                        [origin["ipv4"] for origin in resolved["direct"]["bind"]],
                        ["192.168.8.225", ingress],
                    )
                    self.assertEqual(resolved["proxy"]["ingress4"], ingress)
                self.assertEqual(ssh.call_count, 2)

                links[0]["addr_info"][1].pop("dynamic")
                ssh.return_value.stdout = json.dumps(links)
                with self.assertRaisesRegex(ValueError, "lan1 needs one active DHCP"):
                    resolve_configuration(path)

    def test_bound_origins_keep_branch_address_independent_of_start_order(self):
        origins = [
            {"interface": "lan0", "ipv4": "192.168.8.172"},
            {"interface": "lan1", "ipv4": "192.168.8.237"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(
                json.dumps(
                    {
                        "ssh": "lab",
                        "direct": {"bind": origins},
                        "proxy": {
                            "interface": "lan1",
                            "ingress4": "192.168.8.237",
                            "private4": "10.254.252.0/30",
                            "clients4": ["192.168.8.243"],
                        },
                    }
                )
            )
            networks = configuration(path)
        links = [
            {
                "ifname": spec["interface"],
                "mtu": 1500,
                "flags": ["UP"],
                "addr_info": [{"family": "inet", "local": spec["ipv4"]}],
            }
            for spec in origins
        ]
        active = [{"network": networks["direct"], "ipv4": "192.168.8.237"}]
        self.assertEqual(
            role_addresses(networks["direct"], "full-origin-miss", links, []),
            ("lan1", "192.168.8.237/32", "", "192.168.8.237"),
        )
        self.assertEqual(
            role_addresses(networks["direct"], "full-origin-hit", links, active),
            ("lan0", "192.168.8.172/32", "", "192.168.8.172"),
        )
        with patch(
            "container_benchmark.server_vm_runtime.command",
            return_value=SimpleNamespace(stdout='[{"dst":"192.168.8.0/24"}]'),
        ):
            self.assertEqual(
                role_addresses(networks["proxy"], "protocol-peer", links, active),
                ("lan1", "10.254.252.2/30", "", "192.168.8.237"),
            )

    def test_proxy_accepts_separate_alias_only_on_an_owned_live_interface(self):
        config = {
            "ssh": "lab",
            "direct": {
                "bind": [
                    {"interface": "lan0", "ipv4": "192.168.8.31"},
                    {"interface": "lan1", "ipv4": "192.168.8.32"},
                ]
            },
            "proxy": {
                "interface": "lan1",
                "ingress4": "192.168.8.33",
                "private4": "10.254.252.0/30",
                "clients4": ["192.168.8.243"],
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(json.dumps(config))
            with patch("container_benchmark.server_vm.subprocess.run") as ssh:
                proxy = resolve_configuration(path)["proxy"]
                ssh.assert_not_called()
            for patch_value in (
                {"interface": "foreign"},
                {"ingress4": "192.168.8.31"},
                {"ingress4": "192.168.8.243"},
                {"ingress4": "10.254.252.2"},
                {"ingress4": "8.8.8.8"},
            ):
                path.write_text(
                    json.dumps(config | {"proxy": config["proxy"] | patch_value})
                )
                with self.assertRaisesRegex(ValueError, "proxy ingress"):
                    configuration(path)

        links = [
            {
                "ifname": interface,
                "mtu": 1500,
                "flags": ["UP"],
                "addr_info": [],
            }
            for interface in ("lan0", "lan1")
        ]
        alias = {"family": "inet", "local": "192.168.8.33"}
        links[0]["addr_info"].append(alias)
        with self.assertRaises(ValueError):
            role_addresses(proxy, "protocol-peer", links, [])
        links[0]["addr_info"].remove(alias)
        links[1]["addr_info"].append(alias)
        with patch(
            "container_benchmark.server_vm_runtime.command",
            return_value=SimpleNamespace(stdout='[{"dst":"192.168.8.0/24"}]'),
        ):
            self.assertEqual(
                role_addresses(proxy, "protocol-peer", links, []),
                ("lan1", "10.254.252.2/30", "", "192.168.8.33"),
            )

    def test_proxy_publication_keeps_wildcard_and_ingress_listeners(self):
        listeners = (
            "LISTEN 0 10 0.0.0.0:24000 0.0.0.0:*\n"
            "LISTEN 0 10 192.168.8.172:24001 0.0.0.0:*\n"
            "LISTEN 0 10 192.168.8.237:24002 0.0.0.0:*\n"
        )
        with patch(
            "container_benchmark.server_vm_runtime.command",
            return_value=SimpleNamespace(stdout=listeners),
        ):
            address = "192.168.8.237"
            check_host_ports(address, {"tcp": [24001], "udp": []})
            for port in (24000, 24002):
                with self.assertRaisesRegex(ValueError, "local tcp listener"):
                    check_host_ports(address, {"tcp": [port], "udp": []})
