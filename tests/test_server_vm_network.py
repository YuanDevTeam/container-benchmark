import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark.server_vm import configuration, resolve_configuration
from container_benchmark.server_vm_runtime import (
    check_host_ports,
    install_alias,
    remove_alias,
    require_topology_leases,
    role_addresses,
    start,
)

_SPLIT_CONFIG = {
    "ssh": "lab",
    "management": {"interface": "mgmt0"},
    "data": {
        "interface": "lan0",
        "ipv4": ["192.168.8.31", "192.168.8.32", "192.168.8.33"],
    },
    "proxy": {"private4": "10.254.252.0/30", "clients4": ["192.168.8.243"]},
}


def _link(name, address, *, index):
    return {
        "ifname": name,
        "ifindex": index,
        "flags": ["UP"],
        "mtu": 1500,
        "addr_info": [
            {
                "family": "inet",
                "local": address,
                "prefixlen": 24,
                "scope": "global",
                "dynamic": True,
            }
        ],
    }


class ServerVmNetworkTests(unittest.TestCase):
    def test_shared_interface_uses_one_lease_and_the_remote_machine(self):
        config = {
            key: value for key, value in _SPLIT_CONFIG.items() if key != "management"
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(json.dumps(config))
            links = [_link("lan0", "192.168.8.225", index=2)]
            with patch("container_benchmark.server_vm.subprocess.run") as ssh:
                self.assertTrue(configuration(path)["sharedInterface"])
                ssh.assert_not_called()
                ssh.return_value = SimpleNamespace(
                    returncode=0, stdout=b"x86_64\n" + json.dumps(links).encode()
                )
                resolved = resolve_configuration(path)
                ssh.assert_called_once()
                self.assertIn("uname -m && ip -j -4 address", ssh.call_args.args[0][-1])
        lease = {"interface": "lan0", "ipv4": "192.168.8.225", "prefixlen": 24}
        self.assertEqual(resolved["serverMachine"], "x86_64")
        self.assertIs(resolved["sharedInterface"], True)
        self.assertEqual(resolved["management"], lease)
        self.assertEqual(resolved["data"], lease)
        self.assertEqual(resolved["proxy"]["interfaces"], ["lan0"])
        require_topology_leases(links, resolved)
        with self.assertRaisesRegex(ValueError, "one DHCP lease"):
            require_topology_leases(
                links,
                resolved | {"management": lease | {"ipv4": "192.168.8.224"}},
            )
        for role, address in (("hit", "192.168.8.31"), ("miss", "192.168.8.32")):
            self.assertEqual(
                role_addresses(
                    resolved["direct"],
                    f"full-origin-{role}",
                    links,
                    [],
                    owned_alias=True,
                ),
                ("lan0", f"{address}/32", "", address),
            )
        with patch(
            "container_benchmark.server_vm_runtime.command",
            return_value=SimpleNamespace(stdout='[{"dst":"192.168.8.0/24"}]'),
        ):
            self.assertEqual(
                role_addresses(
                    resolved["proxy"], "protocol-peer", links, [], owned_alias=True
                ),
                ("lan0", "10.254.252.2/30", "", "192.168.8.33"),
            )
        links[0]["addr_info"][0]["local"] = "192.168.8.224"
        with self.assertRaisesRegex(ValueError, "data DHCP lease changed"):
            require_topology_leases(links, resolved)

    def test_shared_interface_rejects_machine_and_alias_conflicts(self):
        config = {
            key: value for key, value in _SPLIT_CONFIG.items() if key != "management"
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(json.dumps(config))
            with patch("container_benchmark.server_vm.subprocess.run") as ssh:
                for machine, address, message in (
                    ("riscv64", "192.168.8.225", "report aarch64 or x86_64"),
                    ("aarch64", "192.168.8.31", "in the data DHCP subnet"),
                ):
                    with self.subTest(machine=machine, address=address):
                        links = [_link("lan0", address, index=2)]
                        ssh.return_value = SimpleNamespace(
                            returncode=0,
                            stdout=f"{machine}\n{json.dumps(links)}".encode(),
                        )
                        with self.assertRaisesRegex(ValueError, message):
                            resolve_configuration(path)

    def test_runtime_checks_the_discovered_machine_before_starting_a_role(self):
        with (
            patch(
                "container_benchmark.server_vm_runtime.os.uname",
                return_value=SimpleNamespace(machine="aarch64"),
            ),
            patch("container_benchmark.server_vm_runtime.kernel_proof") as kernel_proof,
        ):
            with self.assertRaisesRegex(RuntimeError, "architecture changed"):
                start(None, None, {"serverMachine": "x86_64"})
            kernel_proof.assert_not_called()

    def test_separated_network_uses_one_data_interface_and_lease_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vm.json"
            path.write_text(json.dumps(_SPLIT_CONFIG))
            with patch("container_benchmark.server_vm.subprocess.run") as ssh:
                config = configuration(path)
                ssh.assert_not_called()
                self.assertEqual(config["management"], {"interface": "mgmt0"})
                links = [
                    _link("lan0", "192.168.8.225", index=2),
                    _link("mgmt0", "192.168.65.2", index=3),
                ]
                ssh.return_value = SimpleNamespace(
                    returncode=0, stdout=json.dumps(links)
                )
                resolved = resolve_configuration(path)
                ssh.assert_called_once()
                self.assertEqual(
                    resolved["management"],
                    {"interface": "mgmt0", "ipv4": "192.168.65.2", "prefixlen": 24},
                )
                self.assertEqual(
                    resolved["data"],
                    {"interface": "lan0", "ipv4": "192.168.8.225", "prefixlen": 24},
                )
                for role, address in (
                    ("hit", "192.168.8.31"),
                    ("miss", "192.168.8.32"),
                ):
                    self.assertEqual(
                        role_addresses(
                            resolved["direct"],
                            "full-origin-" + role,
                            links,
                            [],
                            owned_alias=True,
                        ),
                        ("lan0", address + "/32", "", address),
                    )
                with patch(
                    "container_benchmark.server_vm_runtime.command",
                    return_value=SimpleNamespace(stdout='[{"dst":"192.168.8.0/24"}]'),
                ):
                    self.assertEqual(
                        role_addresses(
                            resolved["proxy"],
                            "protocol-peer",
                            links,
                            [],
                            owned_alias=True,
                        ),
                        ("lan0", "10.254.252.2/30", "", "192.168.8.33"),
                    )
                self.assertEqual(resolved["proxy"]["interfaces"], ["lan0"])
                links[1]["addr_info"][0]["local"] = "192.168.8.224"
                ssh.return_value.stdout = json.dumps(links)
                with self.assertRaisesRegex(ValueError, "networks must be disjoint"):
                    resolve_configuration(path)
                links[1]["addr_info"][0]["local"] = "192.168.65.2"
                links[0]["addr_info"][0]["local"] = "192.168.7.225"
                ssh.return_value.stdout = json.dumps(links)
                with self.assertRaisesRegex(ValueError, "in the data DHCP subnet"):
                    resolve_configuration(path)

    def test_owned_alias_cleanup_requires_the_exact_link_and_label(self):
        links = [
            _link("lan0", "192.168.8.225", index=2),
            _link("mgmt0", "192.168.65.2", index=3),
        ]
        data = {
            "ipv4": "192.168.8.31",
            "lanTopology": {
                role: {
                    "interface": link["ifname"],
                    "ipv4": link["addr_info"][0]["local"],
                    "prefixlen": 24,
                }
                for role, link in zip(("data", "management"), links, strict=True)
            },
        }
        with (
            patch(
                "container_benchmark.server_vm_runtime.live_links", return_value=links
            ),
            patch("container_benchmark.server_vm_runtime.command") as command,
        ):
            install_alias(data, links[0], "1" * 32, data.update)
            self.assertEqual(len(command.call_args_list), 2)
            self.assertEqual(command.call_args_list[0].args[0], "arping")
            self.assertEqual(
                command.call_args_list[1].args[1:4], ("-4", "address", "add")
            )
            alias = data["ownedAlias"]
            row = {"family": "inet", "local": data["ipv4"], "prefixlen": 32}
            links[0]["addr_info"].append(row)
            command.reset_mock()
            remove_alias(data)
            command.assert_not_called()
            row["label"] = alias["label"]
            links[0]["ifindex"] = 4
            remove_alias(data)
            command.assert_not_called()
            links[0]["ifindex"] = 2
            # The tagged address can be recovered even before completion is saved.
            data.pop("aliasAdded")
            remove_alias(data)
            command.assert_called_once_with(
                "ip",
                "-4",
                "address",
                "del",
                "192.168.8.31/32",
                "dev",
                "lan0",
                "label",
                alias["label"],
            )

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
