import subprocess
import unittest
from unittest.mock import patch

from container_benchmark import windows_uwp_docker_net as network

CONTAINER = "a" * 64
LINK = "vole" + CONTAINER[:10]
RECORD = {
    "kind": "docker-desktop-wsl-ipvlan-l2",
    "containerID": CONTAINER,
    "link": LINK,
    "linkIndex": 31,
    "addresses": [network.PEER],
    "namespace": "net:[4026532371]",
    "outerNamespace": "net:[4026531833]",
}


class WindowsUwpDockerNetworkTests(unittest.TestCase):
    def test_detach_checks_owner_and_uses_frozen_attachment(self):
        with (
            patch.object(network, "verify_context") as verify,
            patch.object(network, "_owner") as owner,
            patch.object(network, "_network_command") as command,
        ):
            network.detach(RECORD)

        verify.assert_called_once_with()
        owner.assert_called_once_with(CONTAINER, (network.PEER,))
        command.assert_called_once_with(
            "detach",
            network._DETACH,
            CONTAINER,
            LINK,
            RECORD["namespace"],
            RECORD["outerNamespace"],
            "31",
            network.PEER,
        )

    def test_detach_rejects_mismatched_scope_before_inspecting_it(self):
        invalid = (
            {"containerID": CONTAINER[:10]},
            {"link": "eth0"},
            {"linkIndex": True},
            {"namespace": RECORD["outerNamespace"]},
        )
        with patch.object(network, "verify_context") as verify:
            for changes in invalid:
                with (
                    self.subTest(changes=changes),
                    self.assertRaisesRegex(ValueError, "attachment identity"),
                ):
                    network.detach(RECORD | changes)
        verify.assert_not_called()

    def test_attach_preserves_command_stage_and_safe_stderr(self):
        error = subprocess.CompletedProcess(
            [],
            2,
            stdout="",
            stderr=(
                "vole-ipvlan stage=move-link\n"
                "vole-ipvlan stage=add-address\n"
                "ip: RTNETLINK answers: Address in use\n"
                "private helper path or other unclassified stderr\n"
            ),
        )
        with (
            patch.object(network.subprocess, "run", return_value=error),
            self.assertRaises(RuntimeError) as result,
        ):
            network._network_command("attach", network._ATTACH)

        self.assertEqual(
            str(result.exception),
            "Docker IPvlan attach failed (2) during add-address: "
            "ip: RTNETLINK answers: Address in use",
        )
