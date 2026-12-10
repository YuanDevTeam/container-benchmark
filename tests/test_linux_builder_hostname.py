"""Install-time hostname checks execute guest code against an in-memory socket."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

from container_benchmark import linux_builder


class LinuxGuestHostnameTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.hostname = "random-container-name"
        self.readback = None
        self.setter_error = None
        self.commands = []
        self.socket = ModuleType("socket")
        self.socket.sethostname = self.set_hostname
        self.socket.gethostname = lambda: self.readback or self.hostname
        self.guest = SimpleNamespace(
            root=root,
            log_dir=root,
            record={},
            execute=self.execute,
            declared_hostname=None,
        )
        verifier = patch("container_benchmark.prepared_image.verify_prepared_guest")
        self.verify_image = verifier.start()
        self.addCleanup(verifier.stop)

    def set_hostname(self, value):
        if self.setter_error is not None:
            raise self.setter_error
        self.hostname = value.decode()

    def execute(self, argv, log, **kwargs):
        self.commands.append(argv)
        if argv[:3] == ["python3", "-B", "-c"]:
            output = io.StringIO()
            with (
                patch.dict(sys.modules, {"socket": self.socket}),
                patch.object(sys, "argv", ["-c", *argv[4:]]),
                redirect_stdout(output),
            ):
                exec(compile(argv[3], "<guest hostname>", "exec"), {})
            Path(log).write_text(output.getvalue())

    def test_install_tools_fixes_and_records_runtime_and_builder_hostname(self):
        for toolchain in (False, True):
            with self.subTest(toolchain=toolchain):
                self.hostname = "another-random-container-name"
                memory_bytes = (16 if toolchain else 4) * 1024**3
                self.guest.record = {"cpus": 5, "memory_bytes": memory_bytes}
                self.commands.clear()
                linux_builder.install_tools(self.guest, toolchain=toolchain)
                self.assertEqual(self.hostname, "benchmark")
                self.assertEqual(self.guest.record["hostname"], "benchmark")
                self.assertEqual(self.guest.record["cpus"], 5)
                self.assertEqual(self.guest.record["memory_bytes"], memory_bytes)
                self.verify_image.assert_called_with(
                    self.guest, self.guest.log_dir / "prepared-image-check.log"
                )
                self.assertEqual(self.commands[0][:3], ["python3", "-B", "-c"])
                self.assertEqual(self.commands[0][4:], ["benchmark"])
                self.assertFalse(any("apt-get" in str(cmd) for cmd in self.commands))

    def test_wrong_readback_is_rejected_without_recording_requested_value(self):
        self.readback = "still-random"
        with self.assertRaisesRegex(RuntimeError, "hostname differs"):
            linux_builder.install_tools(self.guest, toolchain=False)
        self.assertNotIn("hostname", self.guest.record)

    def test_hostname_permission_failure_is_propagated(self):
        self.setter_error = PermissionError("owned guest UTS denied")
        with self.assertRaisesRegex(PermissionError, "UTS denied"):
            linux_builder.install_tools(self.guest, toolchain=False)
        self.assertNotIn("hostname", self.guest.record)

    def test_docker_peer_builder_verifies_manager_hostname_without_setting_it(self):
        self.guest.declared_hostname = "benchmark"
        self.hostname = "benchmark"
        self.setter_error = PermissionError("owned compiler cannot change UTS")
        linux_builder.install_tools(self.guest, toolchain=False)
        self.assertEqual(self.guest.record["hostname"], "benchmark")
        self.assertNotIn("sethostname", self.commands[0][3])

        self.guest.record = {}
        self.readback = "different"
        with self.assertRaisesRegex(RuntimeError, "hostname differs"):
            linux_builder.install_tools(self.guest, toolchain=False)
        self.assertNotIn("hostname", self.guest.record)

    def test_windows_non_runtime_roles_declare_docker_hostname(self):
        with tempfile.TemporaryDirectory() as root:
            image = "ubuntu@sha256:" + "0" * 64
            non_runtime = (
                "builder",
                "full-reference-builder",
                "peer-binary-builder",
                "image-builder",
                "packages",
            )
            runtime = ("core", "protocol-peer", "full-reference", "full-origin-hit")
            with patch.object(
                linux_builder.container_backend, "is_windows", return_value=True
            ):
                for role in non_runtime:
                    with self.subTest(platform="windows", role=role):
                        guest = linux_builder.LinuxGuest(root, image, role=role)
                        self.assertFalse(guest.runtime_tun)
                        self.assertEqual(guest.declared_hostname, "benchmark")
                for role in runtime:
                    with self.subTest(platform="windows", role=role):
                        guest = linux_builder.LinuxGuest(root, image, role=role)
                        self.assertTrue(guest.runtime_tun)
                        self.assertIsNone(guest.declared_hostname)
            with patch.object(
                linux_builder.container_backend, "is_windows", return_value=False
            ):
                for role in (*non_runtime, *runtime):
                    with self.subTest(platform="non-windows", role=role):
                        guest = linux_builder.LinuxGuest(root, image, role=role)
                        self.assertIsNone(guest.declared_hostname)


if __name__ == "__main__":
    unittest.main()
