"""Offline coverage of the shared WSL kernel switch and its maintenance entry."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

from container_benchmark import cli
from container_benchmark import docker_kernel_profile as profile
from container_benchmark import windows_kernel_restart as restart

OLD = {"ID": "existing-engine", "KernelVersion": "7.3.7-vole-wsl"}
NEW = {**OLD, "KernelVersion": "7.3.8-vole-wsl"}
PS = restart.backend._docker("ps", "--quiet")
STOP = ["docker", "desktop", "stop", "--timeout", "60"]
SHUTDOWN = ["wsl.exe", "--shutdown"]
START = ["docker", "desktop", "start", "--timeout", "180"]
STATUS = ["docker", "desktop", "status", "--format", "json"]


class WindowsKernelRestartTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.image = self.home / "new image" / "bzImage"
        self.settings = self.home / ".wslconfig"
        image_setting = str(self.image).replace("\\", "\\\\")
        self.settings.write_text(
            f'[wsl2]\nkernel="{image_setting}"\n', encoding="utf-8-sig"
        )
        self.engine = self.enterContext(
            patch.object(restart.backend, "docker_engine_info")
        )
        self.native = self.enterContext(
            patch.object(restart.backend, "_native", return_value="")
        )
        self.distros = self.enterContext(
            patch.object(restart, "_distros", return_value={"docker-desktop"})
        )

    def switch(self):
        return restart.ensure_kernel(NEW["KernelVersion"], self.image)

    def commands(self):
        return [entry.args[0] for entry in self.native.call_args_list]

    def test_matching_release_skips_host_changes(self):
        self.engine.return_value = NEW
        self.settings.unlink()
        self.assertEqual(self.switch(), NEW)
        self.native.assert_not_called()
        self.distros.assert_not_called()
        self.assertFalse((self.home / ".vole-benchmark-kernel-restart.lock").exists())

    def test_staged_release_restarts_idle_runtime_and_checks_returning_engine(self):
        self.engine.side_effect = [OLD, OLD, NEW]
        initial = self.settings.read_bytes()
        self.assertEqual(self.switch(), NEW)
        self.assertEqual(self.commands(), [PS, STOP, SHUTDOWN, START])
        self.assertEqual(self.settings.read_bytes(), initial)

    def test_simultaneous_request_rechecks_engine_under_lock(self):
        self.engine.side_effect = [OLD, NEW]
        self.assertEqual(self.switch(), NEW)
        self.native.assert_not_called()

    def test_unstaged_image_never_stops_desktop(self):
        self.engine.return_value = OLD
        self.settings.write_text("[wsl2]\nkernel=another-image\n")
        with self.assertRaisesRegex(ValueError, "Stage the frozen"):
            self.switch()
        self.native.assert_not_called()

    def test_active_container_prevents_stop(self):
        self.engine.return_value = OLD
        self.native.return_value = "active-container\n"
        with self.assertRaisesRegex(RuntimeError, "active containers"):
            self.switch()
        self.assertEqual(self.commands(), [PS])

    def test_active_wsl_distro_prevents_stop(self):
        self.engine.return_value = OLD
        self.distros.return_value = {"Ubuntu Build", "docker-desktop"}
        with self.assertRaisesRegex(RuntimeError, "Ubuntu Build"):
            self.switch()
        self.assertEqual(self.commands(), [PS])

    def test_newly_active_wsl_distro_preserved_after_docker_stop(self):
        self.engine.return_value = OLD
        self.distros.side_effect = [{"docker-desktop"}, {"Ubuntu"}, {"Ubuntu"}]
        with self.assertRaisesRegex(RuntimeError, "Ubuntu"):
            self.switch()
        self.assertEqual(self.commands(), [PS, STOP, START])

    def test_localized_empty_running_list_permits_shutdown(self):
        self.engine.side_effect = [OLD, OLD, NEW]
        self.distros.side_effect = [
            {"docker-desktop"},
            {"There are no running distributions."},
            {"Ubuntu", "docker-desktop"},
        ]
        self.assertEqual(self.switch(), NEW)
        self.assertEqual(self.commands(), [PS, STOP, SHUTDOWN, START])

    def test_shutdown_failure_restores_desktop(self):
        self.engine.return_value = OLD
        self.native.side_effect = [
            "",
            "",
            restart.backend.ContainerError("shutdown failed"),
            "",
        ]
        with self.assertRaisesRegex(restart.backend.ContainerError, "shutdown failed"):
            self.switch()
        self.assertEqual(self.commands(), [PS, STOP, SHUTDOWN, START])

    def test_wrong_release_or_different_engine_refuses_workload(self):
        for final in (OLD, {**NEW, "ID": "other-engine"}):
            with self.subTest(final=final):
                self.engine.side_effect = [OLD, OLD, final]
                with self.assertRaisesRegex(ValueError, "expected engine and kernel"):
                    self.switch()

    def test_stopped_desktop_starts_once_when_cold_boot_loads_staged_image(self):
        down = restart.backend.ContainerError("not running")
        self.engine.side_effect = [down, down, NEW]
        self.native.side_effect = [json.dumps({"Status": "stopped"}), ""]
        with patch.object(restart.backend, "require_local_docker_endpoint") as local:
            self.assertEqual(self.switch(), NEW)
        local.assert_called_once()
        self.assertEqual(self.commands(), [STATUS, START])

    def test_cold_boot_without_status_server_starts_desktop(self):
        down = restart.backend.ContainerError("no engine")
        self.engine.side_effect = [down, down, NEW]
        self.native.side_effect = [
            restart.backend.ContainerError("Could not retrieve status"),
            "INFO: No tasks are running which match the specified criteria.",
            "",
        ]
        with patch.object(restart.backend, "require_local_docker_endpoint"):
            self.assertEqual(self.switch(), NEW)
        self.assertEqual(self.commands()[1][0], "tasklist.exe")
        self.assertEqual(self.commands()[2:], [START])

    def test_unresponsive_running_backend_is_preserved(self):
        self.engine.side_effect = restart.backend.ContainerError("no engine")
        self.native.side_effect = [
            restart.backend.ContainerError("Could not retrieve status"),
            '"com.docker.backend.exe","1008","Console","1","72,148 K"',
        ]
        with (
            patch.object(restart.backend, "require_local_docker_endpoint"),
            self.assertRaisesRegex(restart.backend.ContainerError, "no engine"),
        ):
            self.switch()
        self.assertNotIn(START, self.commands())
        self.assertNotIn(STOP, self.commands())

    def test_wrong_context_cannot_start_desktop(self):
        self.engine.side_effect = restart.backend.ContainerError("wrong endpoint")
        with (
            patch.object(
                restart.backend,
                "require_local_docker_endpoint",
                side_effect=restart.backend.ContainerError("local pipe required"),
            ),
            self.assertRaisesRegex(restart.backend.ContainerError, "local pipe"),
        ):
            self.switch()
        self.native.assert_not_called()

    def test_cli_delegates_to_normal_manifest_preflight(self):
        manifest = self.home / "kernel.json"
        with (
            patch.object(restart.backend, "is_windows", return_value=True),
            patch.object(
                profile,
                "prepare_docker_kernel",
                return_value={"frozen": {"expectedRelease": NEW["KernelVersion"]}},
            ) as prepare,
            patch("builtins.print"),
        ):
            self.assertEqual(
                cli.main(["kernel-restart", "--manifest", str(manifest)]), 0
            )
        self.assertEqual(prepare.call_args.args[1], manifest)


class WindowsKernelPreflightTests(unittest.TestCase):
    def test_utf16_distro_names_preserve_whitespace(self):
        with patch.object(
            restart.subprocess,
            "check_output",
            return_value="\ufeffUbuntu Build\r\n测试\r\n".encode("utf-16-le"),
        ) as read:
            self.assertEqual(restart._distros("--running"), {"Ubuntu Build", "测试"})
        self.assertEqual(
            read.call_args,
            call(["wsl.exe", "--list", "--running", "--quiet"], timeout=20),
        )

    def test_only_valid_current_manifest_can_trigger_switch(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        manifest = root / "kernel.json"
        artifacts = {}
        for key, filename in profile.ARTIFACTS.items():
            contents = key.encode()
            (root / filename).write_bytes(contents)
            artifacts[key] = {"sha256": hashlib.sha256(contents).hexdigest()}
        manifest.write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "backend": "docker-desktop",
                    "architecture": profile.architecture(),
                    "expectedRelease": NEW["KernelVersion"],
                    "brutalVersion": "2.0.1",
                    "defaultCongestionControl": "bbr",
                    "artifacts": artifacts,
                }
            )
        )
        guest = root / "guest"
        with (
            patch.object(profile, "config_values", return_value={}),
            patch.object(profile, "_signed_module_note", return_value="synthetic"),
            patch.object(profile, "check_latest_origin_kernel") as latest,
            patch.object(profile, "ensure_kernel", return_value=NEW) as switch,
            patch.object(profile.container_backend, "ensure_runtime") as runtime,
        ):
            latest.side_effect = ValueError("stale release")
            with self.assertRaisesRegex(ValueError, "stale release"):
                profile.prepare_docker_kernel(guest, manifest)
            switch.assert_not_called()
            self.assertFalse((guest / "identity.json").exists())
            latest.side_effect = None
            profile.prepare_docker_kernel(guest, manifest)
            switch.assert_called_once_with(NEW["KernelVersion"], root / "bzImage")
            runtime.assert_called_once_with(engine_info=NEW)
            (root / "bzImage").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "artifact differs: image"):
                profile.prepare_docker_kernel(guest, manifest)
            self.assertEqual(switch.call_count, 1)
