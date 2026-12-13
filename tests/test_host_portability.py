"""Host orchestration stays portable; Linux data-plane code remains guest-only."""

import contextlib
import io
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from container_benchmark import container_backend as backend
from container_benchmark import (
    processes,
)
from container_benchmark.interop import mihomo_interop, mihomo_lab


class HostPortabilityTests(unittest.TestCase):
    def test_windows_missing_capabilities_fail_before_sessions_or_input_downloads(self):
        backend._run_options.cache_clear()
        self.addCleanup(backend._run_options.cache_clear)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(backend.platform, "system", return_value="Windows"),
            patch.object(backend.platform, "machine", return_value="AMD64"),
            patch.object(backend, "_native", return_value="--cpus --memory") as manager,
            patch.object(
                mihomo_lab, "Session", side_effect=AssertionError("interop Session")
            ) as session,
            patch.object(
                mihomo_lab, "prepare_tools", side_effect=AssertionError("peer download")
            ) as peers,
            self.assertRaisesRegex(backend.ContainerError, "required by real TUN"),
        ):
            mihomo_interop.run(
                ["socks5"], backends=["mihomo"], source_dir=Path(temporary)
            )
        manager.assert_called_once_with(
            ["docker", "--context", "desktop-linux", "container", "run", "--help"]
        )
        session.assert_not_called()
        peers.assert_not_called()

    def test_offline_catalogues_do_not_require_a_container_runtime(self):
        with (
            patch.object(
                mihomo_interop, "ensure_runtime", side_effect=AssertionError("runtime")
            ) as interop_runtime,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            mihomo_interop.run(["socks5"], backends=["mihomo"], list_only=True)

        interop_runtime.assert_not_called()

    def test_host_imports_do_not_require_unix_only_modules(self):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                "import sys; sys.modules['resource'] = sys.modules['fcntl'] = None; "
                "import container_benchmark.interop.tcp_options_ffi",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_windows_termination_uses_the_owned_process_handle(self):
        process = Mock(pid=123)
        with patch.object(processes.os, "name", "nt"):
            processes.signal_process_group(process, signal.SIGTERM)
            processes.signal_process_group(process, processes.KILL_SIGNAL)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()

    def test_posix_termination_preserves_process_group_cleanup(self):
        process = Mock(pid=123)
        with (
            patch.object(processes.os, "name", "posix"),
            patch.object(processes.os, "killpg", create=True) as kill,
        ):
            processes.signal_process_group(process, processes.KILL_SIGNAL)
        kill.assert_called_once_with(123, processes.KILL_SIGNAL)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
