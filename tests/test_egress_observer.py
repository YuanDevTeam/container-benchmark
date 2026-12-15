"""Simulate both ends of the snapshot pipe without starting PowerShell."""

import io
import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from container_benchmark import egress_observer as o


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            uplink_a=3,
            uplink_b=4,
            topology="physical",
            core_exe="sample.exe",
            target="10.42.0.10",
            tun_ip="198.18.0.2",
            bypass=None,
            profile_name="escaped\n'选卡'",
        )
        self.spawn = self.enterContext(patch.object(o.subprocess, "Popen"))
        self.enterContext(patch.object(o.e, "powershell_env", return_value={}))
        self.proc = self.spawn.return_value
        self.proc.stdin = io.StringIO()
        self.proc.wait.return_value = 0

    def test_warm_process_fresh_requests_and_snapshots(self):
        self.proc.stdout = io.StringIO('1 {"tunnel":[8]}\n2 {"tunnel":[9]}\n')
        with o.observer(self.args) as observe:
            self.assertEqual(observe(self.args, 5)["tunnel"], [8])
            self.args.uplink_b = 10
            self.assertEqual(observe(self.args, 5)["tunnel"], [9])
            requests = self.proc.stdin.getvalue().splitlines()
        self.assertEqual(
            [json.loads(x)["indices"] for x in requests], [[3, 4], [3, 10]]
        )
        self.assertEqual(json.loads(requests[0])["profile"], self.args.profile_name)
        self.spawn.assert_called_once()
        self.assertNotIn(self.args.profile_name, str(self.spawn.call_args))
        self.assertIs(self.spawn.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertTrue(self.proc.stdin.closed)
        self.proc.wait.assert_called_once()
        self.proc.kill.assert_not_called()
        with self.assertRaises(RuntimeError):
            observe(self.args, 5)

    def test_late_reply_is_never_reused(self):
        self.proc.stdout = io.StringIO("1 {}\n1 {}\n2 {}\n")
        with o.observer(self.args) as observe:
            observe(self.args, 5)
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                observe(self.args, 5)
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                observe(self.args, 5)
        self.proc.kill.assert_called_once()

    def test_exit_partial_line_and_non_snapshot_are_fatal_and_redacted(self):
        for line in ("", "1 {}", "1 private\n", "1 []\n"):
            with self.subTest(line=line), self.assertRaises(RuntimeError) as failure:
                self.proc.stdout = io.StringIO(line)
                with o.observer(self.args) as observe:
                    observe(self.args, 5)
            self.assertNotIn("private", str(failure.exception))
        self.assertEqual(self.proc.kill.call_count, 4)

    def test_timeout_kills_worker_process_and_invalidates_pipe(self):
        with patch.object(o, "ThreadPoolExecutor") as pool:
            future = pool.return_value.__enter__.return_value.submit.return_value
            future.result.side_effect = TimeoutError
            with o.observer(self.args) as observe:
                with self.assertRaisesRegex(RuntimeError, "timed out"):
                    observe(self.args, 0.25)
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    observe(self.args, 5)
            future.result.assert_called_once_with(timeout=0.25)
            self.proc.kill.assert_called_once()

    def test_nonresponsive_shutdown_is_fatal(self):
        self.proc.wait.side_effect = subprocess.TimeoutExpired("powershell.exe", 3)
        with (
            self.assertRaisesRegex(RuntimeError, "did not stop"),
            o.observer(self.args),
        ):
            pass
        self.proc.kill.assert_called_once()

    def test_broken_pipe_terminates_helper_before_caller_cleanup(self):
        with (
            patch.object(self.proc.stdin, "write", side_effect=BrokenPipeError),
            o.observer(self.args) as observe,
        ):
            with self.assertRaisesRegex(RuntimeError, "pipe failed"):
                observe(self.args, 5)
            self.proc.kill.assert_called_once()

    def test_other_failure_closes_observer(self):
        with self.assertRaisesRegex(ValueError, "case failed"), o.observer(self.args):
            raise ValueError("case failed")
        self.assertTrue(self.proc.stdin.closed)
        self.proc.wait.assert_called_once()
