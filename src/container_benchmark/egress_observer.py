"""Keep one read-only PowerShell process warm for a managed egress window."""

import json
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from . import windows_egress as e


def _exchange(proc, request, sequence):
    proc.stdin.write(request + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("egress observer exited before replying")
    number, _, body = line.partition(" ")
    if number != str(sequence) or not body.endswith("\n"):
        raise RuntimeError("unexpected egress observer response")
    try:
        snapshot = json.loads(body)
    except ValueError:
        raise RuntimeError("invalid egress observer response") from None
    if not isinstance(snapshot, dict):
        raise RuntimeError("invalid egress snapshot")
    return snapshot


@contextmanager
def observer(args):
    """Reuse loaded modules only. A lost or malformed reply ends this window."""
    script = e.OBSERVER.with_name("observer-loop.ps1")
    proc = subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(script)],
        env=e.powershell_env(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        encoding="utf-8",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    sequence = 0
    healthy = True
    lock = threading.Lock()

    def observe(options, remaining):
        nonlocal sequence, healthy
        with lock:
            if options is not args or not healthy:
                raise RuntimeError("egress observer unavailable for this window")
            # Re-enumeration may have changed the Wi-Fi index since the last call.
            request = json.dumps(e.observation_query(options))
            healthy = False
            sequence += 1
            try:
                future = worker.submit(_exchange, proc, request, sequence)
                snapshot = future.result(timeout=min(20, remaining))
                healthy = True
                return snapshot
            except TimeoutError:
                raise RuntimeError("egress observer timed out") from None
            except (OSError, UnicodeError):
                raise RuntimeError("egress observer pipe failed") from None
            finally:
                if not healthy:
                    proc.kill()

    # Bound both writing and reading. Kill a stuck child before joining its I/O
    # worker, so a late response cannot become evidence for another request.
    with proc, ThreadPoolExecutor(max_workers=1) as worker:
        try:
            yield observe
        finally:
            if healthy:
                healthy = False
                try:
                    proc.stdin.close()
                    if proc.wait(timeout=3):
                        raise RuntimeError("egress observer exited with an error")
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise RuntimeError("egress observer did not stop") from None
                except OSError:
                    proc.kill()
                    raise RuntimeError("egress observer shutdown failed") from None
