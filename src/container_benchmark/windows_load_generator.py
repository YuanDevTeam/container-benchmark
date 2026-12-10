"""Run each frozen generator from one private Windows executable path."""

import errno
import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .inputs import sha256
from .native_load_generator_build import PACKAGE
from .windows_private import private_windows_path, private_windows_root


@contextmanager
def _lock(path, *, timeout=30.0):
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except OSError as error:
            if error.errno != errno.EEXIST or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)
    try:
        os.write(fd, f"{os.getpid()}\n".encode())
        os.close(fd)
        yield
    finally:
        path.unlink(missing_ok=True)


def _stage(source, target, expected):
    if target.is_file() and sha256(target) == expected:
        if sha256(source) != expected:
            raise ValueError("frozen load generator changed before execution")
        return
    pending = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as file:
            pending = Path(file.name)
            with source.open("rb") as binary:
                shutil.copyfileobj(binary, file)
        if sha256(pending) != expected:
            raise ValueError("frozen load generator changed before execution")
        os.replace(pending, target)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


@contextmanager
def windows_load_generator(source, expected):
    root = private_windows_root()
    lock = private_windows_path(root / "load-generator.lock")
    target = private_windows_path(root / (PACKAGE + ".exe"))
    with _lock(lock):
        _stage(Path(source), target, expected)
        yield target
