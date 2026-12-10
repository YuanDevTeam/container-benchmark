"""Activate a staged Windows kernel update on the local Docker Desktop VM."""

import argparse
import configparser
import csv
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from . import container_backend as backend
from .download_cache import _lock


def _distros(*filters):
    raw = subprocess.check_output(
        ["wsl.exe", "--list", *filters, "--quiet"], timeout=20
    )
    encoding = "utf-16-le" if b"\x00" in raw else "utf-8-sig"
    lines = raw.decode(encoding).lstrip("\ufeff").splitlines()
    return {line.strip() for line in lines if line.strip()}


def _require_idle_wsl():
    foreign = _distros("--running") - {"docker-desktop", "docker-desktop-data"}
    # Some localized WSL versions print a message for an empty --running list.
    if foreign and (running := foreign & _distros()):
        raise RuntimeError(
            "Finish active WSL distributions: " + ", ".join(sorted(running))
        )


def _staged_image(settings):
    config = configparser.ConfigParser(interpolation=None)
    config.read(settings, encoding="utf-8-sig")
    value = config.get("wsl2", "kernel", fallback="").strip().strip('"')
    return Path(value.replace("\\\\", "\\")).resolve() if value else None


def _start_desktop():
    backend._native(["docker", "desktop", "start", "--timeout", "180"], timeout=195)


def _desktop_stopped():
    try:
        status = backend._native(["docker", "desktop", "status", "--format", "json"])
    except (backend.ContainerError, subprocess.TimeoutExpired):
        # With Desktop fully exited there is no backend to answer its status CLI.
        image = "com.docker.backend.exe"
        tasks = backend._native(
            ["tasklist.exe", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"]
        )
        return not any(
            row and row[0].casefold() == image for row in csv.reader(tasks.splitlines())
        )
    return json.loads(status).get("Status") == "stopped"


def ensure_kernel(release, image):
    """Return the verified local engine, activating a staged update if idle."""
    try:
        info = backend.docker_engine_info()
    except backend.ContainerError:
        info = None
    if info is not None and info["KernelVersion"] == release:
        return info
    settings = Path.home() / ".wslconfig"
    with _lock(settings.with_name(".vole-benchmark-kernel-restart.lock")):
        try:
            info = backend.docker_engine_info()
        except backend.ContainerError:
            if _staged_image(settings) != image.resolve():
                raise
            backend.require_local_docker_endpoint()
            if not _desktop_stopped():
                raise
            _start_desktop()
            info = backend.docker_engine_info()
        if info["KernelVersion"] == release:
            return info
        if _staged_image(settings) != image.resolve():
            raise ValueError(
                "Stage the frozen kernel image in .wslconfig before restart"
            )
        if not info.get("ID"):
            raise ValueError("Docker Desktop did not report its engine ID")
        if backend._native(backend._docker("ps", "--quiet")).strip():
            raise RuntimeError("Finish active containers before the kernel restart")
        _require_idle_wsl()
        try:
            backend._native(
                ["docker", "desktop", "stop", "--timeout", "60"], timeout=75
            )
            _require_idle_wsl()
            backend._native(["wsl.exe", "--shutdown"], timeout=45)
        finally:
            _start_desktop()
        active = backend.docker_engine_info()
        if active["KernelVersion"] != release or active.get("ID") != info["ID"]:
            raise ValueError(
                "Docker Desktop did not return on the expected engine and kernel"
            )
        return active


def main(argv=None):
    from .docker_kernel_profile import prepare_docker_kernel

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args(argv)
    if not backend.is_windows():
        raise ValueError("The Docker Desktop WSL kernel command requires Windows")
    with TemporaryDirectory() as folder:
        binding = prepare_docker_kernel(Path(folder), args.manifest)
    print("Docker Desktop ready on", binding["frozen"]["expectedRelease"])
    return 0
