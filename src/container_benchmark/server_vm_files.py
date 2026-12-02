"""Bounded control messages and file deltas for an owned server workspace."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

META = ".server-vm-transfer.json"
CONTROL_BYTES = 4 * 1024**2
CONTROL_LINE = 6 * 1024**2
LOCAL_ONLY = {
    "server-vm",
    "containers",
    "guest-kernels",
    "dependency-snapshots",
    "vole-target",
    META,
}


def relative(name):
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or "\\" in name
        or path.parts[0] in LOCAL_ONLY
        or path.parts[0].startswith(".owned-")
        or path.as_posix() != name
    ):
        raise ValueError(f"unsafe server workspace path: {name!r}")
    return path


def destination(root, name):
    path = root / relative(name)
    if not path.parent.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"server workspace path escapes its owner: {name!r}")
    return path


def stamp(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    # Only file times on this machine are compared. Directories keep their
    # times independently so adding an output never invalidates its siblings.
    if stat.S_ISDIR(metadata.st_mode):
        return ["dir"]
    if stat.S_ISLNK(metadata.st_mode):
        return ["link", os.readlink(path)]
    if stat.S_ISREG(metadata.st_mode):
        return [
            "file",
            metadata.st_mtime_ns,
            metadata.st_size,
            stat.S_IMODE(metadata.st_mode),
        ]
    raise ValueError(f"unsupported server workspace file type: {path.name}")


def in_projection(name, paths):
    """Match a declared subtree or an ancestor directory needed to install it."""
    return not paths or any(
        name == path or name.startswith(path + "/") or path.startswith(name + "/")
        for path in paths
    )


def inventory(root, *, projection=()):
    files = {}
    for parent, directories, names in os.walk(root):
        parent = Path(parent)
        if parent == root:
            directories[:] = [
                name
                for name in directories
                if name not in LOCAL_ONLY and not name.startswith(".owned-")
            ]
            names = [
                name
                for name in names
                if name not in LOCAL_ONLY and not name.startswith(".owned-")
            ]
        if projection:
            directories[:] = [
                name
                for name in directories
                if in_projection(
                    (parent / name).relative_to(root).as_posix(), projection
                )
            ]
            names = [
                name
                for name in names
                if in_projection(
                    (parent / name).relative_to(root).as_posix(), projection
                )
            ]
        for name in (*directories, *names):
            path = parent / name
            info = stamp(path)
            if info is not None:
                key = path.relative_to(root).as_posix()
                relative(key)
                files[key] = info
    return files


def pack(root, archive, before, current):
    changed = sorted(name for name in current if current[name] != before.get(name))
    removed = sorted(
        name for name in before.keys() - current.keys() if before[name] != ["dir"]
    )
    if not changed and not removed:
        return False
    metadata = json.dumps({"removed": removed}).encode()
    with tarfile.open(archive, "w", format=tarfile.PAX_FORMAT) as bundle:
        info = tarfile.TarInfo(META)
        info.size = len(metadata)
        bundle.addfile(info, io.BytesIO(metadata))
        for name in changed:
            bundle.add(destination(root, name), arcname=name, recursive=False)
    return True


def unpack(root, archive):
    """Install only paths in this run, rejecting path escapes and device files."""
    with tarfile.open(archive, "r:") as bundle:
        members = bundle.getmembers()
        if not members or members[0].name != META or not members[0].isfile():
            raise ValueError("server transfer is missing its manifest")
        raw = bundle.extractfile(members[0])
        removed = json.load(raw)["removed"]
        targets = [destination(root, name) for name in removed]
        names = set(removed)
        for entry in members[1:]:
            destination(root, entry.name)
            if entry.name in names or not (
                entry.isfile() or entry.isdir() or entry.issym() or entry.islnk()
            ):
                raise ValueError("invalid or duplicate server transfer entry")
            names.add(entry.name)
        for target in targets:
            if target.is_dir() and not target.is_symlink():
                raise ValueError("server transfer cannot remove a directory")
            target.unlink(missing_ok=True)
        bundle.extractall(root, members=members[1:], filter="data")
    return names


def control_message(root, name):
    path = destination(root, name)
    if not path.exists():
        return {"name": name, "data": None}
    if path.is_symlink() or not path.is_file():
        raise ValueError("server control message requires a regular file")
    with path.open("rb") as opened:
        payload = opened.read(CONTROL_BYTES + 1)
    if len(payload) > CONTROL_BYTES:
        raise ValueError("server control receipt exceeds its 4 MiB bound")
    return {"name": name, "data": base64.b64encode(payload).decode("ascii")}


def apply_control(root, message, allowed):
    name = message["name"]
    if name not in allowed:
        raise ValueError("undeclared server control file")
    path = destination(root, name)
    if path.is_symlink():
        raise ValueError("unsafe server control file")
    data = message["data"]
    if data is None:
        path.unlink(missing_ok=True)
        return name
    payload = base64.b64decode(data, validate=True)
    if len(payload) > CONTROL_BYTES:
        raise ValueError("server control receipt exceeds its 4 MiB bound")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        out.write(payload)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return name
