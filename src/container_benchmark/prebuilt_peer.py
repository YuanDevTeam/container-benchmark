"""Stage already built native peers from an exact verified Go dependency cache."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from .download_cache import verified_entry
from .inputs import sha256
from .interop.masque_interop import PEER_SOURCE
from .interop.native_peer_releases import _check_binary
from .paths import BENCHMARK_ROOT
from .peer_binary_cache import build_inputs, build_key, source_files
from .wireguard_peer import UPSTREAM as WIREGUARD_UPSTREAM

EXECUTABLES = {"masque": "masque", "wireguard": "wireguard-go"}


def _json(path, *, limit=128 * 1024):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError("expected a bounded regular peer build receipt")
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("peer build receipt must be an object")
    return value


def _builder(cache, fingerprint):
    if (
        not isinstance(fingerprint, str)
        or re.fullmatch("[a-f0-9]{64}", fingerprint) is None
    ):
        raise ValueError("provide the full prepared-image cache fingerprint")
    record = _json(cache / "prepared-images" / fingerprint / "record.json")
    go = record.get("go", {})
    if (
        record.get("schemaVersion") != 1
        or record.get("fingerprint") != fingerprint
        or record.get("builderJoined") is not True
        or record.get("ref") != "localhost/vole-benchmark/ubuntu:" + fingerprint
        or re.fullmatch(r"sha256:[a-f0-9]{64}", str(record.get("digest"))) is None
        or re.fullmatch(r"go1\.\d+\.\d+", str(go.get("version"))) is None
        or re.fullmatch("[a-f0-9]{64}", str(go.get("archive_sha256"))) is None
    ):
        raise ValueError("prepared-image receipt does not attest the exact Go builder")
    return record


def _wireguard_source(cache):
    release, _ = verified_entry("pressure-wireguard-go-source", root=cache)
    source = release["metadata"]
    commit = str(source.get("commit"))
    tag = str(source.get("tag"))
    if (
        re.fullmatch("[a-f0-9]{40}", commit) is None
        or re.fullmatch(r"\d+\.\d+\.\d+", tag) is None
        or source.get("url")
        != f"{WIREGUARD_UPSTREAM}/snapshot/wireguard-go-{commit}.tar.xz"
    ):
        raise ValueError(
            "WireGuard cache receipt does not select an official stable source"
        )
    record, payload = verified_entry("wireguard-go-source:" + commit, root=cache)
    checksum = record["files"].get("source.tar.xz")
    if not checksum or checksum != record["metadata"].get("archive_sha256"):
        raise ValueError("WireGuard source archive identity differs")
    prefix = "wireguard-go-" + commit
    sources, size = {}, 0
    archive = payload / "source.tar.xz"
    with tarfile.open(archive, "r:xz") as package:
        for count, entry in enumerate(package):
            parts = PurePosixPath(entry.name).parts
            if count >= 8192 or not parts or parts[0] != prefix or ".." in parts:
                raise ValueError("unexpected WireGuard source archive path")
            if entry.isdir():
                continue
            size += entry.size
            name = "/".join(parts[1:])
            if not entry.isfile() or size > 32 * 1024**2 or not name or name in sources:
                raise ValueError("unexpected WireGuard source archive member")
            with package.extractfile(entry) as stream:
                sources[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if (
        "go.mod" not in sources
        or "go.sum" not in sources
        or sha256(archive) != checksum
    ):
        raise ValueError(
            "WireGuard source archive changed while reading the build inputs"
        )
    return sources, {
        "commit": commit,
        "tag": tag,
        "url": source["url"],
        "archiveSHA256": checksum,
        "stableSelectionCheckedOn": release["checked_on"],
    }


def recipe(backend, fingerprint, *, cache_root=None):
    cache = BENCHMARK_ROOT / ".cache" if cache_root is None else Path(cache_root)
    builder = _builder(cache, fingerprint)
    if backend == "wireguard":
        sources, origin = _wireguard_source(cache / "dependencies")
    elif backend == "masque":
        sources, origin = (
            source_files(PEER_SOURCE),
            {"kind": "owned Cloudflare extension fixture"},
        )
    else:
        raise ValueError("unknown prebuilt native peer")
    inputs = build_inputs(EXECUTABLES[backend], builder["ref"], sources, builder["go"])
    return {
        "schemaVersion": 1,
        "backend": backend,
        "builderFingerprint": fingerprint,
        "builderDigest": builder["digest"],
        "buildInputs": inputs,
        "buildKey": build_key(inputs),
        "source": origin,
    }


def _cached(backend, fingerprint, *, cache_root=None):
    cache = BENCHMARK_ROOT / ".cache" if cache_root is None else Path(cache_root)
    result = recipe(backend, fingerprint, cache_root=cache)
    record, payload = verified_entry(result["buildKey"], root=cache / "dependencies")
    name = EXECUTABLES[backend]
    inputs = result["buildInputs"]
    digest = record["files"].get(name)
    compiler = (
        f"go version {inputs['go_toolchain']['version']} linux/{inputs['architecture']}"
    )
    if (
        set(record["files"]) != {name}
        or record["metadata"].get("binary_sha256") != digest
        or record["metadata"].get("compiler_version") != compiler
    ):
        raise ValueError("cached ELF differs from the exact build receipt")
    binary = payload / name
    _check_binary(binary)
    return result | {"binarySHA256": digest, "compilerVersion": compiler}, binary


def stage(directory, backend, fingerprint, *, cache_root=None):
    """Copy the exact ELF and receipt into an existing owned artifact directory."""
    receipt, binary = _cached(backend, fingerprint, cache_root=cache_root)
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("prebuilt staging requires an existing owned directory")
    output = directory / binary.name
    record = directory / (binary.name + "-build.json")
    if output.exists() or output.is_symlink() or record.exists() or record.is_symlink():
        raise ValueError("prebuilt staging will not replace existing artifact inputs")
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        temporary = Path(temporary)
        payload = temporary / binary.name
        shutil.copy2(binary, payload)
        if sha256(payload) != receipt["binarySHA256"]:
            raise ValueError("cached ELF changed during staging")
        manifest = temporary / record.name
        manifest.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        os.link(payload, output)
        try:
            os.link(manifest, record)
        except OSError:
            output.unlink()
            raise
    return receipt


def verify(directory, backend, *, cache_root=None):
    """Attest staged bytes against the local checked build and source receipts."""
    name = EXECUTABLES[backend]
    directory = Path(directory)
    sidecar = directory / (name + "-build.json")
    if not sidecar.is_file():
        raise ValueError(
            f"{backend} native peer requires the staged {sidecar.name} receipt"
        )
    supplied = _json(sidecar)
    receipt, _ = _cached(
        backend, supplied.get("builderFingerprint"), cache_root=cache_root
    )
    binary = directory / name
    if (
        binary.is_symlink()
        or supplied != receipt
        or sha256(binary) != receipt["binarySHA256"]
    ):
        raise ValueError(
            f"{backend} staged executable or build receipt differs from cache"
        )
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=EXECUTABLES)
    parser.add_argument("builder_fingerprint")
    parser.add_argument("--cache-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    inputs = (
        recipe(args.backend, args.builder_fingerprint, cache_root=args.cache_root)
        if args.output is None
        else stage(
            args.output,
            args.backend,
            args.builder_fingerprint,
            cache_root=args.cache_root,
        )
    )
    print(json.dumps(inputs, indent=2))


if __name__ == "__main__":
    main()
