"""Publish owned container UDP endpoints on the Android test LAN."""

import hashlib
import json
import selectors
import subprocess
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .inputs import sha256
from .mac_full_runtime import private_ipv4
from .paths import FIXTURE_ROOT

SOURCE = FIXTURE_ROOT / "android_udp_publisher/main.go"


def _publisher_sources():
    native = SOURCE.with_name("batch_darwin.go")
    return [SOURCE, native] if native.is_file() else [SOURCE]


def _source_digest(files):
    if len(files) == 1:
        return sha256(files[0])
    manifest = {path.name: sha256(path) for path in files}
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def build_publisher(binary):
    binary = Path(binary).resolve()
    binary.parent.mkdir(parents=True, exist_ok=True)
    files = _publisher_sources()
    env = json.loads(
        subprocess.check_output(["go", "env", "-json", "GOOS", "CGO_ENABLED"])
    )
    batch = len(files) > 1 and env["GOOS"] == "darwin" and env["CGO_ENABLED"] == "1"
    inputs = files if batch else [SOURCE]
    subprocess.run(
        ["go", "build", "-trimpath", "-o", str(binary), *map(str, inputs)],
        check=True,
        cwd=SOURCE.parent,
    )
    return {
        "binary": str(binary),
        "binarySHA256": sha256(binary),
        "sourceSHA256": _source_digest(files),
        "peerIO": "darwin-vector" if batch else "single-datagram",
        "goVersion": subprocess.check_output(["go", "version"], text=True).strip(),
    }


def _reply(process, timeout=5):
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        if not ready.select(timeout):
            raise TimeoutError("Android UDP publisher did not acknowledge its owner")
    line = process.stdout.readline(8193)
    if not line or len(line) > 8192:
        raise ValueError("missing or oversized Android UDP publisher receipt")
    return json.loads(line)


def _save(path, record):
    with Path(path).open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")


class AndroidUdpPublication:
    """Share each owned UDP binding between the handset and its paired client."""

    source_files = staticmethod(_publisher_sources)

    def __init__(self, directory, build, lan, phone):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.build = dict(build)
        self.binary = Path(build["binary"]).resolve(strict=True)
        if (
            sha256(self.binary) != build["binarySHA256"]
            or _source_digest(self.source_files()) != build["sourceSHA256"]
        ):
            raise ValueError("UDP publisher differs from the frozen build")
        self.lan, self.phone = private_ipv4(lan), private_ipv4(phone)
        if self.lan == self.phone:
            raise ValueError("separate physical client and Mac addresses required")
        self._live = {}

    @contextmanager
    def publish(self, role, guest, port):
        if role not in ("peer", "dns") or role in self._live or not 1 <= port <= 65535:
            raise ValueError("expected one owned UDP endpoint per role")
        private = private_ipv4(guest.ipv4)
        if (
            private in (self.lan, self.phone)
            or guest.record.get("network_mode") != "nat"
        ):
            raise ValueError(
                "expected the independently addressed Apple Container guest"
            )
        root = self.directory / role
        root.mkdir(mode=0o700, exist_ok=False)
        owner = uuid.uuid4().hex
        front, backend = f"{self.lan}:{port}", f"{private}:{port}"
        command = [
            str(self.binary),
            front,
            backend,
            self.phone,
            owner,
            self.directory.name,
            role,
        ]
        common = {
            "run": owner,
            "window": self.directory.name,
            "front": front,
            "backend": backend,
            "role": role,
        }
        with (root / "stderr.log").open("x") as errors:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                text=True,
            )
            common["pid"] = proc.pid
            ready = None
            try:
                ready = _reply(proc)
                if (
                    ready.get("ready") is not True
                    or any(ready.get(k) != v for k, v in common.items())
                    or ready.get("allowed") != self.phone
                    or (
                        "peerIO" in self.build
                        and ready.get("peerIO") != self.build["peerIO"]
                    )
                ):
                    raise ValueError(
                        "UDP frontend did not attest the selected endpoint"
                    )
                _save(
                    root / "ready.json",
                    dict(ready, guest=guest.name, artifact=self.build),
                )
                self._live[role] = (proc, owner, guest.network)
                yield ready
            finally:
                self._live.pop(role, None)
                proc.stdin.close()
                try:
                    try:
                        code = proc.wait(timeout=8)
                    except subprocess.TimeoutExpired as error:
                        proc.terminate()
                        try:
                            proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=4)
                        raise RuntimeError(
                            "UDP frontend did not close from its owner pipe"
                        ) from error
                    if ready is not None:
                        result = _reply(proc)
                        if (
                            code
                            or result.get("closed") is not True
                            or any(result.get(k) != v for k, v in common.items())
                        ):
                            raise RuntimeError(
                                "UDP frontend did not close its owned sockets"
                            )
                        _save(root / "closed.json", result)
                finally:
                    proc.stdout.close()

    @contextmanager
    def reference_guest(self, guest):
        address = private_ipv4(guest.ipv4)
        if (
            not self._live
            or guest.record.get("network_mode") != "nat"
            or address in (self.phone, self.lan)
        ):
            raise ValueError("expected a distinct live Linux reference guest")

        def update(endpoint, operation):
            process, owner, network = endpoint
            if network != guest.network:
                raise ValueError(
                    "the reference guest and publication use different networks"
                )
            message = {"operation": operation, "address": address, "owner": owner}
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()
            if _reply(process) != message:
                raise ValueError("UDP reference guest admission was not acknowledged")

        with ExitStack() as grants:
            for endpoint in self._live.values():
                update(endpoint, "admit")
                grants.callback(update, endpoint, "revoke")
            yield
        _save(
            self.directory / "reference-guest.json",
            {"guest": guest.name, "address": address, "revoked": True},
        )


def owned_udp_ingress(ingress):
    """A single, UDP-only proxy endpoint can use the dedicated publisher."""
    return not ingress.get("tcp") and len(ingress.get("udp", ())) == 1


def peer_udp_carrier(profile, ingress):
    """Select the physical UDP carrier independently of a MASQUE node resolver."""
    if owned_udp_ingress(ingress):
        return ingress["udp"][0]
    case = profile.case or {}
    if (
        profile.backend == "masque"
        and case.get("node_dns")
        and case.get("network") != "h2"
    ):
        from .port_budget import masque_dns_port

        dns = masque_dns_port(case)
        if ingress == {"tcp": [dns], "udp": sorted((case["port"], dns))}:
            return case["port"]
    return None
