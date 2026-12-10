"""Keep the Android Realm STUN mapping usable for the negotiated business peer."""

import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path

from .android_udp_publication import AndroidUdpPublication, _reply, _save
from .inputs import sha256
from .mac_full_runtime import private_ipv4
from .paths import FIXTURE_ROOT

SOURCE = FIXTURE_ROOT / "android_realm_publisher/main.go"


def build_realm_publisher(binary):
    binary = Path(binary).resolve()
    binary.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["go", "build", "-trimpath", "-o", str(binary), str(SOURCE)], check=True
    )
    return {
        "binary": str(binary),
        "binarySHA256": sha256(binary),
        "sourceSHA256": sha256(SOURCE),
        "goVersion": subprocess.check_output(["go", "version"], text=True).strip(),
    }


class AndroidRealmPublication(AndroidUdpPublication):
    source_files = staticmethod(lambda: [SOURCE])

    @contextmanager
    def publish_realm(self, guest, business, stun):
        private = private_ipv4(guest.ipv4)
        if (
            private in (self.lan, self.phone)
            or guest.record.get("network_mode") != "nat"
            or self._live
            or not all(type(p) is int and 1024 <= p <= 65535 for p in (business, stun))
            or business == stun
        ):
            raise ValueError(
                "Realm requires one owned guest and two distinct UDP ports"
            )
        root = self.directory / "realm"
        root.mkdir(mode=0o700, exist_ok=False)
        owner = uuid.uuid4().hex
        command = [
            str(self.binary),
            self.lan,
            private,
            str(business),
            str(stun),
            self.phone,
            owner,
            self.directory.name,
        ]
        with (root / "stderr.log").open("x") as errors:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                text=True,
            )
            spec = dict(
                run=owner,
                window=self.directory.name,
                pid=proc.pid,
                role="realm",
                allowed=self.phone,
                front=[f"{self.lan}:{p}" for p in (business, stun)],
                backend=[f"{private}:{p}" for p in (business, stun)],
            )
            ready = None
            try:
                ready = _reply(proc)
                if ready.get("ready") is not True or any(
                    ready.get(k) != v for k, v in spec.items()
                ):
                    raise ValueError("Realm frontend failed to attest both bound ports")
                _save(
                    root / "ready.json",
                    dict(ready, guest=guest.name, artifact=self.build),
                )
                self._live["realm"] = (proc, owner, guest.network)
                yield ready
            finally:
                self._live.pop("realm", None)
                proc.stdin.close()
                try:
                    try:
                        code = proc.wait(timeout=8)
                    except subprocess.TimeoutExpired as exc:
                        proc.terminate()
                        try:
                            proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=4)
                        raise RuntimeError(
                            "Realm frontend failed to join its sockets and readers"
                        ) from exc
                    if ready is not None:
                        receipt = _reply(proc)
                        if (
                            code
                            or receipt.get("closed") is not True
                            or any(receipt.get(k) != v for k, v in spec.items())
                        ):
                            raise RuntimeError(
                                "Realm frontend owner or shutdown did not match"
                            )
                        _save(root / "closed.json", receipt)
                finally:
                    proc.stdout.close()
