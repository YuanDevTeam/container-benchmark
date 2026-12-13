"""Build and own one private Vole Matrix Test session on an explicit handset."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path

from .android_realm_publication import build_realm_publisher
from .android_udp_publication import build_publisher
from .inputs import save, sha256, source_identity
from .mac_driver import _json
from .mac_full_plan import ANDROID_PACKET_PATH, digest
from .mac_full_runtime import FullRouteObserver, _run_root
from .mac_http_h2_source import h2_source
from .native_load_generator_build import CARGO_COMPILER_OVERRIDES, stage_generator
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT

PACKAGE = "io.github.yuandevteam.vole.matrix"
FIXTURE = FIXTURE_ROOT / "android_matrix"
ABI = "arm64-v8a"


def build(root, source, *, version):
    root = _run_root(root)
    root.mkdir(parents=True, mode=0o700)
    core, benchmark = source_identity(source), source_identity(BENCHMARK_ROOT)
    app = root / "android_matrix"
    shutil.copytree(
        FIXTURE, app, ignore=shutil.ignore_patterns(".gradle", "build", "target")
    )
    shared = stage_generator(root / "native_load_generator")
    shutil.copyfile(source / "Cargo.lock", app / "jni/Cargo.lock")
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in CARGO_COMPILER_OVERRIDES
        and not k.startswith("CARGO_PROFILE_")
        and not k.startswith("VOLE_")
        and not k.endswith("_RUSTFLAGS")
    }
    libs = root / "jniLibs"
    env.update(
        VOLE_ANDROID_OUTPUT_DIR=str(libs),
        VOLE_ANDROID_TARGETS="aarch64-linux-android",
        VOLE_BUILD_PROFILE="release",
        VOLE_FEATURES="ffi,http-js-quickjs",
    )
    subprocess.run(
        [
            "uv",
            "run",
            "--project",
            str(source / "scripts"),
            "--locked",
            "vole-scripts",
            "build",
            "android",
        ],
        check=True,
        cwd=source,
        env=env,
    )
    subprocess.run(
        ["cargo", "ndk", "-t", ABI, "-p", "29", "-o", str(libs), "build", "--release"],
        check=True,
        cwd=app / "jni",
        env=env | {"RUSTFLAGS": "-Clink-arg=-Wl,-z,max-page-size=16384"},
    )
    subprocess.run(
        [
            "gradle",
            "--no-daemon",
            f"-PmatrixBuild={root}",
            f"-PmatrixVersion={version}",
            "assembleDebug",
        ],
        check=True,
        cwd=app,
        env=env,
    )
    (apk,) = (root / "apk/outputs/apk/debug").glob("*.apk")
    with zipfile.ZipFile(apk) as archive:
        for name in ("libvole.so", "libmatrix_driver.so", "libc++_shared.so"):
            with archive.open(f"lib/{ABI}/{name}") as lib:
                if hashlib.file_digest(lib, "sha256").hexdigest() != sha256(
                    libs / ABI / name
                ):
                    raise RuntimeError(f"APK does not contain the selected {name}")
    result = {
        "schemaVersion": 1,
        "kind": "android-matrix",
        "profile": "release",
        "target": "aarch64-linux-android",
        "source": core,
        "benchmarkSource": benchmark,
        "h2Source": h2_source(source),
        "builderJoinedBeforeLoad": True,
        "binaryPath": str(apk),
        "binarySHA256": sha256(apk),
        "coreSHA256": sha256(libs / ABI / "libvole.so"),
        "generatorSHA256": sha256(libs / ABI / "libmatrix_driver.so"),
        "sharedSources": shared,
        "fixtureSources": {"src/" + name: value for name, value in shared.items()},
        "sharedSourcesSHA256": digest(shared),
        "udpPublisher": build_publisher(root / "android-udp-publisher"),
        "realmPublisher": build_realm_publisher(root / "android-realm-publisher"),
    }
    if source_identity(source) != core or source_identity(BENCHMARK_ROOT) != benchmark:
        raise RuntimeError("sources changed during Android build")
    save(root / "build.json", result)
    return result


class Device:
    def __init__(self, serial):
        if not serial.strip():
            raise ValueError("select the exact Android serial")
        self.prefix = ["adb", "-s", serial]
        self.serial_identity = digest(serial)

    def adb(self, *args, timeout=15, **kwargs):
        return subprocess.run(
            [*self.prefix, *args],
            check=True,
            capture_output=True,
            timeout=timeout,
            **kwargs,
        ).stdout

    def shell(self, *args, **kwargs):
        return self.adb("shell", "-T", shlex.join(args), **kwargs).decode().strip()

    def private(self, command, **kwargs):
        return self.shell("run-as", PACKAGE, "sh", "-c", command, **kwargs)

    def apk_digest(self):
        paths = self.shell(
            "sh", "-c", f"pm path {PACKAGE} || test $? -eq 1"
        ).splitlines()
        if not paths:
            return None
        if len(paths) != 1 or not paths[0].startswith("package:/data/app/"):
            raise ValueError("expected a single base APK from adb install")
        return self.shell("sha256sum", paths[0][8:]).split()[0]

    def vpn_pid(self):
        return self.shell("sh", "-c", f"pidof {PACKAGE}:vpn || test $? -eq 1")

    def start(self, *extras):
        reply = self.shell(
            "am",
            "start",
            "-W",
            "-n",
            f"{PACKAGE}/.MatrixActivity",
            *extras,
            timeout=40,
        )
        if "Status: ok" not in reply or "Error:" in reply:
            raise RuntimeError("Android did not launch MatrixActivity")

    def install(self, build):
        apk = Path(build["binaryPath"])
        if sha256(apk) != build["binarySHA256"] or self.vpn_pid():
            raise RuntimeError("changed Android artifact or active test VPN")
        if self.apk_digest() != build["binarySHA256"]:
            self.adb("install", "-r", str(apk), timeout=180)
        if self.apk_digest() != build["binarySHA256"]:
            raise RuntimeError("device APK identity mismatch")
        self.start()

    @contextmanager
    def controller(self, manifest):
        port = int(
            self.adb(
                "forward", "--no-rebind", "tcp:0", f"tcp:{manifest['controllerPort']}"
            )
        )
        try:
            yield manifest | {"controllerPort": port}
        finally:
            self.adb("forward", "--remove", f"tcp:{port}")

    def memory(self, pid):
        text = self.shell("dumpsys", "meminfo", "--local", "-s", str(pid), timeout=6)
        if f"pid {pid} [{PACKAGE}:vpn]" not in text:
            return {}
        return {
            name: int(match[1]) * 1024
            for name in ("PSS", "RSS")
            if (match := re.search(rf"TOTAL {name}:\s*(\d+)", text))
        }

    def stage(self, remote, inputs, manifest, phone, peer_files):
        private = self.private("pwd")
        if not re.fullmatch(rf"/data/(?:user/\d+|data)/{re.escape(PACKAGE)}", private):
            raise RuntimeError("expected a private Android application data directory")
        base = private + "/" + remote
        files = {
            "launch.json": json.dumps({"phoneIPv4": phone}).encode(),
            "tls/mitm-ca.pem": (inputs / "tls/mitm-ca.pem").read_bytes(),
            "acceptance-manifest.json": (
                inputs / "acceptance-manifest.json"
            ).read_bytes(),
        }
        document = _json(inputs / "core-config.json")
        document["dataDir"] = base
        for node in document["config"].get("proxies", ()):
            for field, filename in (
                ("certificate", "client.pem"),
                ("private-key", "client.key"),
            ):
                local = peer_files / "peer-tls" / filename
                if node.get(field) == str(local):
                    files["peer-tls/" + filename] = local.read_bytes()
                    node[field] = base + "/peer-tls/" + filename
        files["core-config.json"] = json.dumps(document).encode()
        copied = dict(manifest)
        for field in (
            "outputFile",
            "measurementBarrierFile",
            "caFile",
            "caCertFile",
            "acceptanceManifestFile",
            "coreConfigFile",
        ):
            copied[field] = (
                base + "/" + Path(manifest[field]).relative_to(inputs).as_posix()
            )
        files["manifest.json"] = json.dumps(copied).encode()
        for name in ("geoip.dat", "geosite.dat"):
            files["geodata/" + name] = (inputs / "geodata" / name).read_bytes()
        self.private(f"umask 077; cd {remote} && mkdir geodata tls peer-tls")
        for name, data in files.items():
            hashed = self.private(
                f"umask 077; cd {remote} && cat > {name} && sha256sum {name}",
                input=data,
                timeout=100,
            )
            if hashed.split()[0] != hashlib.sha256(data).hexdigest():
                raise RuntimeError("Android private staging hash mismatch")
        self.private(f"touch {remote}/pending")

    def run(self, inputs, manifest, build, phone, peer_files, record):
        identifier = manifest["runID"]
        if not re.fullmatch("[0-9a-f]{32}", identifier):
            raise ValueError("expected a fresh owned run ID")
        if self.apk_digest() != build["binarySHA256"] or self.vpn_pid():
            raise RuntimeError(
                "install this build in place and close the previous test VPN"
            )
        remote = f"files/matrix/{identifier}"
        self.private(f"umask 077; mkdir -p files/matrix && mkdir {remote}")
        started = False
        host = None
        try:
            self.stage(remote, inputs, manifest, phone, peer_files)
            with (
                self.controller(manifest) as forwarded,
                PhoneObserver(forwarded, self) as observer,
            ):
                record["routing"] = observer.record
                started = True
                self.start("--es", "window", identifier)
                host, samples = self.wait(remote, timeout=255)
            if host.get("runID") != identifier or host.get("status") != "JOINED":
                raise RuntimeError("MatrixActivity did not report an orderly exit")
            driver = json.loads(self.private(f"cat {remote}/driver-result.json"))
            barrier = self.private(
                f"cd {remote} && if test -f measurement-barrier.json; "
                "then cat measurement-barrier.json; fi"
            )
            if barrier:
                observer.record["measurementBarrier"] = json.loads(barrier)
            if self.apk_digest() != build["binarySHA256"]:
                raise RuntimeError("installed Android build changed during measurement")
            self.attach(host, driver, samples, manifest, record)
        finally:
            if started and host is None:
                self.private(f"touch {remote}/cancel")
                host, _ = self.wait(remote, timeout=30)
            until = time.monotonic() + 10
            while self.vpn_pid() and time.monotonic() < until:
                time.sleep(0.2)
            if self.vpn_pid():
                raise RuntimeError("test VPN still owns the staged window")
            self.private(f"rm -rf {remote}")
            record["isolation"]["restored"] = True

    def wait(self, remote, *, timeout):
        end = time.monotonic() + timeout
        samples = []
        sample_at = 0
        while time.monotonic() < end:
            reply = self.private(
                f"cd {remote} && if test -f host-result.json; "
                "then cat host-result.json; "
                "elif test -f vpn-ready.json; then cat vpn-ready.json; fi"
            )
            if reply:
                status = json.loads(reply)
                if "status" in status:
                    return status, samples
                if time.monotonic() >= sample_at:
                    sample_at = time.monotonic() + 2
                    try:
                        sample = self.memory(int(status["vpnPID"]))
                    except (subprocess.SubprocessError, ValueError):
                        sample = {}
                    if sample:
                        samples.append(sample)
            time.sleep(0.5)
        raise TimeoutError("missing terminal Android host receipt")

    def attach(self, host, driver, samples, manifest, record):
        ready, vpn = host["ready"], host["vpn"]
        identity = (
            ready["vpnPID"] == vpn["vpnPID"] != host["activityPID"]
            and ready["runID"] == vpn["runID"] == driver["runID"] == manifest["runID"]
            and driver["windowID"] == manifest["windowID"]
            and ready["vpnNetwork"] == driver["tunnelNetworkHandle"]
            and ready["ethernetNetwork"] == driver["physicalNetworkHandle"]
            and ready["vpnNetwork"] != ready["ethernetNetwork"]
            and ready["interface"] != ready["ethernetInterface"]
            and ready["mtu"] == 9000
            and vpn["protectedSockets"] > 0
        )
        joined = host["monitorJoined"] and driver["nativeIO"]["joined"]
        closed = vpn["normalStop"] and vpn["stopped"] and vpn["destroyed"]
        lifecycle = {
            "normalStop": closed,
            "coreExited": closed,
            "allOwnersJoined": joined and closed,
            "noForcedKill": closed,
            "noAbnormalExit": joined and closed and driver["executionOK"],
        }
        record["driver"] = driver | {
            "tun": {"kind": ANDROID_PACKET_PATH if identity else None},
            "deviceLifecycle": lifecycle,
        }
        record["driverProcess"] = {
            "processID": host["activityPID"],
            "joined": joined,
            "processGroupEmpty": joined and closed,
            "outputReaderJoined": joined,
            "exit_code": 0 if joined and driver["executionOK"] else 1,
        }
        record["environment"] = {
            "platform": "Android",
            "architecture": "arm64",
            "hostIdentity": self.serial_identity,
            "queueIdentity": {"mtu": ready["mtu"], "client": "VpnService"},
            "environmentIdentity": digest(
                {
                    "android": self.shell("getprop", "ro.build.fingerprint"),
                    "kernel": self.shell("uname", "-r"),
                    "ethernet": ready["ethernetInterface"],
                }
            ),
        }
        record["android"] = {
            "monitorJoined": host["monitorJoined"],
            "ready": ready,
            "lifecycle": lifecycle,
            "cpuMS": vpn["cpuMS"],
            "identity": {
                "vpnPID": vpn["vpnPID"],
                "freshVPNProcess": identity,
                "vpnSessionContinuous": identity and host["completed"],
                "nativeTunVerified": identity,
                "nativeExecutionVerified": identity and driver["executionOK"],
            },
            "memory": {
                "scope": "android-vpn-process",
                "metric": "pss",
                "source": "dumpsys-meminfo",
                "peakKind": "sampled",
                "available": any("PSS" in row for row in samples),
                "samples": len(samples),
                "peakBytes": max(
                    (s["PSS"] for s in samples if "PSS" in s), default=None
                ),
                "rssReferenceBytes": max(
                    (s["RSS"] for s in samples if "RSS" in s), default=None
                ),
            },
        }


class PhoneObserver(FullRouteObserver):
    """Compare the controller's last reply to the barrier in the handset clock."""

    def __init__(self, manifest, device):
        super().__init__(manifest)
        self.device = device

    def _observe(self):
        try:
            super()._observe()
        finally:
            # A device timestamp obtained *after* the final response is an upper
            # bound. Never compare the Mac wall clock to the handset barrier.
            self.record["lastQueryFinishedUnixNS"] = None
            try:
                self.record["lastQueryFinishedUnixNS"] = int(
                    self.device.shell("date", "+%s%N", timeout=2)
                )
            except (ValueError, OSError, subprocess.SubprocessError):
                self.record["clockUnavailable"] = True
