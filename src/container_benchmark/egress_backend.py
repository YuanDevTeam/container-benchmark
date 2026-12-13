"""Own a narrow Wintun CLI or signed BindingProbe session for one scenario."""

import ctypes
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .inputs import sha256
from .paths import FIXTURE_ROOT
from .windows_egress import powershell_env

STATE = FIXTURE_ROOT / "windows_egress" / "backend-state.ps1"
WINTUN_X64 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
TARGET = "10.253.0.5"
PROFILE = "Vole Binding Probe"


class AnchorUnavailable(ValueError):
    """The requested WinRT wake transport was not assigned to this session."""


def _state(args):
    query = json.dumps({"backend": args.backend, "core": str(args.core_exe)})
    return json.loads(
        subprocess.check_output(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                STATE.read_text(encoding="utf-8"),
            ],
            env=powershell_env(VOLE_EGRESS_BACKEND=query),
            timeout=20,
            encoding="utf-8",
        )
    )


def _restored(args, baseline):
    deadline = time.monotonic() + 25
    while _state(args) != baseline:
        if time.monotonic() >= deadline:
            raise ValueError("check VPN owners, test device, routes and NRPT cleanup")
        time.sleep(0.4)


def _wintun_config():
    return {
        "ipv6": False,
        "mode": "rule",
        "mixed-port": 0,
        "geo-auto-update": False,
        "dns": {"enable": False},
        "tun": {
            "enable": True,
            "device": "VoleEgressTest",
            "mtu": 1400,
            "auto-route": True,
            "auto-detect-interface": True,
            "route-address": [TARGET + "/32"],
        },
        "rules": ["MATCH,DIRECT"],
    }


class _Wintun:
    def __init__(self, args, evidence):
        self.args = args
        self.evidence = evidence
        self.proc = None
        self.owner = None

    def start(self, root):
        # Vole handles Ctrl+Break. Its own console group confines the stop to
        # this child, including when Python itself receives a cancellation.
        config = root / "config.yaml"
        config.write_text(json.dumps(_wintun_config()), encoding="utf-8")
        self.evidence.update(driverSHA256=WINTUN_X64, configSHA256=sha256(config))
        self.proc = subprocess.Popen(
            [str(self.args.core_exe), "-d", str(root), "-f", str(config)],
            cwd=root,
            env={k: v for k, v in os.environ.items() if not k.startswith("VOLE_")},
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def verify(self, result, *, lost_wifi=False):
        net = result["network"]
        (owner,) = net["owners"]
        if (
            not net["wintun"]
            or self.proc.poll() is not None
            or owner["pid"] != self.proc.pid
            or (self.owner and owner != self.owner)
            or net["dns"]
        ):
            raise ValueError("observed Wintun owner or DNS differs from the test CLI")
        self.owner = owner
        result["lifecycle"] = {"pid": self.proc.pid, "rebuilt": False}
        self.evidence.update(sessions=1, startup="PASS")

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is not None:
            raise ValueError("Wintun CLI exited before shutdown")
        try:
            self.proc.send_signal(signal.CTRL_BREAK_EVENT)
            if self.proc.wait(timeout=20) != 0:
                raise ValueError("Wintun CLI did not exit cleanly")
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)


class _Log:
    """Read only records appended after preflight, including one 1 MiB rotation."""

    def __init__(self, path):
        self.path = path
        try:
            self.before = path.stat()
        except FileNotFoundError:
            self.before = None

    def lines(self):
        if not self.before:
            return self.path.read_text(encoding="utf-8").splitlines()
        path = self.path
        rotated = not os.path.samestat(path.stat(), self.before)
        if rotated:
            path = path.with_suffix(".previous.log")
        with path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not os.path.samestat(info, self.before)
                or info.st_size < self.before.st_size
            ):
                raise ValueError("cannot attribute rotated diagnostic log")
            stream.seek(self.before.st_size)
            data = stream.read()
        if rotated:
            data += self.path.read_bytes()
        return data.decode("utf-8").splitlines()


_APPROVAL = re.compile(
    r"binding approval anchor=(\d+) verified=(true|false) revision=(\d+) "
    r"interfaces=\[([\d, ]+)\]"
)
_BINDING = re.compile(
    r"binding probe pid=(\d+) ifIndex=(\d+) source=(\S+) revision=(\d+) "
    r"tcp=ok udp=ok old=(none|draining|revoked)"
)
_START = "Session Host starting"
_STOP = "Session Host stopped"
_OPEN = "shared packet mapping opened"
_DYNAMIC = (
    "auto-route=true (routes and DNS managed by VpnChannel), "
    "auto-detect-interface=true (business egress dynamic)"
)
_ARMED = "Windows network recovery armed"
_CLEANED = "Windows network recovery requested after session cleanup"
_ACTIVATE = "requesting one Windows VPN profile activation"
_PREPARE = "shared packet mapping prepared"
_ACCEPT = "shared packet mapping accepted by Session Host"
_LOST = "fail-closed stop requested: physical network is no longer available"
_STOPPED = "fail-closed channel Stop completed"
_EXIT = re.compile(r"Windows VPN Provider exit code=[01] disconnected=true")


def _lifecycle(session, provider, sessions, *, stopped=False):
    """Match the complete ordered activation chain, not just the latest PID."""
    if any(
        line.startswith(
            (
                "Session Host failed",
                "Session Host startup failed",
                "shared packet channel failed",
                "binding probe socket error",
                "binding probe unexpected path",
                "Windows network recovery not armed",
            )
        )
        for line in session + provider
    ):
        raise ValueError("UWP Session Host or packet channel failure")
    generation = [_START, _OPEN, _DYNAMIC, _ARMED]
    session_events = [
        "exit" if _EXIT.fullmatch(line) else line
        for line in session
        if line in (*generation, _CLEANED, _ACTIVATE)
        or line.startswith(("Windows VPN Provider exit code=", "auto-route="))
    ]
    recovery = [_CLEANED, "exit", _ACTIVATE, *generation]
    # The old host can finish after the next host's first binding.
    stops = sessions - 1 + int(stopped)
    if (
        session_events != generation + recovery * (sessions - 1)
        or session.count(_STOP) != stops
        or any(
            sum(s.startswith("shared packet queue disconnect:") for s in log) != stops
            for log in (session, provider)
        )
    ):
        raise ValueError("missing or unexpected UWP session activation or cleanup")
    pair = [_PREPARE, _ACCEPT]
    events = [
        line
        for line in provider
        if line in (*pair, _STOP, _STOPPED) or line.startswith("fail-closed stop")
    ]
    if events != (
        pair + [_LOST, _STOPPED, _STOP, *pair] * (sessions - 1) + [_STOP] * int(stopped)
    ):
        raise ValueError("incomplete Provider stop or shared packet mapping")
    counters = [
        {"encapsulated": int(m[1]), "decapsulated": int(m[2])}
        for line in provider
        if (m := re.match(r"disconnect: encapsulated=(\d+) decapsulated=(\d+)\b", line))
    ]
    if len(counters) != stops or any(min(c.values()) <= 0 for c in counters):
        raise ValueError("no bidirectional Provider traffic for a measured session")
    return counters


def _invoke(action):
    alias = Path(os.environ["LOCALAPPDATA"]) / (
        "Microsoft/WindowsApps/vole-binding-probe.exe"
    )
    cmd = [str(alias), action]
    if action == "start":
        cmd.append(TARGET)
    proc = subprocess.run(cmd, capture_output=True, timeout=40, encoding="utf-8")
    # Keep the snapshot token and raw process output out of all reports.
    try:
        reply = json.loads(proc.stdout)
        if not proc.returncode and reply["success"] is True:
            data = reply["data"]
            return data["status"], data.get("snapshotToken")
    except (KeyError, ValueError, TypeError):
        pass
    raise ValueError(f"signed BindingProbe {action} failed")


class _Uwp:
    def __init__(self, args, evidence, baseline):
        self.args = args
        self.evidence = evidence
        self.package = baseline["package"]
        self.logs = Path(os.environ["LOCALAPPDATA"]) / (
            f"Packages/{baseline['family']}/LocalState/logs"
        )
        self.owner = self.anchor = self.token = None
        self.approval_revision = self.sessions = 0

    def start(self, root):
        self.session = _Log(self.logs / "windows-vpn-session.log")
        self.provider = _Log(self.logs / "windows-vpn-provider.log")
        status, snapshot = _invoke("start")
        if status != "connected" or not isinstance(snapshot, str) or not snapshot:
            raise ValueError("BindingProbe did not start a new snapshot")
        self.token = snapshot
        self.evidence.update(package=self.package, startup="PASS")

    def verify(self, result, *, lost_wifi=False):
        net = result["network"]
        (owner,) = net["owners"]
        if (
            not net["vpn"]
            or net["dns"]
            or net["package"]["name"] != self.package
            or _invoke("status") != ("connected", self.token)
        ):
            raise ValueError("signed profile, snapshot or resolver state changed")
        session = self.session.lines()
        provider = self.provider.lines()
        approvals = [m for line in provider if (m := _APPROVAL.fullmatch(line))]
        bindings = [m for line in session if (m := _BINDING.fullmatch(line))]
        if not approvals or not bindings:
            raise ValueError("missing fresh Provider approval or host binding")
        approval, binding = approvals[-1], bindings[-1]
        a, b = self.args.uplink_a, self.args.uplink_b
        anchor = int(approval[1])
        wanted = {"a": a, "b": b, None: None}[self.args.anchor]
        approved = {int(i) for i in approval[4].split(",")}
        only_a = result["phase"] == "a-only"
        only_b = result["phase"] == "b-only"
        if (
            anchor not in {a, b}
            or anchor not in approved
            or (only_a and (anchor != a or b in approved))
            # Provider approvals may include virtual LAN adapters without a
            # default route. The observer independently checks all live uplinks.
            or (only_b and (self.owner or wanted != b or anchor != b or a in approved))
            or (
                not only_a
                and not only_b
                and (approval[2] != "true" or not {a, b} <= approved)
            )
        ):
            raise ValueError("Provider approval does not match live physical links")
        rebuilt = self.owner is not None and self.owner != owner
        lost_anchor = lost_wifi and self.anchor != a
        if rebuilt:
            if not lost_anchor or self.owner["pid"] == owner["pid"]:
                raise ValueError("unexpected Session Host replacement")
        elif self.owner:
            if anchor != self.anchor:
                raise ValueError("wake transport changed without a new session")
            if lost_anchor and (
                not self.args.scenario.startswith("rapid-")
                or int(approval[3]) <= self.approval_revision
            ):
                raise ValueError("lost primary transport without proven recovery")
        sessions = self.sessions + int(not self.owner or rebuilt)
        counters = _lifecycle(session, provider, sessions)
        pid, index, ip, revision, old = binding.groups()
        if (
            int(pid) != owner["pid"]
            or int(index) != result["selected"]
            or ip != result["flows"]["tcp"]["coreSocket"]["ip"]
        ):
            raise ValueError("latest diagnostic binding does not match the active flow")
        if self.owner is None:
            self.evidence["initialAnchor"] = anchor
            if wanted and anchor != wanted:
                # The first approved binding can follow the actual transport
                # before the desired business leg is approved. This case never
                # exercised the requested transport, regardless of its old leg.
                raise AnchorUnavailable(
                    "requested initial WinRT transport not assigned"
                )
        if (
            (not self.owner and old != "none")
            or (self.owner and not rebuilt and only_a and old != "revoked")
            or (self.args.scenario == "priority" and self.owner and old != "draining")
        ):
            raise ValueError("unexpected previous binding state")
        self.owner, self.anchor = owner, anchor
        self.approval_revision, self.sessions = int(approval[3]), sessions
        result["lifecycle"] = {
            "pid": owner["pid"],
            "anchor": anchor,
            "rebuilt": rebuilt,
            "approvalRevision": int(approval[3]),
            "approvedInterfaces": sorted(approved),
            "crossInterfaceVerified": approval[2] == "true",
            "bindingRevision": int(revision),
            "old": old,
        }
        self.evidence.update(
            sessions=sessions, activations=sessions - 1, providerCounters=counters
        )

    def stop(self):
        if not self.token:
            return
        # The signed API stops by profile name. Never cancel a foreign start,
        # including a snapshot installed while our old session is disconnecting.
        if _invoke("status")[1] != self.token:
            raise ValueError("refusing to stop a different UWP snapshot")
        _invoke("stop")
        deadline = time.monotonic() + 25
        while _invoke("status")[0] != "disconnected":
            if time.monotonic() >= deadline:
                raise ValueError("BindingProbe did not disconnect")
            time.sleep(0.4)

    def finished(self):
        self.evidence["providerCounters"] = _lifecycle(
            self.session.lines(), self.provider.lines(), self.sessions, stopped=True
        )


def preflight(args):
    """Reject occupied resources before the controller touches either card."""
    if sys.platform != "win32" or args.target != TARGET:
        raise ValueError("backend requires native Windows and the isolated target")
    uwp = args.backend == "uwp"
    if uwp:
        if args.profile_name != PROFILE or args.tun_ip != "198.18.0.2":
            raise ValueError("expected BindingProbe profile and address")
    elif (
        args.backend != "wintun"
        or args.tun_ip != "198.18.0.1"
        or args.profile_name
        or sha256(args.core_exe.with_name("wintun.dll")) != WINTUN_X64
    ):
        raise ValueError("expected narrow Wintun and the official x64 driver")
    elif not ctypes.windll.kernel32.GetConsoleProcessList((ctypes.c_uint32 * 1)(), 1):
        raise ValueError("start Wintun from a Windows console for graceful stop")
    baseline = _state(args)
    if baseline["busy"]:
        raise ValueError("active VPN, owner, reserved address or route before startup")
    if uwp and _invoke("status")[0] != "disconnected":
        raise ValueError("an active session owns the BindingProbe profile")
    return baseline


@contextmanager
def backend(args, report):
    """Acquire only a fresh test backend, and verify cleanup even on failure."""
    baseline = preflight(args)
    uwp = args.backend == "uwp"
    evidence = report["backendEvidence"] = {"startup": "NOT RUN", "cleanup": "NOT RUN"}
    vpn = _Uwp(args, evidence, baseline) if uwp else _Wintun(args, evidence)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as directory:
        try:
            evidence["startup"] = "FAIL"
            vpn.start(Path(directory).resolve())
            yield vpn
        finally:
            evidence["cleanup"] = "FAIL"
            try:
                vpn.stop()
            finally:
                _restored(args, baseline)
            evidence["cleanup"] = "PASS"
    if uwp:
        vpn.finished()
