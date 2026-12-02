"""Own Linux IFB shaping for one isolated macOS real-utun weak-network window."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

from .linux_builder import LinuxGuest
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .port_budget import MAX_FEATURE_PORTS

NANOSECONDS = 10**9
TOOL = "/src/benchmark/fixtures/workload/weak_netem.py"
AGGREGATE_RATES = {"up": 30, "down": 60}
DIRECTIONS = ("up", "down")
TRANSITIONS = (("enable", 20), ("disable", 80))
MANAGEMENT = frozenset((22, 53, 123, 853, 24004, 28200, 29090))
RFC1918 = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


@dataclass(frozen=True, slots=True)
class WeakNetemTarget:
    role: str
    guest: LinuxGuest
    client_ipv4: str
    destination_ipv4: str
    tcp_ports: tuple[int, ...]
    udp_ports: tuple[int, ...]
    excluded_ports: tuple[int, ...] = field(default=(), kw_only=True)
    interface: str = field(default="eth0", kw_only=True)


def _ipv4(value):
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not any(address in network for network in RFC1918):
        raise ValueError(
            "weak-network target requires a canonical private IPv4 address"
        )
    return value


def _ports(values):
    selected = list(islice(values, 65))
    if len(selected) > 64 or any(
        type(port) is not int or not 1 <= port <= 65535 for port in selected
    ):
        raise ValueError("weak-network port list is invalid or exceeds 64 entries")
    return sorted(set(selected))


def _config(target, *, run_id, window_id):
    tcp, udp, excluded = map(
        _ports, (target.tcp_ports, target.udp_ports, target.excluded_ports)
    )
    selected = set(tcp) | set(udp)
    limit = MAX_FEATURE_PORTS if target.role == "peer" else 67
    if not 0 < len(selected) <= limit or selected.intersection(
        MANAGEMENT | set(excluded)
    ):
        raise ValueError(
            "weak-network ports overlap management or exceed the rate scope"
        )
    client, destination = map(_ipv4, (target.client_ipv4, target.destination_ipv4))
    if client == destination or target.interface != "eth0":
        raise ValueError(
            "weak-network target must identify its Linux business interface"
        )
    rates = AGGREGATE_RATES if target.role == "peer" else {"up": 15, "down": 30}
    return {
        "runID": run_id,
        "windowID": window_id,
        "role": target.role,
        "interface": target.interface,
        "clientIPv4": client,
        "destinationIPv4": destination,
        "tcpPorts": tcp,
        "udpPorts": udp,
        "excludedPorts": excluded,
        "ratesMbps": dict(rates),
    }


def _target_evidence(record):
    enabled, disabled = record.get("enable"), record.get("disable")
    if not enabled or not disabled:
        return False
    for direction in DIRECTIONS:
        baseline = enabled["qdiscsBefore"][direction]
        final = disabled["qdiscs"][direction]
        record.setdefault("deltas", {})[direction] = {
            key: final[key] - baseline[key] for key in ("packets", "bytes", "drops")
        }
    record["durationGuestNS"] = {
        "lower": disabled["startedGuestMonotonicNS"]
        - enabled["finishedGuestMonotonicNS"],
        "upper": disabled["finishedGuestMonotonicNS"]
        - enabled["startedGuestMonotonicNS"],
    }
    return 0 < record["durationGuestNS"]["lower"] <= record["durationGuestNS"][
        "upper"
    ] and all(
        record["deltas"][direction]["packets"] > 0
        and record["deltas"][direction]["bytes"] > 0
        and record["deltas"][direction]["drops"] >= 0
        and enabled["gatesBefore"][direction] is False
        and enabled["gatesAfter"][direction] is True
        and disabled["gatesBefore"][direction] is True
        and disabled["gatesAfter"][direction] is False
        for direction in DIRECTIONS
    )


class WeakNetem:
    """Preinstall disabled filters and bracket transitions on the Mac's clock."""

    def __init__(self, root, *, run_id, window_id, targets):
        self.root = Path(root).resolve(strict=True)
        work = (BENCHMARK_ROOT / ".work").resolve(strict=True)
        if self.root == work or not self.root.is_relative_to(work):
            raise ValueError("weak-network logs require an owned work window")
        if any(
            not isinstance(value, str)
            or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) is None
            for value in (run_id, window_id)
        ):
            raise ValueError("weak-network requires a bounded exact window identity")
        self.targets = tuple(targets)
        roles = {target.role for target in self.targets}
        if roles not in ({"hit", "miss"}, {"peer"}) or len(roles) != len(self.targets):
            raise ValueError(
                "weak-network requires the two DIRECT origins or one PROXY peer"
            )
        self.configs = {
            target.role: _config(target, run_id=run_id, window_id=window_id)
            for target in self.targets
        }
        names = set()
        for target in self.targets:
            guest = target.guest
            expected_role = (
                "protocol-peer"
                if target.role == "peer"
                else f"full-origin-{target.role}"
            )
            if (
                not isinstance(guest, LinuxGuest)
                or guest.root.resolve() != self.root
                or guest.role != expected_role
                or guest.record.get("network_mode") != "nat"
                or guest.record.get("started") is not True
                or guest.record.get("joined") is True
                or guest.ipv4 != target.destination_ipv4
                or guest.name in names
            ):
                raise ValueError(
                    "weak-network requires an exact live owned Linux guest"
                )
            names.add(guest.name)
        self.log_root = self.root / "weak-netem"
        self.fixture_digest = hashlib.sha256(
            (FIXTURE_ROOT / "workload/weak_netem.py").read_bytes()
        ).hexdigest()
        self.stop = threading.Event()
        self.threads = []
        self.started = []
        self.failures = []
        self.record = {
            "runID": run_id,
            "windowID": window_id,
            "scheduled": False,
            "joined": False,
            "restored": False,
            "trafficObserved": False,
            "fixtureSHA256": self.fixture_digest,
            "ratesMbps": dict(AGGREGATE_RATES),
            "ratePolicy": "one-proxy-ingress"
            if roles == {"peer"}
            else "equal-direct-partitions-no-borrowing",
            "targets": {
                role: {"configuration": config} for role, config in self.configs.items()
            },
        }

    def _call(self, target, action, *, scheduled=None):
        log = self.log_root / f"{target.role}-{action}.log"
        raw = json.dumps(self.configs[target.role], sort_keys=True)
        before = time.monotonic_ns()
        target.guest.execute(["python3", "-B", TOOL, action, raw], log, timeout=15)
        after = time.monotonic_ns()
        if log.is_symlink() or not log.is_file() or not 0 < log.stat().st_size <= 16384:
            raise RuntimeError("weak-network guest returned an invalid bounded receipt")
        receipt = json.loads(log.read_text())
        expected = {
            "prepare": ("prepared",),
            "enable": ("enabled",),
            "disable": ("disabled",),
            "cleanup": ("absent", "cleaned"),
        }
        if (
            receipt.get("owner") != hashlib.sha256(raw.encode()).hexdigest()
            or receipt.get("fixtureSHA256") != self.fixture_digest
            or receipt.get("phase") not in expected[action]
        ):
            raise RuntimeError("weak-network guest returned a different scope or phase")
        receipt.update(startedHostMonotonicNS=before, finishedHostMonotonicNS=after)
        if scheduled is not None:
            receipt["scheduledHostMonotonicNS"] = scheduled
        self.record["targets"][target.role][action] = receipt

    def __enter__(self):
        self.log_root.mkdir(mode=0o700)
        try:
            for target in self.targets:
                self.started.append(target)
                self._call(target, "prepare")
        except BaseException as error:
            self.__exit__(type(error), error, error.__traceback__)
            raise
        return self

    def schedule(self, barrier):
        if (
            self.record["scheduled"]
            or len(self.started) != len(self.targets)
            or barrier.get("runID") != self.record["runID"]
            or barrier.get("windowID") != self.record["windowID"]
            or type(barrier.get("activeStartUnixNS")) is not int
            or type(barrier.get("uncertaintyNS")) is not int
            or barrier["uncertaintyNS"] < 0
        ):
            raise ValueError(
                "weak-network schedule requires the exact generator barrier"
            )
        mono_before = time.monotonic_ns()
        unix = time.time_ns()
        mono_after = time.monotonic_ns()
        active = (mono_before + mono_after) // 2 + barrier["activeStartUnixNS"] - unix
        if active + TRANSITIONS[0][1] * NANOSECONDS <= mono_after:
            raise ValueError("weak-network preparation missed the first transition")
        self.record.update(
            scheduled=True,
            activeStartHostMonotonicNS=active,
            clockConversionUncertaintyNS=barrier["uncertaintyNS"]
            + (mono_after - mono_before + 1) // 2,
        )
        for target in self.targets:
            thread = threading.Thread(
                target=self._run,
                args=(target, active),
                name=f"mac-weak-netem-{target.role}",
            )
            thread.start()
            self.threads.append(thread)

    def _run(self, target, active):
        try:
            for action, seconds in TRANSITIONS:
                scheduled = active + seconds * NANOSECONDS
                if self.stop.wait(
                    max(0, (scheduled - time.monotonic_ns()) / NANOSECONDS)
                ):
                    return
                self._call(target, action, scheduled=scheduled)
        except Exception as error:
            self.failures.append(error)
            self.stop.set()

    def check(self):
        if self.failures:
            raise RuntimeError(
                "owned weak-network transition failed"
            ) from self.failures[0]

    def __exit__(self, _kind, error, _traceback):
        self.stop.set()
        for thread in self.threads:
            thread.join(timeout=17)
        self.record["joined"] = all(not thread.is_alive() for thread in self.threads)
        if self.record["joined"]:
            for target in reversed(self.started):
                try:
                    self._call(target, "cleanup")
                except Exception as cleanup:
                    self.failures.append(cleanup)
        else:
            self.failures.append(RuntimeError("owned weak-network worker did not join"))
        targets = list(self.record["targets"].values())
        self.record["restored"] = all(
            target.get("cleanup", {}).get("restored") is True for target in targets
        )
        # Compute every target's counters even if another target is missing.
        observed = [_target_evidence(target) for target in targets]
        self.record["trafficObserved"] = all(observed)
        if self.failures:
            self.record["errors"] = [type(cause).__name__ for cause in self.failures]
            if error is None:
                self.check()
            else:
                error.add_note("owned weak-network cleanup or transition failed")
