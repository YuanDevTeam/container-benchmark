"""Owned execution resources for Mac full-pressure windows.

This module never starts work at import. The campaign owns source freezing and
round policy; this owner joins all per-window resources before returning.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from copy import deepcopy
from pathlib import Path

from . import mac_driver, mac_full_linux_reference
from .inputs import materialize_readonly_input, save, sha256
from .linux_builder import LinuxGuest, install_tools
from .linux_reference_pair import (
    attach_reference,
    guest_window_closed,
    reference_closed,
)
from .mac_full_acceptance import RAW_DELIVERY_POLICY
from .mac_full_collect import native_tun_verified
from .mac_full_peer import observe_peer_window
from .mac_full_plan import (
    ANDROID_PACKET_PATH,
    LINUX_PATHS,
    MAX_PRODUCTION_CANDIDATES,
    WEAK_WORKLOAD_VERSION,
    WINDOWS_PACKET_PATH,
    digest,
    is_sha256,
    scope_digest,
    valid_comparison_context,
)
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .pressure_peers import PeerLab

RESOURCE_SCRIPT = """import json, pathlib, time
p=pathlib.Path('/sys/fs/cgroup')
def text(n):
 try: return (p/n).read_text().strip()
 except OSError: return None
def rows(n):
 s=text(n)
 if s is None: return None
 return dict((k,int(v)) for k,v in (line.split() for line in s.splitlines()))
def number(n):
 s=text(n)
 return int(s) if s is not None and s.isdecimal() else None
print(json.dumps({'monotonicNanoseconds':time.monotonic_ns(),
 'memoryCurrentBytes':number('memory.current'),
 'memoryPeakBytes':number('memory.peak'),
 'memoryEvents':rows('memory.events'),'cpu':rows('cpu.stat')}))
"""


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not any(
        address in ipaddress.ip_network(block)
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("container target requires an explicit RFC1918 IPv4 address")
    return str(address)


def route_source(address, port):
    """Observe the selected local address without sending a UDP datagram."""
    private_ipv4(address)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((address, port))
        return private_ipv4(probe.getsockname()[0])


class FullRouteObserver:
    """Collect finite actual branch witnesses, then leave Controller idle."""

    poll_interval_ms = 200

    def __init__(self, manifest):
        self.manifest = manifest
        self.stop = threading.Event()
        self.thread = None
        self.record = {
            "started": False,
            "joined": False,
            "pollIntervalMS": self.poll_interval_ms,
            "samples": 0,
            "connections": [],
            "rules": [],
            "lastQueryFinishedUnixNS": None,
            "stoppedBeforeActive": None,
        }

    def __enter__(self):
        self.thread = threading.Thread(
            target=self._observe, name="mac-full-route-observer"
        )
        self.thread.start()
        self.record["started"] = True
        return self

    def _get(self, resource):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        endpoint = f"http://127.0.0.1:{self.manifest['controllerPort']}/{resource}"
        request = urllib.request.Request(
            endpoint,
            headers={"Authorization": "Bearer " + self.manifest["controllerToken"]},
        )
        with opener.open(request, timeout=0.5) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("owned Controller response exceeded bound")
        return json.loads(raw)

    def _observe(self):
        manifest = self.manifest
        targets = {(row["host"], str(row["port"])): row for row in manifest["targets"]}
        required = {row["name"] for row in manifest["targets"]}
        udp_flows = [row for row in manifest["fullFlows"] if row["family"] == "udp"]
        required.update("udp-" + str(row["flow"]) for row in udp_flows)
        port_witnesses = manifest.get("portRoutingWitnesses")
        origins = (
            {row["cnBranch"]: row for row in manifest["origins"]}
            if port_witnesses
            else {}
        )
        udp_source_base = manifest.get("udpSourceBasePort", 54000)
        udp_targets = {}
        for row in udp_flows:
            branch = row["cnBranch"]
            if port_witnesses:
                address = origins[branch]["ipv4"]
                base = origins[branch]["udpBasePort"]
            else:
                address = manifest["businessHostnames"][branch]
                base = manifest["udpBasePort"]
            for offset in range(row["associationDestinations"]):
                udp_targets[address, str(base + offset)] = branch
        seen, rules, covered = {}, {}, set()
        deadline = time.monotonic() + 48
        while not self.stop.is_set() and time.monotonic() < deadline:
            barrier_file = manifest.get("measurementBarrierFile")
            if barrier_file and Path(barrier_file).is_file():
                barrier = mac_driver._json(barrier_file, limit=4096)
                if (
                    barrier.get("runID") != manifest["runID"]
                    or barrier.get("windowID") != manifest["windowID"]
                ):
                    self.record["barrierIdentityError"] = True
                    break
                self.record["measurementBarrier"] = barrier
                # Each management request has a 0.5 s timeout. Reserve both
                # request deadlines plus a guard before the scheduled boundary.
                if (
                    time.time_ns() + 1_100_000_000
                    >= barrier["activeStartUnixNS"] - barrier["uncertaintyNS"]
                ):
                    break
            try:
                document = self._get("connections")
                for connection in document.get("connections", []):
                    metadata = connection.get("metadata", {})
                    endpoint = (
                        metadata.get("host"),
                        str(metadata.get("destinationPort")),
                    )
                    target = targets.get(endpoint)
                    udp_endpoint = (
                        (metadata.get("destinationIP"), endpoint[1])
                        if port_witnesses
                        else endpoint
                    )
                    if target:
                        key, branch = target["name"], target["cnBranch"]
                    elif udp_endpoint in udp_targets:
                        branch = udp_targets[udp_endpoint]
                        port = str(metadata.get("sourcePort"))
                        flow = next(
                            (
                                row
                                for row in udp_flows
                                if str(udp_source_base + row["flow"]) == port
                                and row["cnBranch"] == branch
                            ),
                            None,
                        )
                        if flow is None:
                            continue
                        key = "udp-" + str(flow["flow"])
                    else:
                        continue
                    rule = str(connection.get("rule", "")).lower()
                    chains = connection.get("chains", [])
                    if port_witnesses:
                        witness = port_witnesses["http" if target else "udp"][branch]
                        rule_ok = (
                            rule == witness["rule"].lower()
                            and connection.get("rulePayload") == witness["rulePayload"]
                            and (
                                target is None
                                or metadata.get("sniffHost") == target["host"]
                            )
                        )
                    else:
                        rule_ok = (
                            rule == "geosite"
                            and str(connection.get("rulePayload", "")).lower() == "cn"
                            if branch == "hit"
                            else rule in ("ipcidr", "ip-cidr")
                        )
                    valid = (
                        rule_ok
                        and ("CN" if branch == "hit" else "OTHER") in chains
                        and manifest.get("proxyNodeName", "DIRECT") in chains
                    )
                    if valid:
                        covered.add(key)
                    identity = (
                        key,
                        rule,
                        str(connection.get("rulePayload")),
                        tuple(chains),
                    )
                    if len(seen) < 128:
                        seen[identity] = {
                            "target": key,
                            "cnBranch": branch,
                            "host": endpoint[0],
                            **(
                                {
                                    "sniffHost": metadata.get("sniffHost"),
                                    "destinationIP": metadata.get("destinationIP"),
                                }
                                if port_witnesses
                                else {}
                            ),
                            "destinationPort": metadata.get("destinationPort"),
                            "sourcePort": metadata.get("sourcePort"),
                            "chains": chains,
                            "rule": connection.get("rule"),
                            "rulePayload": connection.get("rulePayload"),
                        }
                document = self._get("rules")
                for row in document.get("rules", []):
                    hits = row.get("extra", {}).get("hitCount")
                    key = row.get("type"), row.get("payload"), row.get("proxy")
                    if type(hits) is int and hits >= 0 and len(rules) < 16:
                        rules[key] = {
                            "type": key[0],
                            "payload": key[1],
                            "proxy": key[2],
                            "lastHitCount": hits,
                        }
                self.record["samples"] += 1
            except (OSError, ValueError, urllib.error.URLError, TimeoutError):
                pass
            finally:
                self.record["lastQueryFinishedUnixNS"] = time.time_ns()
                self.record["connections"] = list(seen.values())
                self.record["rules"] = list(rules.values())
                self.record["requiredWitnesses"] = sorted(required)
                self.record["actualWitnesses"] = sorted(covered)
            if required <= covered:
                self.record["witnessesComplete"] = True
                break
            self.stop.wait(self.poll_interval_ms / 1000)

    def __exit__(self, *_arguments):
        self.stop.set()
        self.thread.join(timeout=3)
        self.record["joined"] = not self.thread.is_alive()
        if not self.record["joined"]:
            raise RuntimeError("owned route observer did not join")


class WindowsRouteObserver(FullRouteObserver):
    """Capture short-lived Windows warmup connections before the active barrier."""

    poll_interval_ms = 20


def build_origin(root, image):
    """Build the frozen full origin in a joined prepared-image builder."""
    from .interop.masque_interop import module_cache, prepare
    from .peer_binary_cache import prepare as compile_peer
    from .peer_binary_cache import source_files

    root = Path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    source = FIXTURE_ROOT / "mac_full_origin"
    compiler = prepare(root)["go_toolchain"]
    built = compile_peer(
        root, image, "mac-full-origin", source, compiler, module_cache(), test=True
    )
    binary = root / "artifacts/mac-full-origin"
    record = {
        "binaryPath": str(binary.resolve(strict=True)),
        "binarySHA256": sha256(binary),
        "build": built,
        "sources": source_files(source),
        "builderJoinedBeforeLoad": True,
    }
    save(root / "origin-build.json", record)
    return record


def stage_peer_artifacts(
    source, destination, *, expected_inventory=None, selected_names=None
):
    """Validate the supplied inventory and stage the selected guest inputs."""
    source = Path(source).resolve(strict=True)
    entries = []
    for path in source.iterdir():
        if len(entries) >= 128 or not path.is_file():
            raise ValueError("peer artifacts require at most 128 regular input files")
        if not 0 < path.stat().st_size <= 256 * 1024**2:
            raise ValueError("peer artifact exceeds the bounded executable input size")
        entries.append(path)
    if not entries:
        raise ValueError("peer artifact inputs must not be empty")
    names = {path.name for path in entries}
    if expected_inventory is not None and names != set(expected_inventory):
        raise ValueError("peer artifact inventory changed before staging")
    selected = names if selected_names is None else set(selected_names)
    if not selected or not selected <= names:
        raise ValueError("peer artifact selection must name supplied input files")
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    for path in sorted(entries):
        expected = (
            sha256(path)
            if expected_inventory is None
            else expected_inventory[path.name]
        )
        target = destination / path.name
        should_stage = path.name in selected
        if should_stage:
            # Relative links into the shared cache escape LinuxGuest's mount.
            # Executables need private inodes for the existing VirtioFS rule.
            materialize_readonly_input(path, target)
        if (should_stage and sha256(target) != expected) or sha256(path) != expected:
            raise ValueError("peer executable changed while staging")


class Origin:
    """One branch's container and normal Go server lifecycle."""

    def __init__(
        self,
        root,
        image,
        branch,
        build,
        *,
        kernel_manifest=None,
        ipvlan_addresses=(),
        publish_ports=(),
    ):
        self.root, self.branch, self.build = Path(root), branch, build
        ipvlan_addresses = tuple(ipvlan_addresses)
        self.guest = LinuxGuest(
            self.root,
            image,
            role="full-origin-" + branch,
            kernel_manifest=kernel_manifest,
            **({"publish_ports": publish_ports} if publish_ports else {}),
            **({"ipvlan_addresses": ipvlan_addresses} if ipvlan_addresses else {}),
        )
        self.record = {
            "branch": branch,
            "container": self.guest.record,
            "started": False,
            "joined": False,
            "resources": {},
        }
        self.owner = None

    def __enter__(self):
        try:
            self.guest.__enter__()
            private_ipv4(self.guest.ipv4)
            self.record["ipv4"] = self.guest.ipv4
            install_tools(self.guest, toolchain=False)
            self.guest.execute(
                ["ln", "-s", "/src/benchmark", "/benchmark"],
                self.root / f"origin-{self.branch}-benchmark-link.log",
            )
            return self
        except BaseException:
            self.guest.__exit__(None, None, None)
            raise

    def start(self, prepared, manifest):
        binary = self.root / "artifacts/mac-full-origin"
        binary.parent.mkdir(mode=0o700, exist_ok=True)
        if not binary.exists():
            shutil.copy2(self.build["binaryPath"], binary)
        if sha256(binary) != self.build["binarySHA256"]:
            raise ValueError("full origin executable changed")
        owner_root = self.root / ("origin-owner-" + self.branch)
        owner_root.mkdir(mode=0o700)
        (owner_root / "peer").mkdir(mode=0o700)
        ports = manifest.get("originPortsByBranch", {}).get(
            self.branch, manifest["originPorts"]
        )
        udp_base = next(
            (
                origin.get("udpBasePort", manifest["udpBasePort"])
                for origin in manifest.get("origins", ())
                if origin["cnBranch"] == self.branch
            ),
            manifest["udpBasePort"],
        )
        commands = [
            {
                "argv": [
                    "/run/benchmark/artifacts/mac-full-origin",
                    "-manifest",
                    "/run/benchmark/inputs/origins/" + self.branch + ".json",
                ],
                "ready_ports": [
                    ports[key] for key in ("control", "http1", "tls_h1", "tls_h2")
                ],
                "ready_host": self.guest.ipv4,
                "udp_ports": list(
                    range(
                        udp_base,
                        udp_base
                        + (
                            manifest["fullWorkload"]["udpDestinationsPerAssociation"]
                            or 1
                        ),
                    )
                ),
            }
        ]
        if self.branch == "hit":
            dns_bind = (
                ["env", f"BENCHMARK_ORIGIN_IPV4={self.guest.ipv4}"]
                if manifest.get("path")
                in (*LINUX_PATHS, WINDOWS_PACKET_PATH, ANDROID_PACKET_PATH)
                else []
            )
            commands.append(
                {
                    "argv": dns_bind
                    + [
                        "python3",
                        "-B",
                        "/src/benchmark/fixtures/workload/dns_origin.py",
                        "/run/benchmark/inputs/dns-origin.json",
                    ],
                    "udp_ports": [24004],
                }
            )
        self.owner = PeerLab(
            owner_root,
            self.guest,
            "",
            self.guest,
            guest_root="/run/benchmark/" + owner_root.name,
        )
        self.owner.start(commands)
        self.record.update(started=True, binarySHA256=sha256(binary))

    def observe(self, phase):
        output = self.root / f"origin-{self.branch}-resources-{phase}.json"
        self.guest.execute(["python3", "-B", "-c", RESOURCE_SCRIPT], output, timeout=10)
        self.record["resources"][phase] = mac_driver._json(output, limit=8192)

    def __exit__(self, kind, error, traceback):
        try:
            if self.owner is not None:
                self.record["serverCleanup"] = self.owner.stop()
        finally:
            self.guest.__exit__(kind, error, traceback)
            self.record["joined"] = self.guest.record.get("joined") is True
            lifecycle = self.root / f"origin-{self.branch}-result/lifecycle.json"
            if lifecycle.is_file():
                self.record["nativeOwnerLifecycle"] = mac_driver._json(
                    lifecycle, limit=8192
                )
            self.record["udpTiming"] = origin_udp_timing(self.root, self.branch)


def origin_udp_timing(root, branch):
    """Keep bounded optional origin diagnostics after its process has joined."""
    if branch not in ("hit", "miss"):
        raise ValueError("origin timing requires an owned branch")
    directory = Path(root) / ("origin-" + branch + "-result")
    try:
        if directory.is_symlink():
            raise ValueError("origin timing directory changed into a symlink")
        paths = sorted(directory.glob("udp-timing-*.json"))
        if len(paths) > 64:
            raise ValueError("origin timing exceeds the window bound")
        records = []
        for path in paths:
            identity = path.stem.removeprefix("udp-timing-")
            if len(identity) != 64 or any(
                c not in "0123456789abcdef" for c in identity
            ):
                raise ValueError("origin timing filename is not a window digest")
            observation = mac_driver._json(path, limit=32768)
            records.append(
                {"file": path.name, "sha256": sha256(path), "observation": observation}
            )
        return {
            "available": bool(records),
            "records": records,
            "scope": "origin pacing diagnostics; never performance qualification",
        }
    except (OSError, ValueError) as error:
        # Optional diagnosis must not discard actual traffic or cleanup receipts.
        return {"available": False, "errorKind": type(error).__name__}


def attach_observations(record, manifest, *, actual_sends=False):
    """Derive only receipts that the native/resource owners actually exposed."""
    driver = record.get("driver") or {}
    client = driver.get("client") or {}
    tunnel = driver.get("tun") or {}
    extension = driver.get("networkExtension") or {}
    pid = extension.get("pid")
    generator_pid = record["driverProcess"].get("processID")
    record["identityVerification"] = {
        "freshExtension": extension.get("freshWindow") is True
        and type(pid) is int
        and pid > 0
        and type(generator_pid) is int
        and generator_pid > 0
        and pid != generator_pid,
        "nativeTunVerified": native_tun_verified(tunnel, pid),
    }
    routing = record.get("routing") or {}
    barrier = routing.get("measurementBarrier")
    barrier_path = Path(manifest["measurementBarrierFile"])
    if barrier is None and barrier_path.is_file():
        barrier = mac_driver._json(barrier_path, limit=4096)
        routing["measurementBarrier"] = barrier
    if barrier:
        last = routing.get("lastQueryFinishedUnixNS")
        same = (
            barrier.get("runID") == manifest["runID"]
            and barrier.get("windowID") == manifest["windowID"]
        )
        routing["stoppedBeforeActive"] = (
            same
            and type(last) is int
            and last < barrier["activeStartUnixNS"] - barrier["uncertaintyNS"]
            and routing.get("joined") is True
        )
    relay = record.get("dnsRelay") or {}
    traffic = relay.get("result") or {}
    expected = 1 if record["preflightOnly"] else 60001
    dns_prepared = (
        client.get("preparation", {}).get("pressureDNS", {}).get("prepared") is True
    )
    if actual_sends and not record["preflightOnly"]:
        sent = (client.get("dns") or {}).get("sent")
        expected = (
            sent + 1
            if dns_prepared and type(sent) is int and 0 <= sent <= 60000
            else None
        )
    conserved = expected is not None and all(
        type(traffic.get(key)) is int and traffic[key] == expected
        for key in (
            "receivedQueries",
            "forwardedQueries",
            "receivedResponses",
            "deliveredResponses",
        )
    )
    record["dnsRouteObservation"] = {
        "throughCore": dns_prepared
        and record["identityVerification"]["nativeTunVerified"],
        "directSelected": conserved
        and traffic.get("invalidQueries") == 0
        and relay.get("healthy") is True
        and relay.get("joined") is True,
        "pressureNamesOnly": conserved
        and traffic.get("invalidQueries") == 0
        and traffic.get("invalidResponses") == 0,
        "method": "native utun DNS plus nonce/source-guarded relay receipts",
        "expectedCarrierQueries": expected,
    }
    if record["preflightOnly"]:
        rows = [
            row for row in client.get("httpFlows", []) if row.get("requests", 0) > 0
        ]
        actual = {
            (row.get("family"), row.get("direction"), row.get("cnBranch"))
            for row in rows
        }
        wanted = {
            (family, direction, branch)
            for family in ("http-plain", "https-h1", "https-h2")
            for direction in ("up", "down")
            for branch in ("hit", "miss")
        }
        checks = {
            "nativePreflight": client.get("status") == "PREFLIGHT_PASSED",
            "actualAllHTTPCells": len(rows) == 12 and actual == wanted,
            "actualHTTPBodyStagesSourceAndURL": len(rows) == 12
            and all(
                all(
                    row.get(field) is True
                    for field in (
                        "payloadValid",
                        "stageValid",
                        "sourceValid",
                        "originalURLSelectionVerified",
                    )
                )
                for row in rows
            ),
            "nativeOwnersJoined": client.get("owners", {}).get("joined") is True,
            "extensionStopped": _extension_stopped(driver),
            "freshExtension": record["identityVerification"]["freshExtension"],
            "nativeTunVerified": record["identityVerification"]["nativeTunVerified"],
            "originVMsJoined": set(record["origins"]) == {"hit", "miss"}
            and all(row.get("joined") is True for row in record["origins"].values()),
            "driverProcessJoined": record["driverProcess"].get("joined") is True
            and record["driverProcess"].get("exit_code") == 0,
            "sourceInputsVerified": record["inputVerification"]
            == {"before": True, "after": True},
            "actualRouteWitnesses": routing.get("witnessesComplete") is True,
            "controllerIdleDuringActive": routing.get("stoppedBeforeActive") is True,
            "dnsCarrierActualDirect": record["dnsRouteObservation"]["directSelected"]
            is True,
            "dnsActuallyTraversedCore": record["dnsRouteObservation"]["throughCore"]
            is True,
        }
        record["diagnosticCheck"] = {
            "status": "PASS" if all(checks.values()) else "FAIL",
            "passed": all(checks.values()),
            "checks": checks,
            "scope": (
                "finite contents/packet/lifecycle preflight; "
                "no sustained rate acceptance"
            ),
        }


def _run_root(root):
    root = Path(root).absolute()
    work = (BENCHMARK_ROOT / ".work").resolve()
    if root.exists() or root == work or not root.is_relative_to(work):
        raise ValueError("full window requires fresh owned .work scratch")
    for path in (root, *root.parents):
        if path.is_symlink():
            raise ValueError("full window scratch cannot traverse symlinks")
        if path == work:
            break
    return root


def _extension_stopped(driver):
    if driver.get("packetPath") in (ANDROID_PACKET_PATH, WINDOWS_PACKET_PATH):
        lifecycle = driver.get("deviceLifecycle") or {}
        return all(
            lifecycle.get(key) is True
            for key in ("coreExited", "allOwnersJoined", "noForcedKill")
        )
    extension = driver.get("networkExtension") or {}
    return (
        extension.get("joined") is True
        and extension.get("disconnected") is True
        and extension.get("forcedTermination") is False
    )


def _reference_trigger(record, manifest, assessment):
    """Require a closed formal Vole measurement before reusing its live servers."""
    if record.get("preflightOnly") is not False:
        return "FINITE_PREFLIGHT_NOT_ELIGIBLE"
    if assessment.get("performance", {}).get("default", {}).get("status") != "FAIL":
        return "DEFAULT_PERFORMANCE_NOT_FAILED"
    if manifest.get("executionDriver") == "linux-vole":
        if not guest_window_closed(record, manifest):
            return "VOLE_GUEST_OWNERS_NOT_CLOSED"
        return _origin_seal_error(
            record["linuxGuest"]["driver"], manifest, "VOLE_GUEST"
        )
    process = record.get("driverProcess", {})
    driver = record.get("driver") or {}
    client = driver.get("client") or {}
    if not (
        process.get("joined") is True
        and process.get("processGroupEmpty") is True
        and process.get("outputReaderJoined") is True
        and process.get("exit_code") == 0
        and _extension_stopped(driver)
        and client.get("formalWindow") is True
        and client.get("status") == "MEASURED"
        and client.get("owners", {}).get("joined") is True
        and record.get("routing", {}).get("joined") is True
        and (
            driver.get("nativeIO", {}).get("dns", {}).get("joined") is True
            if manifest.get("path") in (WINDOWS_PACKET_PATH, ANDROID_PACKET_PATH)
            else record.get("dnsRelay", {}).get("joined") is True
        )
    ):
        return (
            "DEVICE_OWNERS_NOT_CLOSED"
            if driver.get("deviceLifecycle")
            else "MAC_OWNERS_NOT_CLOSED"
        )
    return _origin_seal_error(
        client, manifest, "DEVICE" if driver.get("deviceLifecycle") else "MAC"
    )


def _origin_seal_error(client, manifest, owner):
    """Both original branches must seal the measured window before a new token."""
    unsealed = owner + "_ORIGIN_WINDOW_NOT_SEALED"
    token = manifest.get("token")
    try:
        token_hash = hashlib.sha256(bytes.fromhex(token)).hexdigest()
    except (TypeError, ValueError):
        return owner + "_WINDOW_IDENTITY_UNAVAILABLE"
    receipts = client.get("originReceipts")
    if not isinstance(receipts, list) or len(receipts) != 2:
        return unsealed
    branches = set()
    for outer in receipts:
        if not isinstance(outer, dict):
            return unsealed
        branch = outer.get("cnBranch")
        envelope = outer.get("receipt") or {}
        if not isinstance(envelope, dict):
            return unsealed
        receipt = envelope.get("receipt") or {}
        if not isinstance(receipt, dict):
            return unsealed
        if branch not in ("hit", "miss") or branch in branches:
            return unsealed
        branches.add(branch)
        if not (
            receipt.get("sealed") is True
            and receipt.get("in_flight") == 0
            and receipt.get("window_id") == manifest.get("windowID")
            and receipt.get("token_sha256") == token_hash
            and receipt.get("mode") == manifest.get("mode")
            and receipt.get("allowed_branch") == branch
            and envelope.get("run_id") == manifest.get("runID")
            and receipt.get("run_id") == manifest.get("runID")
        ):
            return unsealed
    return None


def _reference_build(reference_build, mac_build):
    """Revalidate actual shared bytes and h2 before borrowing canonical identity."""
    build = mac_full_linux_reference.bind_mac_build(reference_build, mac_build)
    if not (
        build.get("builderJoinedBeforeLoad") is True
        and build.get("sharedSourcesMatchMacBuild") is True
        and build.get("sameH2SourceAsMac") is True
        and mac_full_linux_reference.shared_sources(build["sharedSourceRoot"])
        == build.get("sharedSources")
        and sha256(Path(build["binaryPath"])) == build.get("binarySHA256")
    ):
        raise ValueError("Linux reference does not match the actual common workload/h2")
    fixture = mac_full_linux_reference.FIXTURE
    files = {}
    for path in sorted(fixture.rglob("*")):
        if path.is_symlink():
            raise ValueError("reference fixture source became a symlink")
        if path.is_file():
            files[path.relative_to(fixture).as_posix()] = sha256(path)
    if files != build.get("fixtureSources"):
        raise ValueError("Linux reference adapter fixture changed since compilation")
    return build


def _reference_node(node, root):
    """Map the same staged TLS paths to the guest without reading key contents."""
    if node is None:
        return None
    result = deepcopy(node)
    root = Path(root).resolve(strict=True)
    for key in ("certificate", "private-key"):
        if key == "private-key" and node.get("type") in ("wireguard", "masque"):
            continue
        value = result.get(key)
        if isinstance(value, str) and Path(value).is_absolute():
            path = Path(value)
            resolved = path.resolve(strict=True)
            if (
                path != resolved
                or not resolved.is_relative_to(root / "peer-core-files")
                or not resolved.is_file()
            ):
                raise ValueError(
                    "reference TLS path is not the exact owned staged file"
                )
            result[key] = "/run/benchmark/" + resolved.relative_to(root).as_posix()
    return result


def _reference_context(bound, prepared, reference_prepared, build, report):
    """Bind shared workload identity while retaining actual Linux platform facts."""
    context = deepcopy(bound["comparisonContext"])
    shared = build["sharedSources"]
    dns = context["dnsIdentity"]
    expected_geodata = {
        row["name"]: row["sha256"] for row in prepared["geoData"]["files"]
    }
    if not (
        build.get("sharedSourcesMatchMacBuild") is True
        and build.get("sameH2SourceAsMac") is True
        and reference_prepared.get("geoDataSHA256") == expected_geodata
        and dns.get("backend") == prepared.get("dnsBackend")
        and dns["backend"].get("fixtureSHA256")
        == sha256(FIXTURE_ROOT / "workload/dns_origin.py")
        and dns.get("pressureClientSHA256") == shared.get("compound_dns.rs")
        and dns.get("businessClientSHA256") == shared.get("full_client/dns.rs")
    ):
        raise ValueError("Linux reference shared DNS/GeoData identity differs")
    environment = report.get("environment", {})
    tun = report.get("tun", {})
    platform_identity = {
        key: environment.get(key)
        for key in (
            "name",
            "ipv4",
            "image",
            "architecture",
            "machine",
            "kernel_release",
            "cpus",
            "memory_bytes",
            "kernelPreflight",
            "kernelEnvironment",
            "preparedImage",
        )
    }
    context.update(
        hostIdentity=digest(platform_identity),
        architecture=environment.get("architecture"),
        tunKind="linux-real-tun",
        queueIdentity={key: tun[key] for key in ("fd_before", "fd_after")}
        if all(isinstance(tun.get(key), dict) for key in ("fd_before", "fd_after"))
        else None,
        environmentIdentity=digest(platform_identity),
    )
    return context


def _run_failure_reference(
    root,
    image,
    manifest,
    prepared,
    record,
    peer,
    build,
    bound,
    *,
    origins=(),
    ipvlan_addresses=(),
    reservation=None,
):
    """Join the reference guest before converting its measured report for policy."""
    entry = {
        "attempted": False,
        "guestOwnerAttempted": False,
        "status": "REF_UNAVAILABLE",
    }
    record["referenceExecution"] = entry
    guest = None
    report = None
    reference_prepared = None
    root = Path(root)
    reference_root = root / REFERENCE_DIRECTORY
    adapter_path = Path(mac_full_linux_reference.__file__)
    adapter_sha = sha256(adapter_path)
    ipvlan_addresses = tuple(ipvlan_addresses)
    try:
        build = _reference_build(build, record["build"]["record"])
        if reservation is None:
            guest = LinuxGuest(
                root,
                image,
                role="full-reference",
                **({"ipvlan_addresses": ipvlan_addresses} if ipvlan_addresses else {}),
            )
            owner = guest
        else:
            # The DNS owner froze this guest's address before Vole began.
            # Closing this stack joins it before finalize_reference reads evidence.
            guest = reservation.guest
            owner = reservation.stack
        with owner:
            entry["attempted"] = True
            if reservation is not None:
                reservation.verify(root, manifest)
            install_tools(guest, toolchain=False)
            source = (
                peer["source"]
                if peer
                else ipvlan_addresses[0]
                if ipvlan_addresses
                else guest.ipv4
            )
            reference_prepared = mac_full_linux_reference.prepare_reference(
                reference_root,
                manifest,
                inputs_root=root / "inputs",
                expected_origin_source_ipv4={"hit": source, "miss": source},
                proxy_node=_reference_node(
                    None if peer is None else peer["node"], root
                ),
                reference_ids=reservation.reference_ids if reservation else None,
                dns_source_ipv4=guest.ipv4 if reservation else None,
            )
            reference_manifest = None
            if peer is not None:
                reference_manifest = mac_driver._json(
                    reference_root / "reference-manifest.json"
                )
                entry["peerIdentity"] = {
                    "before": observe_peer_window(
                        peer, reference_manifest, "before", kind="linux"
                    )
                }
                if entry["peerIdentity"]["before"].get("verified") is not True:
                    raise ValueError("reference peer identity was not verified")
            try:
                report = mac_full_linux_reference.run_reference(
                    guest, reference_root, reference_prepared, build
                )
            finally:
                if peer is not None:
                    entry["peerIdentity"]["after"] = observe_peer_window(
                        peer, reference_manifest, "after", kind="linux"
                    )
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        entry["errorKind"] = type(error).__name__
        # Actual counters remain in private scratch even if execution or join fails.
        output = reference_root / "reference-report.json"
        if report is None and output.is_file():
            with contextlib.suppress(OSError, ValueError):
                report = mac_driver._json(output, limit=8 * 1024 * 1024)
    finally:
        entry["guest"] = deepcopy(guest.record) if guest is not None else {}
        entry["guestOwnerAttempted"] = entry["guest"].get(
            "launchAttempted", guest is not None
        )
        entry["guestJoined"] = entry["guest"].get("joined") is True
        entry["cleanupRequired"] = (
            entry["guestOwnerAttempted"] and not entry["guestJoined"]
        )
    if report is not None:
        if peer is not None:
            identity = deepcopy(entry.get("peerIdentity", {}))
            report["peerIdentity"] = identity
            checks = report.setdefault("measurementChecks", {})
            for phase in ("before", "after"):
                checks["peerIdentity" + phase.title()] = (
                    identity.get(phase, {}).get("verified") is True
                )
            if not all(
                checks["peerIdentity" + phase.title()] for phase in ("before", "after")
            ):
                report["measurementValid"] = False
                report["finitePreflightValid"] = False
                report.setdefault("measurementErrors", []).append(
                    "peer-identity-not-verified"
                )
        report = mac_full_linux_reference.finalize_reference(
            report, client_guest_record=entry["guest"]
        )
        entry["report"] = report
        entry["status"] = report.get("status", "REF_UNAVAILABLE")
        try:
            if "errorKind" in entry or sha256(adapter_path) != adapter_sha:
                raise ValueError("reference orchestration changed or failed")
            if _reference_build(build, record["build"]["record"]) != build:
                raise ValueError("reference build changed during measurement")
            context = _reference_context(
                bound, prepared, reference_prepared, build, report
            )
            record["reference"] = mac_full_linux_reference.protocol_reference(
                report, bound, comparison_context=context
            )
        except (OSError, ValueError, RuntimeError, KeyError) as error:
            entry["bindingErrorKind"] = type(error).__name__
    first = next(
        origin for origin in manifest["origins"] if origin["cnBranch"] == "hit"
    )
    entry["public"] = {
        "status": entry["status"],
        "attempted": entry["attempted"],
        "guestJoined": entry["guestJoined"],
        "cleanupRequired": entry["cleanupRequired"],
        "errorKind": entry.get("errorKind"),
        "bindingErrorKind": entry.get("bindingErrorKind"),
        "samePlatform": (reference_prepared or {}).get("samePlatform"),
        "sharedWorkloadBindingVerified": bool(record.get("reference")),
        "identityMeaning": (
            "shared workload identity requires source/h2/DNS/DAT verification; "
            "separate Linux binary, kernel sockets, TUN queues and scheduling"
        ),
        "referenceBuildSHA256": digest(build),
        "sharedSourcesSHA256": build.get("sharedSourcesSHA256"),
        "adapterFixtureSourcesSHA256": digest(build.get("fixtureSources", {})),
        "actualAdapterSHA256": adapter_sha,
        "actualClientBinarySHA256": build.get("binarySHA256"),
        "actualRunInputs": (report or {}).get("runInputs"),
        "officialBinaryVerified": (report or {}).get("officialBinaryVerified"),
        "cleanup": (report or {}).get("cleanup"),
        "actualDNSCarrier": {
            "kind": "owned-linux-guest-direct-udp",
            "upstreamIPv4": manifest["dnsCarrier"]["backendAddress"][0]
            if manifest["path"] == ANDROID_PACKET_PATH
            else first["ipv4"],
            "upstreamPort": manifest["compound"]["dnsServerPort"],
            "fixtureClientIPv4": mac_full_linux_reference.CLIENT_ADDRESS,
            "dnsStrictCompletion": (report or {})
            .get("workloadChecks", {})
            .get("dnsStrictCompletion"),
        },
        "environment": entry["guest"],
        "tun": (report or {}).get("tun"),
        "capacity": (report or {}).get("capacity"),
        "memoryObservation": (report or {}).get("memory"),
        "memoryPolicy": "informational Linux RSS; no Apple memory qualification",
        "compatibilityErrors": (report or {}).get("compatibilityErrors", []),
        "workloadChecks": (report or {}).get("workloadChecks"),
        "routingObservation": (report or {}).get("routing"),
        "measurementChecks": (report or {}).get("measurementChecks"),
        "referenceRunID": (reference_prepared or {}).get("referenceDriverRunID"),
        "declaredOriginServerRunIDs": (reference_prepared or {}).get(
            "declaredOriginServerRunIDs"
        ),
        "volePacketPath": manifest.get("path"),
        "startedAfterVoleWindowSealed": entry["attempted"],
    }
    record["referenceStatus"] = (
        entry["status"] if record.get("reference") else "REF_UNAVAILABLE"
    )


REFERENCE_DIRECTORY = "linux-reference"


def _reference_retry_stop(entry):
    """Record why this raw comparison keeps its first actual observation."""
    report = entry.get("report")
    if not isinstance(report, dict):
        return "missing-finalized-report"
    capacity = report.get("capacity")
    policy = report.get(
        "metricPolicy",
        capacity.get("metricPolicy") if isinstance(capacity, dict) else None,
    )
    if policy != RAW_DELIVERY_POLICY:
        return "unknown-reference-metric-policy"
    if report.get("referenceUsable") is True or report.get("measurementValid") is True:
        return "valid-measurement-fixed"
    return "raw-measurement-invalid"


def _reference_attempt_public(entry, index, *, selected, stop_reason):
    report = entry.get("report") or {}
    driver = (report.get("workload") or {}).get("driver") or {}
    dns = driver.get("dns") or {}
    count_keys = (
        "scheduled",
        "attemptedSlots",
        "accountedSlots",
        "sent",
        "active_sent",
        "succeeded",
        "active_succeeded",
        "tail_succeeded",
        "timed_out",
        "server_failures",
        "refused",
        "send_errors",
        "invalid_responses",
        "duplicates",
        "late_responses",
        "skipped",
    )
    capacity = entry.get("public", {}).get("capacity") or {}
    capacity_keys = (
        "metricPolicy",
        "actualSentBytes",
        "actualReceivedBytes",
        "deliveryRatio",
        "rawHTTPActiveBytes",
        "rawUDPActiveBytes",
        "referenceRawMbps",
        "udpSentPackets",
        "udpReceivedPackets",
        "actualWeightedUDPLoss",
        "seconds",
    )
    return {
        "attempt": index,
        "selected": selected,
        "status": entry.get("status"),
        "reportSHA256": digest(report) if report else None,
        "referenceUsable": report.get("referenceUsable"),
        "measurementValid": report.get("measurementValid"),
        "hostExecutionError": report.get("hostExecutionError"),
        "hostExecutionExitCode": report.get("hostExecutionExitCode"),
        "errorKind": entry.get("errorKind"),
        "bindingErrorKind": entry.get("bindingErrorKind"),
        "guestJoined": entry.get("guestJoined"),
        "cleanupRequired": entry.get("cleanupRequired"),
        "measurementChecks": deepcopy(report.get("measurementChecks", {})),
        "workloadChecks": deepcopy(report.get("workloadChecks", {})),
        "integrityChecks": deepcopy(report.get("integrityChecks", {})),
        "capacity": {
            key: capacity[key]
            for key in capacity_keys
            if key in capacity
            and (
                (key == "metricPolicy" and capacity[key] == RAW_DELIVERY_POLICY)
                or (
                    key != "metricPolicy"
                    and (type(capacity[key]) in (int, float) or capacity[key] is None)
                )
            )
        },
        "dnsCounters": {
            key: dns[key]
            for key in count_keys
            if type(dns.get(key)) is int and dns[key] >= 0
        },
        "retryStopReason": stop_reason,
    }


def _run_reference_series(
    root,
    image,
    manifest,
    prepared,
    record,
    peer,
    build,
    bound,
    *,
    origins=(),
    ipvlan_addresses=(),
    reservation=None,
):
    """Record the single raw comparison, including invalid measurements."""
    from .mac_full_acceptance import assess_protocol_reference

    if record.get("referenceAttempts"):
        raise ValueError("the Vole window already attempted its reference measurement")
    record["referenceAttempts"] = []
    record["referenceAttemptHistory"] = []
    record["referenceAttemptPolicy"] = {
        "maximumAttempts": 1,
        "selection": "first-valid",
        "selectedAttempt": None,
        "allInvalid": True,
    }
    for key in ("reference", "referenceExecution", "referenceStatus"):
        record.pop(key, None)
    try:
        _run_failure_reference(
            root,
            image,
            manifest,
            prepared,
            record,
            peer,
            build,
            bound,
            origins=origins,
            ipvlan_addresses=ipvlan_addresses,
            reservation=reservation,
        )
    except BaseException as error:
        entry = record.setdefault("referenceExecution", {})
        entry["errorKind"] = type(error).__name__
        raise
    finally:
        entry = record.setdefault("referenceExecution", {})
        record["referenceAttempts"].append(entry)
        selected = (
            bool(record.get("reference"))
            and assess_protocol_reference(bound, record["reference"]).get("usable")
            is True
        )
        if selected:
            record["referenceAttemptPolicy"].update(selectedAttempt=1, allInvalid=False)
        record["referenceAttemptHistory"].append(
            _reference_attempt_public(
                entry, 1, selected=selected, stop_reason=_reference_retry_stop(entry)
            )
        )


def _maybe_reference(
    root,
    image,
    manifest,
    prepared,
    record,
    peer,
    build,
    core_binary_sha256,
    *,
    origins=(),
    ipvlan_addresses=(),
    reservation=None,
):
    from .mac_full_acceptance import assess_window
    from .mac_full_collect import bind_window, collect

    try:
        bound = bind_window(
            prepared["acceptanceManifest"],
            prepared,
            record["build"],
            core_binary_sha256,
            record,
        )
        assessment = assess_window(bound, collect(bound, manifest, record))
        reason = _reference_trigger(record, manifest, assessment)
        record["referenceSelection"] = {
            "defaultPerformance": assessment.get("performance", {}).get("default"),
            "eligible": reason is None,
            "reason": reason,
        }
        if reason is not None:
            record["referenceStatus"] = "NOT_RUN_" + reason
            return
        _run_reference_series(
            root,
            image,
            manifest,
            prepared,
            record,
            peer,
            build,
            bound,
            origins=origins,
            ipvlan_addresses=ipvlan_addresses,
            reservation=reservation,
        )
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        # A reference failure must retain the independently measured Vole result.
        record["referenceStatus"] = "REF_UNAVAILABLE"
        execution = record.setdefault("referenceExecution", {})
        execution["errorKind"] = type(error).__name__
        execution.setdefault("public", {}).update(
            status="REF_UNAVAILABLE",
            errorKind=type(error).__name__,
            cleanupRequired=execution.get("cleanupRequired") is True,
        )


def valid_windows_stage(window, stage):
    from .mac_full_acceptance import valid_stage_receipts

    if not valid_stage_receipts(window, stage):
        return False
    attempts = stage["attempts"]
    reports = {a["closedWindow"]["reportSHA256"] for a in attempts}
    limit = MAX_PRODUCTION_CANDIDATES
    exhausted = len(attempts) == limit
    if (
        len(reports) != len(attempts)
        or type(stage["optimizationCandidateCount"]) is not int
        or stage.get("maximumCandidates", limit) != limit
        or stage.get("limitReached", exhausted) is not exhausted
    ):
        return False
    return all(
        isinstance(a.get("parentBuildIdentity"), str)
        and a["parentBuildIdentity"].strip()
        and a.get("targetWindowID", window["windowID"]) == window["windowID"]
        and a["candidateID"].strip()
        and a["candidateBuildIdentity"].strip()
        and a["closedWindow"]["runID"].strip()
        for a in attempts
    )


def windows_stage_matches(bound, stage, run_id):
    """Recompute the scope from the measured inputs, including the host adapter."""
    context = bound.get("comparisonContext")
    return (
        bound.get("packetPath") == WINDOWS_PACKET_PATH
        and valid_comparison_context(context)
        and context["tunKind"] == WINDOWS_PACKET_PATH
        and is_sha256(context["environmentIdentity"])
        and is_sha256(bound.get("identity", {}).get("inputsSHA256"))
        and isinstance(run_id, str)
        and bool(run_id.strip())
        and valid_windows_stage(bound, stage)
        and scope_digest(bound) == stage["scopeSHA256"]
        and all(row["closedWindow"]["runID"] != run_id for row in stage["attempts"])
    )


def finalize_window(
    root, manifest, prepared, record, core_binary_sha256, *, stage=None
):
    """Persist public observations before removing this window's private inputs."""
    from .mac_full_acceptance import assess_window
    from .mac_full_collect import bind_window, collect, public_record

    root = Path(root)
    record["workloadVersion"] = prepared["workloadVersion"]
    record["runID"] = manifest["runID"]
    record["windowID"] = prepared["acceptanceManifest"]["windowID"]
    version = manifest.get("workloadVersion")
    weak = version == WEAK_WORKLOAD_VERSION
    if version is not None:
        record["workloadVersion"] = version
    bound = bind_window(
        prepared["acceptanceManifest"],
        prepared,
        record["build"],
        core_binary_sha256,
        record,
    )
    record["acceptanceManifest"] = bound
    record["actualExecutionContext"] = bound["actualExecutionContext"]
    # Scope is not available until the actual device, peer and inputs are bound.
    # Keep both persistence steps and private cleanup even on a mismatch.
    reject_stage = stage is not None and (
        weak
        or record["preflightOnly"] is not False
        or not windows_stage_matches(bound, stage, record["runID"])
        or record.get("environment", {}).get("environmentIdentity")
        != bound["comparisonContext"]["environmentIdentity"]
    )
    if weak:
        record["actualExecutionContext"]["weakNetem"] = deepcopy(
            record.get("weakNetem", {})
        )
    if record.get("hopPeerGeneration") is not None:
        record["actualExecutionContext"]["hopPeerGeneration"] = deepcopy(
            record["hopPeerGeneration"]
        )
    record["actualExecutionContext"]["originKernelEvidence"] = {
        branch: {
            key: row.get("container", {}).get(key)
            for key in ("kernelPreflight", "kernelEnvironment", "preparedImage")
        }
        for branch, row in record["origins"].items()
    }
    record["actualExecutionContext"]["originUDPTiming"] = {
        branch: deepcopy(row.get("udpTiming"))
        for branch, row in record["origins"].items()
    }
    attach_reference(record)
    record["cleanup"] = {
        "available": True,
        "conclusionPersisted": False,
        "exactResourcesClosed": False,
        "privateMaterialsRemoved": False,
        "unrelatedResourcesPreserved": record.get("isolation", {}).get("restored")
        is True,
    }

    def persist():
        path = root / "public-report.json"
        temporary = root / ".public-report.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(public_record(record), stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)

    def assess():
        if weak:
            from .mac_weak_acceptance import assess as assess_weak

            record["acceptance"] = assess_weak(bound, record)
        else:
            record["evidence"] = collect(bound, manifest, record)
            record["acceptance"] = assess_window(
                bound,
                record["evidence"],
                reference=record.get("reference"),
                stage=None if reject_stage else stage,
            )
        if reject_stage:
            record["acceptance"].update(accepted=False, status="INVALID_STAGE")

    assess()
    persist()
    record["cleanup"]["conclusionPersisted"] = True
    process = record["driverProcess"]
    safe = (
        process.get("joined") is True
        and process.get("processGroupEmpty") is True
        and _extension_stopped(record.get("driver") or {})
        and record["cleanup"]["unrelatedResourcesPreserved"]
        and set(record["origins"]) == {"hit", "miss"}
        and all(row.get("joined") is True for row in record["origins"].values())
        and record["peer"].get("joined") is True
        and (
            record.get("origins", {})
            .get("hit", {})
            .get("serverCleanup", {})
            .get("joined")
            is True
            if manifest.get("path") in (WINDOWS_PACKET_PATH, ANDROID_PACKET_PATH)
            else record.get("dnsRelay", {}).get("joined") is True
        )
        and (
            not weak
            or all(
                record.get("weakNetem", {}).get(key) is True
                for key in ("joined", "restored")
            )
        )
        and reference_closed(record)
    )
    record["cleanup"]["exactResourcesClosed"] = safe
    if safe:
        for name in (
            "inputs",
            "peer-core-files",
            "peer-client",
            "proxy-owner",
            REFERENCE_DIRECTORY,
        ):
            path = root / name
            if path.is_symlink():
                raise ValueError("private cleanup target changed into a symlink")
            if path.exists():
                shutil.rmtree(path)
        record["cleanup"]["privateMaterialsRemoved"] = True
    assess()
    record["formalGatePassed"] = (
        not record["preflightOnly"]
        and record.get("executionStatus") == "MEASURED"
        and record["cleanup"]["unrelatedResourcesPreserved"]
        and record["acceptance"]["accepted"] is True
    )
    if record["preflightOnly"]:
        check = record.get("diagnosticCheck", {})
        check.setdefault("checks", {})["privateCleanupCompleted"] = (
            record["cleanup"]["privateMaterialsRemoved"] is True
        )
        check["passed"] = bool(check["checks"]) and all(check["checks"].values())
        check["status"] = "PASS" if check["passed"] else "FAIL"
    persist()
    if reject_stage:
        raise ValueError("candidate stage differs from the measured Windows scope")
