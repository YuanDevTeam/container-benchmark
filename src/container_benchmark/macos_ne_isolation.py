"""Observe network policy during an owned macOS packet-tunnel window.

The observer uses read-only numerical routing lookups, not traffic probes.
It returns aggregate receipts. Raw host routes, profile names and DNS/proxy
settings stay in memory and must not enter benchmark reports.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass

_ROUTE = "/sbin/route"
_IFCONFIG = "/sbin/ifconfig"
_NETSTAT = "/usr/sbin/netstat"
_SCUTIL = "/usr/sbin/scutil"
_FIXTURE_IPV4 = ipaddress.IPv4Network("198.18.0.0/15")
_LAB_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    _FIXTURE_IPV4,
)
_ULA = ipaddress.IPv6Network("fc00::/7")
_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
_MULTICAST = ipaddress.IPv6Network("ff00::/8")
_INTERFACE = re.compile(r"[a-z][a-z0-9]*[0-9]+")
_TUNNEL = re.compile(r"(?:utun|tun|tap|ppp|ipsec|gif|stf)[0-9]+")
_SERVICE = re.compile(
    r'\s*(\*?)\s*\(([^)]+)\)\s+([0-9A-Fa-f-]{36})\s+.+?\s+"(.+)"\s+(\[.*\])\s*'
)
_SERVICE_STATES = {
    "Connected",
    "Connecting",
    "Reasserting",
    "Disconnecting",
    "Disconnected",
}


class IsolationError(RuntimeError):
    """The host route or network policy is unsafe to start or continue load."""


@dataclass(frozen=True, repr=False)
class _KernelRoute:
    family: int
    destination: ipaddress.IPv4Network | ipaddress.IPv6Network
    destination_scope: str
    gateway: str
    flags: str
    interface: str


@dataclass(frozen=True, repr=False)
class _Route:
    interface: str
    gateway: str


@dataclass(frozen=True, repr=False)
class _VPN:
    enabled: bool
    state: str
    identifier: str
    name: str
    kind: str


@dataclass(frozen=True, repr=False)
class _Snapshot:
    defaults: tuple[_Route | None, _Route | None]
    dns: str
    proxy: str
    vpns: tuple[_VPN, ...]
    routes: frozenset[_KernelRoute]
    interfaces: frozenset[str]
    lookups: dict[str, _Route]
    scoped_lookups: dict[str, _Route]
    bridge_ipv4: frozenset[str] = frozenset()


@dataclass(frozen=True, repr=False)
class Baseline:
    """Private state for one window and its aggregate preflight receipt."""

    _snapshot: _Snapshot
    receipt: dict


def _run(*argv, allow_absent=False):
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise IsolationError(
            f"{os.path.basename(argv[0])} observation failed"
        ) from None
    if (
        allow_absent
        and not result.stdout.strip()
        and result.stderr.strip().lower()
        == "route: writing to routing socket: not in table"
    ):
        return None
    if result.returncode != 0:
        if allow_absent and "not in table" in result.stderr.lower():
            return None
        raise IsolationError(f"{os.path.basename(argv[0])} observation failed")
    if len(result.stdout) > 4 * 1024 * 1024:
        raise IsolationError("host network observation exceeded its size bound")
    return result.stdout


def _route_lookup(address, *, ipv6=False, scope=None, allow_absent=False):
    options = ("-inet6",) if ipv6 else ()
    if scope is not None:
        options += ("-ifscope", scope)
    result = _run(_ROUTE, "-n", "get", *options, address, allow_absent=allow_absent)
    if result is None:
        return None
    fields = dict(
        (key.strip(), value.strip())
        for line in result.splitlines()
        for key, sep, value in [line.partition(":")]
        if sep and key.strip() in {"interface", "gateway", "flags"}
    )
    interface = fields.get("interface", "")
    flags = set(fields.get("flags", "").strip("<>").split(","))
    if (
        not _INTERFACE.fullmatch(interface)
        or "UP" not in flags
        or flags & {"REJECT", "BLACKHOLE"}
        or ("GATEWAY" in flags and not fields.get("gateway"))
    ):
        raise IsolationError("effective route is unavailable or rejects traffic")
    # Connected and cloned neighbour routes may alternate without a path change.
    return _Route(interface, fields.get("gateway", "") if "GATEWAY" in flags else "")


def _network(value, family):
    if value == "default":
        value = "0.0.0.0/0" if family == 4 else "::/0"
    address, slash, prefix = value.partition("/")
    address, _, interface = address.partition("%")
    if family == 4:
        parts = address.split(".")
        default_prefix = 8 * len(parts)
        address = ".".join(parts + ["0"] * (4 - len(parts)))
        network_type = ipaddress.IPv4Network
    else:
        default_prefix = 128
        network_type = ipaddress.IPv6Network
    return network_type(
        f"{address}/{prefix if slash else default_prefix}", strict=False
    ), interface


def _route_table(family):
    content = _run(_NETSTAT, "-rn", "-f", "inet" if family == 4 else "inet6")
    routes = set()
    saw_header = False
    for line in content.splitlines():
        fields = line.split()
        if not fields:
            continue
        if not saw_header:
            saw_header = fields[:4] == ["Destination", "Gateway", "Flags", "Netif"]
            continue
        if len(fields) < 4 or not _INTERFACE.fullmatch(fields[3]):
            raise IsolationError("kernel route table has an unrecognized row")
        target, gateway, flags, interface = fields[:4]
        try:
            network, scope = _network(target, family)
        except ValueError:
            raise IsolationError(
                "kernel route table has an unrecognized prefix"
            ) from None
        # Exclude learned ARP/ND neighbours, including their churn and expiry.
        if {"H", "L", "W"} <= set(flags):
            continue
        routes.add(_KernelRoute(family, network, scope, gateway, flags, interface))
    if not saw_header:
        raise IsolationError("kernel route table could not be identified")
    return routes


def _vpn_status():
    rows = _run(_SCUTIL, "--nc", "list").splitlines()
    if not rows or not rows[0].startswith("Available network connection services "):
        raise IsolationError("VPN status format is unrecognized")
    services = []
    for row in rows[1:]:
        if row.strip():
            match = _SERVICE.fullmatch(row)
            if match is None or match[2] not in _SERVICE_STATES:
                raise IsolationError("a VPN service has an unknown state")
            services.append(_VPN(bool(match[1]), *match.groups()[1:]))
    if len({service.identifier for service in services}) != len(services):
        raise IsolationError("VPN service identity is ambiguous")
    return tuple(sorted(services, key=lambda service: service.identifier))


def _configuration_digest(option):
    value = _run(_SCUTIL, option).strip()
    if not value:
        raise IsolationError("system DNS or proxy state is unavailable")
    return hashlib.sha256(value.encode()).hexdigest()


def _scoped_ipv6_control(route):
    if route.family != 6 or "I" not in route.flags:
        return False
    if route.destination.subnet_of(_LINK_LOCAL) or route.destination.subnet_of(
        _MULTICAST
    ):
        return True
    return (
        route.destination.prefixlen == 0
        and route.gateway == f"fe80::%{route.interface}"
    )


def _existing_direct_link(interface, routes):
    """Recognize a kernel DIRECTLINK with only a private IPv6 on-link segment."""
    if not interface.startswith("utun"):
        return False
    metadata = _run(_IFCONFIG, "-v", interface)
    if re.search(r"^\s*eflags=\w+<[^\n>]*\bDIRECTLINK\b", metadata, re.M) is None:
        return False
    attached = {
        row.destination
        for row in routes
        if row.family == 6
        and row.destination.prefixlen >= 64
        and row.destination.subnet_of(_ULA)
        and "c" in row.flags
    }
    remaining = [row for row in routes if row.destination not in attached]
    for row in remaining:
        if row.family != 6 or row.destination.prefixlen != 0 or "I" not in row.flags:
            return False
        try:
            gateway = ipaddress.IPv6Address(row.gateway.partition("%")[0])
        except ValueError:
            return False
        if not any(gateway in segment for segment in attached):
            return False
    return bool(attached)


def _addresses(values):
    result = tuple(str(ipaddress.IPv4Address(value)) for value in values)
    for value in result:
        address = ipaddress.IPv4Address(value)
        if not any(address in block for block in _LAB_NETS):
            raise ValueError(
                "isolation addresses must belong to the private benchmark ranges"
            )
    if len(set(result)) != len(result):
        raise ValueError("isolation addresses must be unique")
    return result


class NetworkIsolation:
    """Check exact test capture and preserved ordinary paths for one run."""

    def __init__(
        self,
        *,
        captured_ipv4,
        protected_ipv4,
        physical_interface,
        local_ipv4,
        profile_name,
        physical_scoped_ipv4=(),
        provider_bundle_id=None,
        management_ipv4=(),
        container_bridge=False,
    ):
        self.captured = _addresses(captured_ipv4)
        self.protected = _addresses(protected_ipv4)
        self.management = _addresses(management_ipv4)
        self.local = _addresses(local_ipv4)
        self.physical_scoped = _addresses(physical_scoped_ipv4)
        if (
            not self.captured
            or len(self.local) != 1
            or not (self.protected or self.management)
        ):
            raise ValueError(
                "isolation requires business, tunnel and protected addresses"
            )
        address_sets = (self.captured, self.protected, self.management, self.local)
        if len(set().union(*address_sets)) != sum(map(len, address_sets)):
            raise ValueError("test capture, tunnel and protected address sets overlap")
        interface_pattern = r"bridge[0-9]+" if container_bridge else r"en[0-9]+"
        if not re.fullmatch(interface_pattern, physical_interface):
            raise ValueError("isolation requires a physical Mac interface")
        self.container_bridge = container_bridge
        self._default_routed_ipv4 = frozenset()
        if container_bridge:
            origins = set(self.physical_scoped)
            captured = set(self.captured)
            fixture_addresses = (captured - origins).union(self.local)
            if (
                len(origins) != 2
                or not origins <= captured
                or len(fixture_addresses) != 2
                or any(ipaddress.IPv4Address(addr) in _FIXTURE_IPV4 for addr in origins)
                or any(
                    ipaddress.IPv4Address(addr) not in _FIXTURE_IPV4
                    for addr in fixture_addresses
                )
            ):
                raise ValueError(
                    "container isolation requires two origins and two fixture addresses"
                )
            self._default_routed_ipv4 = frozenset(fixture_addresses)
        if not profile_name or any(character in profile_name for character in '\r\n"'):
            raise ValueError("isolation requires an exact VPN profile name")
        self.interface = physical_interface
        self.profile_name = profile_name
        # scutil may attribute a packet-tunnel extension to its containing app.
        self._profile_kinds = (
            None
            if provider_bundle_id is None
            else {
                f"[VPN:{bundle_id}]"
                for bundle_id in (
                    provider_bundle_id,
                    provider_bundle_id.rpartition(".")[0],
                )
            }
        )

    def _snapshot(self):
        interfaces = frozenset(_run(_IFCONFIG, "-l").split())
        if self.interface not in interfaces:
            raise IsolationError("the physical benchmark interface is absent")
        bridge_ipv4 = (
            frozenset(
                re.findall(
                    r"^\s*inet ([0-9.]+)\s",
                    _run(_IFCONFIG, self.interface),
                    re.MULTILINE,
                )
            )
            if self.container_bridge
            else frozenset()
        )
        return _Snapshot(
            defaults=(
                _route_lookup("default"),
                _route_lookup("default", ipv6=True, allow_absent=True),
            ),
            dns=_configuration_digest("--dns"),
            proxy=_configuration_digest("--proxy"),
            vpns=_vpn_status(),
            routes=frozenset(_route_table(4) | _route_table(6)),
            interfaces=interfaces,
            lookups={
                address: _route_lookup(address)
                for address in (
                    *self.protected,
                    *self.management,
                    *self.captured,
                    *self.local,
                )
            },
            scoped_lookups={
                address: _route_lookup(address, scope=self.interface)
                for address in self.physical_scoped
            },
            bridge_ipv4=bridge_ipv4,
        )

    def _vpn_partition(self, snapshot):
        own, foreign = [], []
        for service in snapshot.vpns:
            if service.name == self.profile_name and (
                self._profile_kinds is None or service.kind in self._profile_kinds
            ):
                own.append(service)
            else:
                foreign.append(service)
        if len(own) > 1:
            raise IsolationError("owned VPN profile name is ambiguous")
        if any(service.state != "Disconnected" for service in foreign):
            raise IsolationError("another VPN service is active or transitioning")
        return own, foreign

    def _assert_physical_paths(self, snapshot):
        if any(
            route is not None and _TUNNEL.fullmatch(route.interface)
            for route in snapshot.defaults
        ):
            raise IsolationError("an existing tunnel owns an effective default route")
        if any(
            snapshot.lookups[address].interface not in {self.interface, "lo0"}
            for address in self.protected
        ):
            raise IsolationError(
                "an owned management or upstream path is off the verified interface"
            )
        if any(
            _TUNNEL.fullmatch(snapshot.lookups[address].interface)
            for address in self.management
        ):
            raise IsolationError("a management path selects a tunnel")
        if any(
            snapshot.lookups[address].interface == self.interface
            for address in self.management
        ):
            raise IsolationError(
                "a dedicated management path selects the business interface"
            )
        if any(
            route.interface != self.interface
            for route in snapshot.scoped_lookups.values()
        ):
            raise IsolationError(
                "an interface-scoped origin control path is unavailable"
            )

    def preflight(self):
        state = self._snapshot()
        own, _ = self._vpn_partition(state)
        if any(service.state != "Disconnected" for service in own):
            raise IsolationError("the benchmark VPN already has an active session")
        self._assert_physical_paths(state)
        if any(
            state.lookups[address].interface != self.interface
            for address in (*self.captured, *self.local)
            if address not in self._default_routed_ipv4
        ):
            raise IsolationError(
                "an owned test address has a conflicting pre-existing route"
            )
        # Only the synthetic DNS and tunnel client addresses fall outside the
        # container subnet. Their inactive routes must remain on the normal link.
        default = state.defaults[0]
        if self._default_routed_ipv4 and (
            default is None
            or default.interface == self.interface
            or any(
                state.lookups[address] != default
                for address in self._default_routed_ipv4
            )
        ):
            raise IsolationError("a container fixture address bypasses the normal link")
        for interface in state.interfaces:
            if _TUNNEL.fullmatch(interface):
                routes = {
                    row
                    for row in state.routes
                    if row.interface == interface and not _scoped_ipv6_control(row)
                }
                if routes and not _existing_direct_link(interface, routes):
                    raise IsolationError("an unidentified tunnel has routable prefixes")
        return Baseline(state, self._receipt("before"))

    def _preserved_policy(self, baseline, current):
        before = baseline._snapshot
        if current.defaults != before.defaults:
            raise IsolationError("an effective IPv4 or IPv6 default route changed")
        if current.dns != before.dns or current.proxy != before.proxy:
            raise IsolationError("system DNS or proxy settings changed")
        own, foreign = self._vpn_partition(current)
        if foreign != self._vpn_partition(before)[1]:
            raise IsolationError("another VPN profile's state changed")
        self._assert_physical_paths(current)
        if any(
            not self._protected_path_preserved(address, before, current)
            for address in self.protected
        ):
            raise IsolationError("a protected management or upstream path changed")
        if any(
            current.lookups[address] != before.lookups[address]
            for address in self.management
        ):
            raise IsolationError("a dedicated management path changed")
        if any(
            not self._lab_path_preserved(
                address, before.scoped_lookups[address], route, before
            )
            for address, route in current.scoped_lookups.items()
        ):
            raise IsolationError("an interface-scoped origin control route changed")
        return own

    def _protected_path_preserved(self, address, before, current):
        original, observed = before.lookups[address], current.lookups[address]
        if original == observed:
            return True
        # The local address of the owned bridge may resolve via lo0 or its
        # bridge route. Require the address on the same bridge in both samples.
        return (
            self.container_bridge
            and address in before.bridge_ipv4
            and address in current.bridge_ipv4
            and all(
                path.interface in (self.interface, "lo0")
                and path.gateway in ("", address)
                for path in (original, observed)
            )
        )

    def _lab_path_preserved(self, address, previous, route, before):
        # A lab alias may briefly use the existing physical gateway after NE
        # removes its host route. Everything outside the exact lab set is fixed.
        return route == previous or (
            address in self.physical_scoped
            and address in self.captured
            and previous.interface == self.interface
            and route.interface == self.interface
            and route == before.defaults[0]
        )

    def _is_owned_route(self, row, utun):
        if row.interface == utun and _scoped_ipv6_control(row):
            return True
        if row.family == 6:
            return (
                row.interface == "lo0"
                and row.destination_scope == utun
                and row.destination.subnet_of(_LINK_LOCAL)
            )
        # Packet Tunnel installs these link routes under its own interface scope.
        # The effective default and all routes on other interfaces stay frozen.
        if (
            row.interface == utun
            and {"U", "C", "S", "I"} <= set(row.flags)
            and re.fullmatch(r"link#[0-9]+", row.gateway)
            and str(row.destination)
            in {"0.0.0.0/0", "224.0.0.0/4", "255.255.255.255/32"}
        ):
            return True
        if row.destination.prefixlen != 32:
            return False
        address = str(row.destination.network_address)
        return (
            row.interface == utun
            and address in (*self.captured, *self.local)
            or row.interface == "lo0"
            and address in self.local
        )

    def check_active(self, baseline, utun):
        if not isinstance(utun, str) or not re.fullmatch(r"utun[0-9]+", utun):
            raise IsolationError("the Provider did not identify a real utun interface")
        current = self._snapshot()
        own = self._preserved_policy(baseline, current)
        if len(own) != 1 or not own[0].enabled or own[0].state != "Connected":
            raise IsolationError("the owned VPN session is not connected")
        before = baseline._snapshot
        if utun in before.interfaces or utun not in current.interfaces:
            raise IsolationError("the Provider utun is not a fresh owned interface")
        if any(current.lookups[address].interface != utun for address in self.captured):
            raise IsolationError(
                "a required test destination does not select the owned utun"
            )
        if any(
            not self._is_owned_route(row, utun)
            for row in current.routes
            if row.interface == utun or row.destination_scope == utun
        ):
            raise IsolationError(
                "the owned utun exposes a route outside its capture set"
            )
        return self._receipt("active", utun=utun)

    def check_restored(self, baseline, utun=None):
        current = self._snapshot()
        own = self._preserved_policy(baseline, current)
        if (
            any(service.state != "Disconnected" for service in own)
            or (utun is not None and utun in current.interfaces)
            or any(
                not self._lab_path_preserved(
                    address,
                    baseline._snapshot.lookups[address],
                    route,
                    baseline._snapshot,
                )
                for address, route in current.lookups.items()
                if address not in self.protected
            )
        ):
            raise IsolationError(
                "owned VPN or routes have not returned to the baseline"
            )
        return self._receipt("restored")

    def _receipt(self, phase, *, utun=None):
        return {
            "phase": phase,
            "defaultRoutesVerified": True,
            "systemDNSAndProxyVerified": True,
            "foreignVPNsVerified": True,
            "protectedPathsVerified": True,
            **({"managementPathsVerified": True} if self.management else {}),
            "capturedAddresses": len(self.captured),
            "utun": utun,
        }
