import subprocess
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from container_benchmark import macos_ne_isolation as isolation

LAB = "192.168.8.220"
DNS = "198.18.0.1"
LOCAL = "198.18.0.2"
MANAGEMENT = "192.168.8.224"
RELAY = "192.168.8.242"
PROFILE = "VoleMacNETest"
APP = "net.yuandev.vole.macos-ne-test"
UTUN = "utun91"


def route(destination, gateway, interface, *, flags="UH", family=4):
    network, scope = isolation._network(destination, family)
    return isolation._KernelRoute(family, network, scope, gateway, flags, interface)


def before_state():
    physical = isolation._Route("en7", "")
    return isolation._Snapshot(
        defaults=(isolation._Route("en7", "192.168.8.1"), None),
        dns="original-dns",
        proxy="original-proxy",
        vpns=(
            isolation._VPN(True, "Disconnected", "foreign", "Other VPN", "[VPN:other]"),
        ),
        routes=frozenset(
            {
                route("default", "192.168.8.1", "en7", flags="UGScg"),
                route("192.168.8", "link#20", "en7", flags="UCS"),
                route("default", "fe80::%utun0", "utun0", flags="UGcIg", family=6),
            }
        ),
        interfaces=frozenset({"en7", "lo0", "utun0"}),
        lookups={
            MANAGEMENT: physical,
            RELAY: isolation._Route("lo0", ""),
            LAB: physical,
            DNS: isolation._Route("en7", "192.168.8.1"),
            LOCAL: isolation._Route("en7", "192.168.8.1"),
        },
        scoped_lookups={LAB: physical},
    )


def active_state(before):
    tunnel = isolation._Route(UTUN, "")
    return replace(
        before,
        vpns=(
            *before.vpns,
            isolation._VPN(True, "Connected", "owned", PROFILE, f"[VPN:{APP}]"),
        ),
        routes=before.routes
        | {
            route(LAB, "link#32", UTUN),
            route(DNS, "link#32", UTUN),
            route(LOCAL, "link#32", "lo0"),
            route("fe80::%utun91/64", "fe80::1%utun91", UTUN, flags="UcI", family=6),
            route("fe80::1%utun91", "link#32", "lo0", flags="UHLI", family=6),
        },
        interfaces=before.interfaces | {UTUN},
        lookups=before.lookups | {LAB: tunnel, DNS: tunnel, LOCAL: tunnel},
    )


class NetworkIsolationTests(TestCase):
    def setUp(self):
        self.guard = isolation.NetworkIsolation(
            captured_ipv4=(LAB, DNS),
            protected_ipv4=(MANAGEMENT, RELAY),
            local_ipv4=(LOCAL,),
            physical_interface="en7",
            physical_scoped_ipv4=(LAB,),
            profile_name=PROFILE,
            provider_bundle_id=f"{APP}.tunnel",
        )
        self.before = before_state()
        self.active = active_state(self.before)

    def test_exact_owned_routes_do_not_change_other_paths(self):
        with patch.object(
            self.guard, "_snapshot", side_effect=[self.before, self.active, self.before]
        ):
            baseline = self.guard.preflight()
            receipt = self.guard.check_active(baseline, UTUN)
            self.assertEqual(receipt["utun"], UTUN)
            self.assertEqual(receipt["capturedAddresses"], 2)
            self.assertNotIn(MANAGEMENT, str(receipt))
            self.assertEqual(
                self.guard.check_restored(baseline, UTUN)["phase"], "restored"
            )

    def test_dedicated_management_route_is_preserved(self):
        guard = isolation.NetworkIsolation(
            captured_ipv4=(LAB, DNS),
            protected_ipv4=(RELAY,),
            management_ipv4=(MANAGEMENT,),
            local_ipv4=(LOCAL,),
            physical_interface="en7",
            physical_scoped_ipv4=(LAB,),
            profile_name=PROFILE,
        )
        management = isolation._Route("bridge100", "")
        before = replace(
            self.before,
            lookups=self.before.lookups | {MANAGEMENT: management},
            interfaces=self.before.interfaces | {management.interface},
        )
        active = active_state(before)
        with patch.object(guard, "_snapshot", side_effect=[before, active, before]):
            baseline = guard.preflight()
            self.assertTrue(
                guard.check_active(baseline, UTUN)["protectedPathsVerified"]
            )
            self.assertEqual(guard.check_restored(baseline, UTUN)["phase"], "restored")

        for phase, state in (("active", active), ("restored", before)):
            check = getattr(guard, f"check_{phase}")
            for address, path, message in (
                (MANAGEMENT, isolation._Route("en7", ""), "business interface"),
                (
                    MANAGEMENT,
                    isolation._Route("bridge100", "192.168.8.1"),
                    "management path changed",
                ),
                (MANAGEMENT, isolation._Route("utun0", ""), "management path selects"),
                (RELAY, management, "upstream path is off the verified interface"),
            ):
                changed = replace(state, lookups=state.lookups | {address: path})
                with (
                    self.subTest(phase=phase, address=address, path=path),
                    patch.object(guard, "_snapshot", return_value=changed),
                    self.assertRaisesRegex(isolation.IsolationError, message),
                ):
                    check(baseline, UTUN)

    def test_only_the_owned_bridge_address_may_switch_to_loopback(self):
        other, gateway, peer = "192.168.8.221", "192.168.8.225", "192.168.8.226"
        guard = isolation.NetworkIsolation(
            captured_ipv4=(LAB, other, DNS),
            protected_ipv4=(gateway, peer),
            local_ipv4=(LOCAL,),
            physical_interface="bridge100",
            physical_scoped_ipv4=(LAB, other),
            profile_name=PROFILE,
            container_bridge=True,
        )
        attached = isolation._Route("bridge100", "")
        local = isolation._Route("lo0", "")
        before = replace(
            self.before,
            bridge_ipv4=frozenset({gateway}),
            lookups={gateway: attached, peer: attached},
        )
        current = replace(before, lookups={gateway: local, peer: local})
        self.assertTrue(guard._protected_path_preserved(gateway, before, current))
        self.assertFalse(guard._protected_path_preserved(peer, before, current))
        detached = replace(current, bridge_ipv4=frozenset())
        self.assertFalse(guard._protected_path_preserved(gateway, before, detached))

    def test_packet_tunnel_scoped_defaults_and_lab_only_gateway_fallback(self):
        active = replace(
            self.active,
            routes=self.active.routes
            | {
                route("default", "link#32", UTUN, flags="UCSIg"),
                route("224.0.0.0/4", "link#32", UTUN, flags="UmCSI"),
                route("255.255.255.255/32", "link#32", UTUN, flags="UCSI"),
            },
            scoped_lookups={LAB: self.before.defaults[0]},
        )
        with patch.object(
            self.guard,
            "_snapshot",
            side_effect=[
                self.before,
                active,
                replace(
                    self.before,
                    scoped_lookups=active.scoped_lookups,
                    lookups=self.before.lookups | {LAB: self.before.defaults[0]},
                ),
            ],
        ):
            baseline = self.guard.preflight()
            self.assertEqual(self.guard.check_active(baseline, UTUN)["phase"], "active")
            self.assertEqual(
                self.guard.check_restored(baseline, UTUN)["phase"], "restored"
            )
        for changed in (
            replace(
                active,
                routes=active.routes
                | {route("default", "link#32", UTUN, flags="UCSg")},
            ),
            replace(
                active, scoped_lookups={LAB: isolation._Route("en7", "192.168.8.2")}
            ),
        ):
            with (
                patch.object(
                    self.guard, "_snapshot", side_effect=[self.before, changed]
                ),
                self.assertRaises(isolation.IsolationError),
            ):
                self.guard.check_active(self.guard.preflight(), UTUN)

    def test_preflight_blocks_active_foreign_status_and_unknown_routable_tunnel(self):
        active_vpn = replace(self.before.vpns[0], state="Connecting")
        unknown_route = route("198.18/15", "link#8", "utun0", flags="UC")
        for state, diagnostic in (
            (replace(self.before, vpns=(active_vpn,)), "VPN service is active"),
            (
                replace(self.before, routes=self.before.routes | {unknown_route}),
                "unidentified tunnel",
            ),
        ):
            with (
                self.subTest(diagnostic=diagnostic),
                patch.object(self.guard, "_snapshot", return_value=state),
                patch.object(isolation, "_run", return_value="eflags=2000<TXSTART>"),
                self.assertRaisesRegex(isolation.IsolationError, diagnostic),
            ):
                self.guard.preflight()

    def test_kernel_direct_link_keeps_only_its_scoped_ipv6_segment(self):
        ipv6_link = {
            route("fdc8:cba2::/64", "fe80::1%utun0", "utun0", flags="Uc", family=6),
            route("default", "fdc8:cba2::", "utun0", flags="UGcIg", family=6),
        }
        with patch.object(isolation, "_run", return_value="eflags=2000<DIRECTLINK>"):
            self.assertTrue(isolation._existing_direct_link("utun0", ipv6_link))
            self.assertFalse(
                isolation._existing_direct_link(
                    "utun0", ipv6_link | {route("10/8", "link#10", "utun0")}
                )
            )

    def test_active_rejects_default_dns_proxy_management_vpn_and_route_drift(self):
        for active, diagnostic in (
            (
                replace(self.active, defaults=(isolation._Route(UTUN, ""), None)),
                "default route changed",
            ),
            (
                replace(
                    self.active,
                    defaults=(
                        self.before.defaults[0],
                        isolation._Route("en7", "fe80::1"),
                    ),
                ),
                "default route changed",
            ),
            (replace(self.active, dns="other"), "DNS or proxy settings changed"),
            (replace(self.active, proxy="other"), "DNS or proxy settings changed"),
            (
                replace(
                    self.active,
                    lookups=self.active.lookups
                    | {MANAGEMENT: isolation._Route(UTUN, "")},
                ),
                "management or upstream",
            ),
            (
                replace(self.active, scoped_lookups={LAB: isolation._Route(UTUN, "")}),
                "origin control path",
            ),
            (
                replace(
                    self.active,
                    vpns=(
                        replace(self.active.vpns[0], enabled=False),
                        self.active.vpns[1],
                    ),
                ),
                "profile's state changed",
            ),
            (
                replace(
                    self.active,
                    routes=self.active.routes | {route("198.18/15", "link#9", UTUN)},
                ),
                "outside its capture set",
            ),
            (
                replace(
                    self.active,
                    lookups=self.active.lookups | {LAB: isolation._Route("en7", "")},
                ),
                "does not select the owned utun",
            ),
        ):
            with (
                self.subTest(diagnostic=diagnostic),
                patch.object(
                    self.guard, "_snapshot", side_effect=[self.before, active]
                ),
            ):
                baseline = self.guard.preflight()
                with self.assertRaisesRegex(isolation.IsolationError, diagnostic):
                    self.guard.check_active(baseline, UTUN)

    def test_background_routes_can_change_during_and_after_the_window(self):
        old_ipv6 = route("2001:db8:1::/64", "link#20", "en7", flags="UCI", family=6)
        new_ipv6 = route("2001:db8:2::/64", "link#20", "en7", flags="UCI", family=6)
        old_ipv4 = route("203.0.113.81/32", "203.0.113.82", "en7", flags="UHS")
        new_ipv4 = route("203.0.113.83/32", "203.0.113.82", "en7", flags="UHS")
        before = replace(self.before, routes=self.before.routes | {old_ipv6, old_ipv4})
        active = replace(self.active, routes=self.active.routes | {new_ipv6, old_ipv4})
        restored = replace(
            self.before, routes=self.before.routes | {new_ipv6, new_ipv4}
        )
        with patch.object(
            self.guard, "_snapshot", side_effect=[before, active, restored]
        ):
            baseline = self.guard.preflight()
            self.assertEqual(self.guard.check_active(baseline, UTUN)["phase"], "active")
            self.assertEqual(
                self.guard.check_restored(baseline, UTUN)["phase"], "restored"
            )

    def test_owned_route_error_hides_addresses_and_gateway(self):
        drift = route("203.0.113.81/32", "203.0.113.82", UTUN, flags="UHS")
        active = replace(self.active, routes=self.active.routes | {drift})
        with patch.object(self.guard, "_snapshot", side_effect=[self.before, active]):
            baseline = self.guard.preflight()
            with self.assertRaisesRegex(
                isolation.IsolationError, "outside its capture set"
            ) as caught:
                self.guard.check_active(baseline, UTUN)
        self.assertNotIn("203.0.113.", str(caught.exception))

    def test_active_needs_a_new_owned_utun(self):
        for before, active in (
            (
                replace(self.before, interfaces=self.before.interfaces | {UTUN}),
                self.active,
            ),
            (self.before, replace(self.active, interfaces=self.before.interfaces)),
        ):
            with (
                patch.object(self.guard, "_snapshot", side_effect=[before, active]),
                self.assertRaisesRegex(
                    isolation.IsolationError, "not a fresh owned interface"
                ),
            ):
                self.guard.check_active(self.guard.preflight(), UTUN)

    def test_stop_needs_the_original_paths_and_removal_of_owned_utun(self):
        for restored in (
            replace(self.before, interfaces=self.before.interfaces | {UTUN}),
            replace(self.before, vpns=self.active.vpns),
            replace(
                self.before,
                lookups=self.before.lookups
                | {LAB: isolation._Route("en7", "192.168.8.9")},
            ),
        ):
            with (
                patch.object(
                    self.guard, "_snapshot", side_effect=[self.before, restored]
                ),
                self.assertRaisesRegex(
                    isolation.IsolationError, "not returned to the baseline"
                ),
            ):
                self.guard.check_restored(self.guard.preflight(), UTUN)

    def test_unrecognized_scutil_state_cannot_pass_preflight(self):
        content = (
            "Available network connection services in the current set (*=enabled):\n"
            "* (Other) 11111111-2222-3333-4444-555555555555 VPN (example) "
            '"Other" [VPN:example]\n'
        )
        with (
            patch.object(isolation, "_run", return_value=content),
            self.assertRaisesRegex(isolation.IsolationError, "unknown state"),
        ):
            isolation._vpn_status()

    def test_darwin_ipv6_route_lookup_handles_zero_exit_absent_route(self):
        absent_stderr = "route: writing to routing socket: not in table\n"
        for allow_absent, returncode, stdout, stderr, expected in (
            (True, 0, "", absent_stderr, None),
            (True, 1, "", absent_stderr, None),
            (
                True,
                0,
                "interface: en7\nflags: <UP,GATEWAY>\ngateway: fe80::1%en7\n",
                "",
                isolation._Route("en7", "fe80::1%en7"),
            ),
        ):
            completed = subprocess.CompletedProcess(
                ["route"], returncode, stdout, stderr
            )
            with (
                self.subTest(allow_absent=allow_absent, returncode=returncode),
                patch.object(isolation.subprocess, "run", return_value=completed),
            ):
                self.assertEqual(
                    isolation._route_lookup(
                        "default", ipv6=True, allow_absent=allow_absent
                    ),
                    expected,
                )

        for allow_absent, returncode, stdout, stderr in (
            (False, 0, "", absent_stderr),
            (True, 0, "", ""),
            (True, 0, "interface: en7\nflags: <UP,REJECT>\n", ""),
            (True, 0, "interface: en7\nflags: <UP,BLACKHOLE>\n", ""),
        ):
            completed = subprocess.CompletedProcess(
                ["route"], returncode, stdout, stderr
            )
            with (
                self.subTest(
                    allow_absent=allow_absent,
                    returncode=returncode,
                    stdout=stdout,
                    stderr=stderr,
                ),
                patch.object(isolation.subprocess, "run", return_value=completed),
                self.assertRaises(isolation.IsolationError),
            ):
                isolation._route_lookup("default", ipv6=True, allow_absent=allow_absent)
