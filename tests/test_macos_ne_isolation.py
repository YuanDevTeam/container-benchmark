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
                "outside the exact owned capture set",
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

    def test_route_drift_reports_shape_without_addresses_or_gateway(self):
        drift = route("203.0.113.81/32", "203.0.113.82", "en7", flags="UHS")
        active = replace(self.active, routes=self.active.routes | {drift})
        with patch.object(self.guard, "_snapshot", side_effect=[self.before, active]):
            baseline = self.guard.preflight()
            with self.assertRaisesRegex(
                isolation.IsolationError, "IPv4/32 physical UHS"
            ) as caught:
                self.guard.check_active(baseline, UTUN)
        self.assertNotIn("203.0.113.", str(caught.exception))

    def test_stop_needs_the_original_paths_and_removal_of_owned_utun(self):
        lingering = replace(self.before, interfaces=self.before.interfaces | {UTUN})
        with patch.object(
            self.guard, "_snapshot", side_effect=[self.before, lingering]
        ):
            baseline = self.guard.preflight()
            with self.assertRaisesRegex(
                isolation.IsolationError, "not returned to the baseline"
            ):
                self.guard.check_restored(baseline, UTUN)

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
