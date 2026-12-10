package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestPressureL4MapsOnlyOwnedNamesAndKeepsControlOutsideTheProxy(t *testing.T) {
	cfg := config{
		Origin: "198.51.100.2:24500",
		PressureTargets: map[string]string{
			"allowed.test": "198.51.100.2", "198.51.100.2": "198.51.100.2",
		},
	}
	targets, err := cfg.targetIPs()
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{config: cfg, ipTargets: targets}
	if target, allowed := p.proxyTarget("allowed.test:49152"); !allowed || target != "198.51.100.2:49152" {
		t.Fatal("owned pressure name did not select its exact origin")
	}
	for _, target := range []string{"outside.test:49152", "allowed.test:24003"} {
		if _, allowed := p.proxyTarget(target); allowed {
			t.Fatal("pressure CONNECT escaped its data-plane allowlist")
		}
	}
}

func TestWindowsPressureL4DoesNotRelayManagementOrUnexpectedPorts(t *testing.T) {
	cfg := config{
		Listen: "172.24.63.250:24820", Origin: "172.24.63.248:24500",
		ExpectedOuterIPv4: "172.24.48.1",
		PressureTargets: map[string]string{
			"172.24.63.248": "172.24.63.248", "172.24.63.249": "172.24.63.249",
		},
		PressureTCPPorts: []uint16{28201, 28202, 28203},
	}
	targets, err := cfg.targetIPs()
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{config: cfg, ipTargets: targets}
	for _, authority := range []string{"172.24.63.248:28201", "172.24.63.249:28203"} {
		if target, allowed := p.proxyTarget(authority); !allowed || target != authority {
			t.Errorf("expected owned endpoint %s", authority)
		}
	}
	for _, authority := range []string{"172.24.63.248:28200", "172.24.63.249:24004", "172.24.63.246:28201"} {
		if _, allowed := p.proxyTarget(authority); allowed {
			t.Errorf("accepted unexpected endpoint %s", authority)
		}
	}
	cfg.PressureTCPPorts = []uint16{28201, 28201, 28203}
	if _, err := cfg.targetIPs(); err == nil {
		t.Error("duplicate pressure port accepted")
	}
}

func TestPressureUsesPrivateDNSAndPreservesPublicTunnelAuthority(t *testing.T) {
	cfg := config{
		Listen: "0.0.0.0:24550", Origin: "192.168.8.172:24500",
		PeerIP: "192.168.8.237", PeerSourceIP: "10.210.0.5",
		DNSOrigin:       "10.210.0.5:24553",
		PressureTargets: map[string]string{"192.168.8.172": "192.168.8.172"},
	}
	if cfg.ListenAuthority() != "192.168.8.237:24550" {
		t.Fatal("CONNECT authority did not retain the public peer endpoint")
	}
	targets, err := cfg.targetIPs()
	if err != nil {
		t.Fatal(err)
	}
	if pressure, exists := targets[netip.MustParseAddr("10.210.0.5")]; !exists || pressure {
		t.Fatal("private peer DNS did not receive a DNS-only permission")
	}
}

func TestWindowsPressureL4AllowsOnlyItsOwnedNodeDNSListener(t *testing.T) {
	cfg := config{
		Listen: "172.24.63.250:24823", Origin: "172.24.63.248:24500",
		PeerIP: "172.24.63.250", ExpectedOuterIPv4: "172.24.48.1",
		DNSOrigin: "172.24.63.250:24553",
		PressureTargets: map[string]string{
			"172.24.63.248": "172.24.63.248", "172.24.63.249": "172.24.63.249",
		},
		PressureTCPPorts: []uint16{28201, 28202, 28203},
	}
	targets, err := cfg.targetIPs()
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{config: cfg, ipTargets: targets}
	if target, ok := p.proxyTarget(cfg.DNSOrigin); !ok || target != cfg.DNSOrigin {
		t.Fatal("missing owned TCP DNS listener")
	}
	for _, unwanted := range []string{"172.24.63.250:24004", "172.24.63.248:24004"} {
		if _, ok := p.proxyTarget(unwanted); ok {
			t.Fatalf("proxied the independent pressure DNS port: %s", unwanted)
		}
	}
	cfg.DNSOrigin = "172.24.63.250:24004"
	if _, err := cfg.targetIPs(); err == nil {
		t.Fatal("accepted an alternate DNS port")
	}
}

func TestPressureIPUsesBothOwnedOriginsAndDynamicPorts(t *testing.T) {
	client := netip.MustParseAddr("192.0.2.2")
	first := netip.MustParseAddr("198.51.100.2")
	second := netip.MustParseAddr("198.51.100.3")
	p := &peer{
		config: config{
			Origin: "198.51.100.2:24500", ClientIP: client.String(),
			PressureTargets: map[string]string{
				first.String(): first.String(), second.String(): second.String(),
			},
		},
		ipTargets: map[netip.Addr]bool{first: true, second: true},
	}
	packet := func(origin netip.Addr, incoming bool) []byte {
		data := make([]byte, 40)
		data[0], data[8], data[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(data[2:4], uint16(len(data)))
		source, target := client, origin
		sourcePort, targetPort := uint16(40000), uint16(49152)
		if !incoming {
			source, target = target, source
			sourcePort, targetPort = targetPort, sourcePort
		}
		copy(data[12:16], source.AsSlice())
		copy(data[16:20], target.AsSlice())
		binary.BigEndian.PutUint16(data[20:22], sourcePort)
		binary.BigEndian.PutUint16(data[22:24], targetPort)
		return data
	}
	for _, origin := range []netip.Addr{first, second} {
		for _, incoming := range []bool{true, false} {
			if !p.allowedPacket(packet(origin, incoming), incoming) {
				t.Fatal("pressure packet for an owned dynamic origin was rejected")
			}
		}
	}
	if p.allowedPacket(packet(netip.MustParseAddr("203.0.113.4"), true), true) {
		t.Fatal("pressure packet escaped the owned origin allowlist")
	}
}

func TestReferenceOuterIPv4Validation(t *testing.T) {
	cfg := config{
		Listen: "172.24.63.250:24820", Origin: "172.24.63.248:24500",
		ExpectedOuterIPv4: "172.24.48.1", ReferenceOuterIPv4: "172.24.63.246",
		PressureTargets: map[string]string{
			"172.24.63.248": "172.24.63.248", "172.24.63.249": "172.24.63.249",
		},
		PressureTCPPorts: []uint16{28201, 28202, 28203},
	}
	if _, err := cfg.targetIPs(); err != nil {
		t.Fatalf("expected valid reference outer IPv4: %v", err)
	}
	cfg.ReferenceOuterIPv4 = cfg.ExpectedOuterIPv4
	if _, err := cfg.targetIPs(); err == nil {
		t.Fatal("duplicate reference outer IPv4 accepted")
	}
	cfg.ReferenceOuterIPv4 = "198.51.100.1"
	if _, err := cfg.targetIPs(); err == nil {
		t.Fatal("non-private reference outer IPv4 accepted")
	}
}
