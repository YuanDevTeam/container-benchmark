package main

import (
	"net/netip"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPressureConnectIPNodeDNSKeepsBothExactCarriers(t *testing.T) {
	for network, port := range map[string]string{"h3": "24824", "h2": "24825"} {
		t.Run(network, func(t *testing.T) {
			cfg := config{
				Listen: "172.24.63.250:" + port, Origin: "172.24.63.248:24500",
				PeerIP: "172.24.63.250", ExpectedOuterIPv4: "172.24.48.1", ClientIP: "192.0.2.2",
				ConnectIP: true, PreparedIPv4Network: true, EgressInterface: "vole123456789a",
				Network: network, DNSOrigin: "172.24.63.250:24553",
				PressureIPDNSAnswers: map[string]string{
					"hit.masque-witness.invalid": "172.24.63.248", "miss.masque-witness.invalid": "172.24.63.249",
				},
				PressureTargets: map[string]string{
					"172.24.63.248": "172.24.63.248", "172.24.63.249": "172.24.63.249",
					"hit.test": "172.24.63.248", "miss.test": "172.24.63.249",
					"hit.masque-witness.invalid": "172.24.63.248", "miss.masque-witness.invalid": "172.24.63.249",
				},
			}
			targets, err := cfg.targetIPs()
			if err != nil {
				t.Fatal(err)
			}
			if pressure, exists := targets[netip.MustParseAddr(ipDNSWindowsPeer)]; !exists || pressure {
				t.Fatal("node DNS must be a local resolver-only route")
			}
			cfg.DNSOrigin = "172.24.63.250:24004"
			if _, err := cfg.targetIPs(); err == nil {
				t.Fatal("accepted the independent pressure DNS port")
			}
		})
	}
}

func TestPressureConnectIPDNSAnswersOnlyAnOwnedNameAndSource(t *testing.T) {
	rows := map[string]*ipDNSRow{"hit.test": {IPv4: "172.24.63.248"}, "miss.test": {IPv4: "172.24.63.249"}}
	p := &peer{
		config: config{Witness: filepath.Join(t.TempDir(), "witness.json")},
		stats:  witness{NodeDNS: &ipDNSWitness{Names: rows}},
	}
	client := netip.MustParseAddr("192.0.2.2")
	for name, row := range rows {
		question := dnsmessage.Message{
			Header: dnsmessage.Header{ID: 42, RecursionDesired: true},
			Questions: []dnsmessage.Question{
				{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			},
		}
		request, err := question.Pack()
		if err != nil {
			t.Fatal(err)
		}
		p.answerIPDNS(request, client, client, func(received []byte) bool {
			var response dnsmessage.Message
			if err := response.Unpack(received); err != nil || len(response.Answers) != 1 || response.ID != 42 {
				t.Fatal("invalid owned DNS response")
			}
			answer, ok := response.Answers[0].Body.(*dnsmessage.AResource)
			if !ok || answer.A != netip.MustParseAddr(row.IPv4).As4() {
				t.Fatal("unexpected owned DNS answer")
			}
			return true
		})
		p.answerIPDNS(request, netip.MustParseAddr(ipDNSWindowsSource), client, func([]byte) bool {
			t.Fatal("answered the external Windows source")
			return false
		})
		if row.AQueries != 1 || row.AAnswers != 1 || row.SourceMatches != 1 {
			t.Fatal("missing per-name query, answer, and source proof")
		}
	}
	if p.stats.NodeDNS.RejectedQueries != 2 {
		t.Fatal("missing wrong-source rejections")
	}
}
