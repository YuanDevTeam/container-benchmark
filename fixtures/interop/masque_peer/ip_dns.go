package main

import (
	"net"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	ipDNSWindowsPeer   = "172.24.63.250"
	ipDNSWindowsSource = "172.24.48.1"
	ipDNSWindowsClient = "192.0.2.2"
)

var ipDNSHostName = regexp.MustCompile(`^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$`)

func (c config) validPressureIPDNS() bool {
	if !c.PreparedIPv4Network || c.ClientIP != ipDNSWindowsClient ||
		c.PeerIP != ipDNSWindowsPeer || c.PeerSourceIP != "" ||
		c.ExpectedOuterIPv4 != ipDNSWindowsSource || c.DNSOrigin != ipDNSWindowsPeer+":24553" ||
		len(c.PressureIPDNSAnswers) != 2 || len(c.PressureTargets) != 6 ||
		!((c.Network == "h3" && c.Listen == ipDNSWindowsPeer+":24824") ||
			(c.Network == "h2" && c.Listen == ipDNSWindowsPeer+":24825")) {
		return false
	}
	hit, miss := "172.24.63.248", "172.24.63.249"
	if c.PressureTargets[hit] != hit || c.PressureTargets[miss] != miss {
		return false
	}
	if c.PressureIPDNSAnswers["hit.masque-witness.invalid"] != hit ||
		c.PressureIPDNSAnswers["miss.masque-witness.invalid"] != miss {
		return false
	}
	seen := make(map[string]bool, 2)
	for name, addr := range c.PressureIPDNSAnswers {
		if len(name) > 253 || !ipDNSHostName.MatchString(name) ||
			name == hit || name == miss || c.PressureTargets[name] != addr ||
			(addr != hit && addr != miss) || seen[addr] {
			return false
		}
		seen[addr] = true
	}
	pressure := make(map[string]bool, 2)
	for name, addr := range c.PressureTargets {
		if name == hit || name == miss || c.PressureIPDNSAnswers[name] != "" {
			continue
		}
		if len(name) > 253 || !ipDNSHostName.MatchString(name) ||
			(addr != hit && addr != miss) || pressure[addr] {
			return false
		}
		pressure[addr] = true
	}
	return len(pressure) == 2
}

type ipDNSWitness struct {
	SchemaVersion   uint8                `json:"schema_version"`
	Transport       string               `json:"transport"`
	Endpoint        string               `json:"endpoint"`
	SourceIPv4      string               `json:"expected_source_ipv4"`
	RejectedQueries uint64               `json:"rejected_queries"`
	Names           map[string]*ipDNSRow `json:"names"`
}

type ipDNSRow struct {
	IPv4          string `json:"ipv4"`
	AQueries      uint64 `json:"a_queries"`
	AAnswers      uint64 `json:"a_answers"`
	AAAAQueries   uint64 `json:"aaaa_queries"`
	AAAANoData    uint64 `json:"aaaa_nodata"`
	SourceMatches uint64 `json:"source_matches"`
}

func (p *peer) startIPDNS() (func(), error) {
	p.ipDNS = netip.MustParseAddrPort(p.config.DNSOrigin)
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(p.ipDNS))
	if err != nil {
		return nil, err
	}
	dns := &ipDNSWitness{
		SchemaVersion: 1, Transport: "udp", Endpoint: p.ipDNS.String(), SourceIPv4: p.config.ClientIP,
		Names: make(map[string]*ipDNSRow, len(p.config.PressureIPDNSAnswers)),
	}
	for name, address := range p.config.PressureIPDNSAnswers {
		dns.Names[name] = &ipDNSRow{IPv4: address}
	}
	p.stats.NodeDNS = dns
	client := netip.MustParseAddr(p.config.ClientIP)
	receiverDone := make(chan struct{})
	observerDone := make(chan struct{})
	stop := make(chan struct{})
	observe := make(chan os.Signal, 1)
	signal.Notify(observe, syscall.SIGUSR2)
	go func() {
		defer close(receiverDone)
		var buffer [513]byte
		for {
			count, source, err := socket.ReadFromUDPAddrPort(buffer[:])
			if err != nil {
				return
			}
			p.answerIPDNS(buffer[:count], source.Addr(), client, func(reply []byte) bool {
				_ = socket.SetWriteDeadline(time.Now().Add(time.Second))
				sent, err := socket.WriteToUDPAddrPort(reply, source)
				return err == nil && sent == len(reply)
			})
		}
	}()
	go func() {
		defer close(observerDone)
		for {
			select {
			case <-stop:
				return
			case <-observe:
				p.mu.Lock()
				p.stats.PressureIPDNSObservation++
				p.mu.Unlock()
				p.snapshot()
			}
		}
	}()
	return func() {
		signal.Stop(observe)
		close(stop)
		_ = socket.Close()
		<-observerDone
		<-receiverDone
		p.snapshot()
	}, nil
}

func (p *peer) answerIPDNS(packet []byte, source, client netip.Addr, write func([]byte) bool) {
	var query dnsmessage.Message
	valid := source == client && len(packet) >= 17 && len(packet) <= 512 &&
		query.Unpack(packet) == nil && !query.Response && !query.Truncated && query.OpCode == 0 &&
		len(query.Questions) == 1 && len(query.Answers) == 0 && len(query.Authorities) == 0
	var row *ipDNSRow
	if valid {
		question := query.Questions[0]
		if question.Class == dnsmessage.ClassINET &&
			(question.Type == dnsmessage.TypeA || question.Type == dnsmessage.TypeAAAA) {
			name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
			row = p.stats.NodeDNS.Names[name]
		}
	}
	defer p.snapshot()
	if row == nil {
		p.mu.Lock()
		p.stats.NodeDNS.RejectedQueries++
		p.mu.Unlock()
		return
	}
	question := query.Questions[0]
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true},
		Questions: query.Questions,
	}
	p.mu.Lock()
	row.SourceMatches++
	if question.Type == dnsmessage.TypeA {
		row.AQueries++
		reply.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30,
			},
			Body: &dnsmessage.AResource{A: netip.MustParseAddr(row.IPv4).As4()},
		}}
	} else {
		row.AAAAQueries++
	}
	p.mu.Unlock()
	wire, err := reply.Pack()
	if err == nil && write(wire) {
		p.mu.Lock()
		if question.Type == dnsmessage.TypeA {
			row.AAnswers++
		} else {
			row.AAAANoData++
		}
		p.mu.Unlock()
	}
}
