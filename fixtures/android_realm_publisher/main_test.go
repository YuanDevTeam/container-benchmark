package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// Exercise an unsolicited punch on the mapping established by a STUN datagram.
func TestSTUNAndBusinessReachThePeerFromOneSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	send := func(c *net.UDPConn, target netip.AddrPort, message string) {
		t.Helper()
		if _, err := c.WriteToUDPAddrPort([]byte(message), target); err != nil {
			t.Fatal(err)
		}
	}
	receive := func(c *net.UDPConn, message string) netip.AddrPort {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [64]byte
		n, src, err := c.ReadFromUDPAddrPort(buf[:])
		if err != nil || string(buf[:n]) != message {
			t.Fatalf("received %q from %v, error %v", buf[:n], src, err)
		}
		return src
	}
	phone, business, stun := listen(), listen(), listen()
	address := func(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }
	r := relay{leases: make(map[netip.AddrPort]lease), phone: address(phone).Addr(),
		front: [2]*net.UDPConn{listen(), listen()}, guest: [2]netip.AddrPort{address(business), address(stun)}}
	for i := range r.front {
		r.wg.Add(1)
		go r.requests(i)
	}
	t.Cleanup(r.close)
	send(phone, address(r.front[1]), "stun request")
	mapped := receive(stun, "stun request")
	send(business, mapped, "punch")
	if got := receive(phone, "punch"); got != address(r.front[0]) {
		t.Fatalf("business punch from %s", got)
	}
	send(stun, mapped, "stun answer")
	if got := receive(phone, "stun answer"); got != address(r.front[1]) {
		t.Fatalf("STUN answer from %s", got)
	}
	send(phone, address(r.front[0]), "quic")
	if got := receive(business, "quic"); got != mapped {
		t.Fatalf("STUN mapping %s changed to %s for business", mapped, got)
	}
}
