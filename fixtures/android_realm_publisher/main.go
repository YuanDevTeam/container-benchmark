// Relay the two UDP endpoints of one owned Android Realm peer. A client's
// STUN and QUIC packets must reach the guest from the same physical socket.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
)

type grant struct {
	Operation string `json:"operation"`
	Address   string `json:"address"`
	Owner     string `json:"owner"`
}
type counts struct {
	Up   atomic.Uint64
	Down atomic.Uint64
}
type lease struct {
	socket *net.UDPConn
	done   chan struct{}
}
type relay struct {
	mu        sync.Mutex
	front     [2]*net.UDPConn
	guest     [2]netip.AddrPort
	leases    map[netip.AddrPort]lease
	phone     netip.Addr
	reference netip.Addr
	closed    bool
	wg        sync.WaitGroup
	traffic   [2]counts
	rejected  atomic.Uint64
	faults    atomic.Uint64
	peak      int
}

func (r *relay) allowed(ip netip.Addr) bool {
	return ip == r.phone || (r.reference.IsValid() && ip == r.reference)
}

func (r *relay) acquire(client netip.AddrPort) (*net.UDPConn, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.allowed(client.Addr()) {
		return nil, false
	}
	if existing, ok := r.leases[client]; ok {
		return existing.socket, true
	}
	if len(r.leases) >= 64 {
		return nil, false
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		r.faults.Add(1)
		return nil, false
	}
	_ = conn.SetReadBuffer(2 << 20)
	_ = conn.SetWriteBuffer(2 << 20)
	existing := lease{socket: conn, done: make(chan struct{})}
	r.leases[client] = existing
	if len(r.leases) > r.peak {
		r.peak = len(r.leases)
	}
	r.wg.Add(1)
	go func() {
		defer close(existing.done)
		r.replies(client, conn)
	}()
	return conn, true
}

func (r *relay) requests(i int) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, client, err := r.front[i].ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				r.faults.Add(1)
			}
			return
		}
		back, ok := r.acquire(client)
		if !ok {
			r.rejected.Add(1)
			continue
		}
		if _, err = back.WriteToUDPAddrPort(buf[:n], r.guest[i]); err == nil {
			r.traffic[i].Up.Add(1)
		} else if !errors.Is(err, net.ErrClosed) {
			r.faults.Add(1)
		}
	}
}

func (r *relay) replies(client netip.AddrPort, conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				r.faults.Add(1)
			}
			return
		}
		i := 0
		if peer != r.guest[0] {
			if peer != r.guest[1] {
				r.rejected.Add(1)
				continue
			}
			i = 1
		}
		// The exact guest source port determines which front sends the reply.
		// An unsolicited business punch is valid on a STUN-created lease.
		if _, err = r.front[i].WriteToUDPAddrPort(buf[:n], client); err == nil {
			r.traffic[i].Down.Add(1)
		} else if !errors.Is(err, net.ErrClosed) {
			r.faults.Add(1)
		}
	}
}

func (r *relay) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.wg.Wait()
		return
	}
	r.closed = true
	for _, conn := range r.front {
		if conn != nil {
			conn.Close()
		}
	}
	for client, existing := range r.leases {
		existing.socket.Close()
		delete(r.leases, client)
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *relay) grant(g grant, owner string, front netip.Addr) bool {
	ip, err := netip.ParseAddr(g.Address)
	if g.Owner != owner || err != nil || !ip.Is4() || !ip.IsPrivate() || ip == front || ip == r.phone || ip == r.guest[0].Addr() {
		return false
	}
	r.mu.Lock()
	var joining []chan struct{}
	switch {
	case g.Operation == "admit" && !r.reference.IsValid():
		r.reference = ip
	case g.Operation == "revoke" && r.reference == ip:
		r.reference = netip.Addr{}
		for client, existing := range r.leases {
			if client.Addr() == ip {
				existing.socket.Close()
				joining = append(joining, existing.done)
				delete(r.leases, client)
			}
		}
	default:
		r.mu.Unlock()
		return false
	}
	r.mu.Unlock()
	for _, done := range joining {
		<-done
	}
	return true
}

func run() error {
	if len(os.Args) != 8 {
		return errors.New("expected wired IP, private guest, business and STUN ports, phone, owner, window")
	}
	var addresses [3]netip.Addr
	for i, value := range []string{os.Args[1], os.Args[2], os.Args[5]} {
		ip, err := netip.ParseAddr(value)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return errors.New("expected private IPv4 address")
		}
		addresses[i] = ip
	}
	lan, guest, phone := addresses[0], addresses[1], addresses[2]
	if lan == guest || phone == guest || lan == phone {
		return errors.New("expected three distinct addresses")
	}
	business, businessErr := strconv.ParseUint(os.Args[3], 10, 16)
	stun, stunErr := strconv.ParseUint(os.Args[4], 10, 16)
	if businessErr != nil || stunErr != nil || business < 1024 || stun < 1024 || business == stun {
		return errors.New("expected two distinct owned UDP ports")
	}
	owner, window := os.Args[6], os.Args[7]
	if !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(owner) ||
		!regexp.MustCompile("^[a-zA-Z0-9_.-]{1,200}$").MatchString(window) {
		return errors.New("invalid owner or window")
	}
	r := relay{leases: make(map[netip.AddrPort]lease), phone: phone}
	defer r.close()
	front := make([]string, 2)
	back := make([]string, 2)
	for i, p := range []uint16{uint16(business), uint16(stun)} {
		endpoint := netip.AddrPortFrom(lan, p)
		r.guest[i] = netip.AddrPortFrom(guest, p)
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(endpoint))
		if err != nil {
			return err
		}
		r.front[i] = conn
		_ = conn.SetReadBuffer(2 << 20)
		_ = conn.SetWriteBuffer(2 << 20)
		front[i] = conn.LocalAddr().String()
		back[i] = r.guest[i].String()
	}
	for i := range r.front {
		r.wg.Add(1)
		go r.requests(i)
	}
	record := map[string]any{"run": owner, "window": window, "role": "realm", "allowed": phone.String(), "pid": os.Getpid(), "front": front, "backend": back, "ready": true}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(record); err != nil {
		return err
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 512), 4096)
	for input.Scan() {
		var g grant
		if json.Unmarshal(input.Bytes(), &g) != nil || !r.grant(g, owner, lan) {
			return errors.New("invalid scoped reference grant")
		}
		if err := enc.Encode(g); err != nil {
			return err
		}
	}
	if err := input.Err(); err != nil {
		return err
	}
	r.close()
	record["closed"] = true
	record["peakMappings"] = r.peak
	record["rejected"] = r.rejected.Load()
	record["ioErrors"] = r.faults.Load()
	for i, kind := range []string{"business", "stun"} {
		record[kind] = map[string]uint64{"up": r.traffic[i].Up.Load(), "down": r.traffic[i].Down.Load()}
	}
	return enc.Encode(record)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
