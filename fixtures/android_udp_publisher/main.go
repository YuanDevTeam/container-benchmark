// Forward datagrams on one private lab endpoint to one owned container peer.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const bufferBytes = 4 << 20
const maxClients = 256

type count struct {
	received atomic.Uint64
	sent     atomic.Uint64
	bytesIn  atomic.Uint64
	bytesOut atomic.Uint64
	errors   atomic.Uint64
}

func (v *count) summary() map[string]uint64 {
	return map[string]uint64{"received": v.received.Load(), "sent": v.sent.Load(), "bytesIn": v.bytesIn.Load(), "bytesOut": v.bytesOut.Load(), "errors": v.errors.Load()}
}

type buffers struct {
	Read  int
	Write int
}

func setBuffers(c *net.UDPConn) (buffers, error) {
	var b buffers
	if err := c.SetReadBuffer(bufferBytes); err != nil {
		return b, err
	}
	if err := c.SetWriteBuffer(bufferBytes); err != nil {
		return b, err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return b, err
	}
	var se error
	err = raw.Control(func(fd uintptr) {
		b.Read, se = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if se == nil {
			b.Write, se = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
		}
	})
	if err != nil {
		return b, err
	}
	return b, se
}

func endpoint(s string) (netip.AddrPort, error) {
	ep, err := netip.ParseAddrPort(s)
	if err != nil || !ep.Addr().Is4() || !(ep.Addr().IsPrivate() || ep.Addr().IsLoopback()) || ep.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("expected an explicit private IPv4 endpoint")
	}
	return ep, nil
}
func privateIP(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || !(ip.IsPrivate() || ip.IsLoopback()) {
		return netip.Addr{}, fmt.Errorf("expected a private IPv4 client")
	}
	return ip, nil
}

type admission struct {
	Operation string `json:"operation"`
	Address   string `json:"address"`
	Owner     string `json:"owner"`
}

// Only the parent has the control pipe. Admit one known reference guest while
// it owns its address, then revoke it before that guest releases the address.
func control(ctx context.Context, stop context.CancelFunc, owner string, phone netip.Addr, reference *atomic.Pointer[netip.Addr], encoder *json.Encoder) {
	defer stop()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 512), 1024)
	for scanner.Scan() {
		var c admission
		if err := json.Unmarshal(scanner.Bytes(), &c); err != nil || c.Owner != owner || ctx.Err() != nil {
			return
		}
		ip, err := privateIP(c.Address)
		if err != nil || ip == phone {
			return
		}
		switch c.Operation {
		case "admit":
			if !reference.CompareAndSwap(nil, &ip) {
				return
			}
		case "revoke":
			old := reference.Load()
			if old == nil || *old != ip || !reference.CompareAndSwap(old, nil) {
				return
			}
		default:
			return
		}
		if err := encoder.Encode(c); err != nil {
			return
		}
	}
}

// A raw DNS client may open a fresh source port for every query. Multiple
// IDs can share one connected socket; the same ID for different ports gets
// separate sockets. Keep bindings until close so late or duplicate replies
// still reach the original client without changing the DNS message.
type backend struct {
	conn  *net.UDPConn
	fixed netip.AddrPort
	mu    sync.RWMutex
	ids   map[uint16]netip.AddrPort
}

func (b *backend) lookup(id uint16) (netip.AddrPort, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	addr, ok := b.ids[id]
	return addr, ok
}
func (b *backend) destination(packet []byte) (netip.AddrPort, bool) {
	if b.fixed.IsValid() {
		return b.fixed, true
	}
	if len(packet) < 2 {
		return netip.AddrPort{}, false
	}
	return b.lookup(binary.BigEndian.Uint16(packet))
}
func dnsBackend(slots []*backend, id uint16, source netip.AddrPort) *backend {
	var free *backend
	for _, b := range slots {
		bound, ok := b.lookup(id)
		if ok && bound == source {
			return b
		}
		if !ok && free == nil {
			free = b
		}
	}
	return free
}

type faultRange struct {
	Count              uint64
	MinBytes, MaxBytes int
}
type sendFaults struct {
	mu   sync.Mutex
	Rows map[string]map[string]faultRange
}

// A platform may drain multiple ready datagrams from a connected peer socket.
// DNS keeps its per-message transaction lookup on the ordinary path.
type peerReplyPath struct {
	socket  *net.UDPConn
	client  netip.AddrPort
	allowed func(netip.Addr) bool
	down    *count
	faults  *sendFaults
	group   string
}

var batchPeerReplies func(context.Context, *net.UDPConn, peerReplyPath) bool
var peerIO = "single-datagram"

func (f *sendFaults) add(group string, err error, bytes int) {
	why := "short write"
	var code syscall.Errno
	if errors.As(err, &code) {
		why = code.Error()
	} else if err != nil {
		why = err.Error()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Rows[group] == nil {
		f.Rows[group] = make(map[string]faultRange)
	}
	one := f.Rows[group][why]
	if one.Count == 0 || bytes < one.MinBytes {
		one.MinBytes = bytes
	}
	if bytes > one.MaxBytes {
		one.MaxBytes = bytes
	}
	one.Count++
	f.Rows[group][why] = one
}

func run() error {
	if len(os.Args) != 6 && len(os.Args) != 7 {
		return fmt.Errorf("need frontend, backend, handset IPv4, owner token and window")
	}
	role := "peer"
	if len(os.Args) == 7 {
		role = os.Args[6]
	}
	if role != "peer" && role != "dns" {
		return fmt.Errorf("expected a peer or DNS listener")
	}
	front, err := endpoint(os.Args[1])
	if err != nil {
		return err
	}
	back, err := endpoint(os.Args[2])
	if err != nil {
		return err
	}
	if front == back {
		return fmt.Errorf("frontend and backend match")
	}
	phone, err := privateIP(os.Args[3])
	if err != nil {
		return err
	}
	var reference atomic.Pointer[netip.Addr]
	allowed := func(source netip.Addr) bool {
		if source == phone {
			return true
		}
		raw := reference.Load()
		return raw != nil && *raw == source
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(front))
	if err != nil {
		return err
	}
	defer sock.Close()
	frontBuf, err := setBuffers(sock)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() { <-ctx.Done(); sock.Close() }()
	encoder := json.NewEncoder(os.Stdout)
	if err = encoder.Encode(map[string]any{"ready": true, "pid": os.Getpid(), "run": os.Args[4], "window": os.Args[5],
		"front": front.String(), "backend": back.String(), "allowed": os.Args[3], "role": role, "peerIO": peerIO, "buffers": frontBuf}); err != nil {
		return err
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		control(ctx, stop, os.Args[4], phone, &reference, encoder)
	}()
	fixed := make(map[netip.AddrPort]*backend)
	var sockets []*backend
	var wg sync.WaitGroup
	var up, down count
	var rejected, over, shortDNS, mappings uint64
	var unknownDNS atomic.Uint64
	var backendBuf buffers
	faults := sendFaults{Rows: make(map[string]map[string]faultRange)}
	group := func(ip netip.Addr) string {
		if ip == phone {
			return "handset"
		}
		return "reference"
	}
	openBackend := func(source netip.AddrPort) (*backend, error) {
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(back))
		if err != nil {
			return nil, err
		}
		backendBuf, err = setBuffers(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		b := &backend{conn: conn, fixed: source}
		if role == "dns" {
			b.fixed = netip.AddrPort{}
			b.ids = make(map[uint16]netip.AddrPort)
		}
		sockets = append(sockets, b)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if role == "peer" && batchPeerReplies != nil {
				path := peerReplyPath{socket: sock, client: source, allowed: allowed, down: &down,
					faults: &faults, group: group(source.Addr()) + "Down"}
				if batchPeerReplies(ctx, conn, path) {
					return
				}
			}
			data := make([]byte, 65536)
			for {
				n, err := conn.Read(data)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					down.errors.Add(1)
					// Connected UDP can report a previous ICMP error on read.
					// A transient datagram failure does not close the socket.
					var se syscall.Errno
					if errors.As(err, &se) && (se == syscall.ECONNREFUSED || se == syscall.EHOSTUNREACH || se == syscall.ENETUNREACH) {
						continue
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					return
				}
				client, ok := b.destination(data[:n])
				if !ok {
					unknownDNS.Add(1)
					continue
				}
				if !allowed(client.Addr()) {
					continue
				}
				down.received.Add(1)
				down.bytesIn.Add(uint64(n))
				sent, err := sock.WriteToUDPAddrPort(data[:n], client)
				if err != nil || sent != n {
					if ctx.Err() != nil {
						return
					}
					down.errors.Add(1)
					faults.add(group(client.Addr())+"Down", err, n)
					continue
				}
				down.sent.Add(1)
				down.bytesOut.Add(uint64(sent))
			}
		}()
		return b, nil
	}
	buf := make([]byte, 65536)
	var frontErr error
	for {
		n, source, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() == nil {
				frontErr = err
				stop()
			}
			break
		}
		if !allowed(source.Addr()) {
			rejected++
			continue
		}
		up.received.Add(1)
		up.bytesIn.Add(uint64(n))
		var b *backend
		var id uint16
		if role == "dns" {
			if n < 2 {
				shortDNS++
				continue
			}
			id = binary.BigEndian.Uint16(buf[:n])
			b = dnsBackend(sockets, id, source)
		} else {
			b = fixed[source]
		}
		if b == nil {
			if len(sockets) >= maxClients {
				over++
				continue
			}
			b, err = openBackend(source)
			if err != nil {
				up.errors.Add(1)
				faults.add(group(source.Addr())+"UpOpen", err, n)
				continue
			}
			if role == "peer" {
				fixed[source] = b
			}
		}
		if role == "dns" {
			b.mu.Lock()
			if _, exists := b.ids[id]; !exists {
				b.ids[id] = source
				mappings++
			}
			b.mu.Unlock()
		}
		dst := b.conn
		// Keep the owner cancellable if the host send queue is completely full.
		if err = dst.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			up.errors.Add(1)
			continue
		}
		sent, err := dst.Write(buf[:n])
		if err != nil || sent != n {
			up.errors.Add(1)
			faults.add(group(source.Addr())+"Up", err, n)
			continue
		}
		up.sent.Add(1)
		up.bytesOut.Add(uint64(sent))
	}
	for _, b := range sockets {
		b.conn.Close()
	}
	wg.Wait()
	os.Stdin.Close()
	<-controlDone
	if frontErr != nil {
		return frontErr
	}
	return encoder.Encode(map[string]any{"closed": true, "pid": os.Getpid(), "run": os.Args[4], "window": os.Args[5],
		"front": front.String(), "backend": back.String(), "clients": len(fixed), "backendSockets": len(sockets), "dnsBindings": mappings, "role": role, "shortDNS": shortDNS, "unknownDNS": unknownDNS.Load(), "writeFaults": faults.Rows, "backendBuffers": backendBuf,
		"up": up.summary(), "down": down.summary(), "rejected": rejected, "capacityDrops": over})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
