// Owned pressure origins supplement the fixed interoperability origin. These
// targets are supplied by the container coordinator, never by a proxy request.
package main

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func (c config) targetIPs() (map[netip.Addr]bool, error) {
	if len(c.PressureTargets) > 8 {
		return nil, errors.New("pressure-targets")
	}
	if c.PreparedIPv4Network != (c.EgressInterface != "") || c.PreparedIPv4Network &&
		(!c.ConnectIP || len(c.PressureTargets) == 0 || c.ExpectedOuterIPv4 == "" ||
			!regexp.MustCompile(`^vole[0-9a-f]{10}$`).MatchString(c.EgressInterface)) {
		return nil, errors.New("pressure-ip-network")
	}
	if c.PressureIPDNSAnswers != nil || (c.PreparedIPv4Network && c.DNSOrigin != "") {
		if !c.validPressureIPDNS() {
			return nil, errors.New("pressure-ip-dns")
		}
	}
	targets := make(map[netip.Addr]bool)
	host, _, err := net.SplitHostPort(c.Origin)
	if err != nil {
		return nil, errors.New("origin")
	}
	origin, err := netip.ParseAddr(host)
	if err != nil {
		return nil, errors.New("origin")
	}
	if c.PressureTCPPorts != nil {
		if c.ConnectIP || len(c.PressureTargets) == 0 || len(c.PressureTCPPorts) != 3 {
			return nil, errors.New("pressure-tcp-ports")
		}
		ports := make(map[uint16]bool, 3)
		for _, port := range c.PressureTCPPorts {
			if port < 1024 || ports[port] {
				return nil, errors.New("pressure-tcp-ports")
			}
			ports[port] = true
		}
	}
	if c.ExpectedOuterIPv4 != "" {
		outer, outerErr := netip.ParseAddr(c.ExpectedOuterIPv4)
		listener, listenErr := netip.ParseAddrPort(c.Listen)
		if outerErr != nil || listenErr != nil || !outer.Is4() || !outer.IsPrivate() ||
			!listener.Addr().Is4() || !listener.Addr().IsPrivate() || listener.Port() == 0 ||
			(c.ConnectIP && (!c.PreparedIPv4Network || (c.Network != "h3" && c.Network != "h2"))) ||
			(!c.ConnectIP && ((c.Network != "" && c.Network != "h3") || c.PressureTCPPorts == nil)) {
			return nil, errors.New("pressure-outer-ipv4")
		}
	}
	if c.ReferenceOuterIPv4 != "" {
		ref, refErr := netip.ParseAddr(c.ReferenceOuterIPv4)
		if c.ExpectedOuterIPv4 == "" || refErr != nil || !ref.Is4() || !ref.IsPrivate() ||
			c.ReferenceOuterIPv4 == c.ExpectedOuterIPv4 {
			return nil, errors.New("pressure-outer-ipv4")
		}
	}
	if len(c.PressureTargets) == 0 {
		targets[origin] = false
	} else {
		for name, address := range c.PressureTargets {
			ip, err := netip.ParseAddr(address)
			if err != nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Is4() != origin.Is4() ||
				len(name) == 0 || len(name) > 253 || strings.ContainsAny(name, " /\\@?#%\r\n\t") {
				return nil, errors.New("pressure-targets")
			}
			if literal, err := netip.ParseAddr(name); err == nil && literal != ip {
				return nil, errors.New("pressure-targets")
			}
			targets[ip] = true
		}
		if !targets[origin] {
			return nil, errors.New("pressure-origin")
		}
	}
	if c.DNSOrigin != "" {
		host, port, err := net.SplitHostPort(c.DNSOrigin)
		ip, parseErr := netip.ParseAddr(host)
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || portErr != nil || portNumber == 0 || ip.Is4() != origin.Is4() ||
			(len(c.PressureTargets) == 0 && port != "24553") ||
			(len(c.PressureTargets) == 0 && ip != origin) ||
			(len(c.PressureTargets) > 0 && host != c.sourceIP()) {
			return nil, errors.New("dns-origin")
		}
		if c.ExpectedOuterIPv4 != "" && c.PressureTCPPorts != nil {
			listener := netip.MustParseAddrPort(c.Listen)
			if ip != listener.Addr() || portNumber != 24553 || listener.Port() != 24823 {
				return nil, errors.New("pressure-dns-origin")
			}
		}
		if _, exists := targets[ip]; !exists {
			targets[ip] = false
		}
	}
	return targets, nil
}

func (p *peer) targetAddresses() []netip.Addr {
	result := make([]netip.Addr, 0, len(p.ipTargets))
	for ip := range p.ipTargets {
		result = append(result, ip)
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result
}

func (p *peer) allowedPort(ip netip.Addr, port uint16) bool {
	pressure, exists := p.ipTargets[ip]
	if !exists {
		return false
	}
	if len(p.config.PressureTargets) == 0 {
		return port == 24500 || p.config.DNSOrigin == net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	}
	if pressure {
		if p.config.PressureTCPPorts != nil {
			return slices.Contains(p.config.PressureTCPPorts, port)
		}
		return port >= 1024 && port != 24003 // Never proxy workload control.
	}
	return p.config.DNSOrigin == net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func (p *peer) proxyTarget(authority string) (string, bool) {
	if authority == p.config.DNSOrigin && authority != "" {
		return authority, true
	}
	if len(p.config.PressureTargets) == 0 {
		return authority, authority == p.config.Origin
	}
	host, port, err := net.SplitHostPort(authority)
	value, portErr := strconv.ParseUint(port, 10, 16)
	ip, exists := p.config.PressureTargets[host]
	if err != nil || portErr != nil || !exists || !p.allowedPort(netip.MustParseAddr(ip), uint16(value)) {
		return "", false
	}
	return net.JoinHostPort(ip, port), true
}
