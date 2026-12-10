//go:build linux

// Create the benchmark's IPvlan on the Docker Desktop VM's outer eth0.
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"regexp"
	"syscall"
)

func attribute(kind uint16, data []byte) []byte {
	length := len(data) + 4
	raw := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(raw[0:2], uint16(length))
	binary.NativeEndian.PutUint16(raw[2:4], kind)
	copy(raw[4:], data)
	return raw
}

func create(name string) error {
	if !regexp.MustCompile(`^vole[0-9a-f]{10}$`).MatchString(name) {
		return fmt.Errorf("invalid benchmark interface name")
	}
	parent, err := net.InterfaceByName("eth0")
	if err != nil {
		return err
	}
	var index [4]byte
	binary.NativeEndian.PutUint32(index[:], uint32(parent.Index))
	const nested = 1 << 15
	const ipvlanModeL2 = 0
	info := attribute(1, []byte("ipvlan\x00"))        // IFLA_INFO_KIND
	mode := attribute(1, []byte{ipvlanModeL2, 0})     // IFLA_IPVLAN_MODE
	info = append(info, attribute(2|nested, mode)...) // IFLA_INFO_DATA
	request := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg)
	request = append(request, attribute(3, []byte(name+"\x00"))...) // IFLA_IFNAME
	request = append(request, attribute(5, index[:])...)            // IFLA_LINK
	request = append(request, attribute(18|nested, info)...)        // IFLA_LINKINFO
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], syscall.RTM_NEWLINK)
	binary.NativeEndian.PutUint16(request[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL)
	binary.NativeEndian.PutUint32(request[8:12], 1)
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3}); err != nil {
		return err
	}
	if err = syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	response := make([]byte, 8192)
	count, sender, err := syscall.Recvfrom(fd, response, 0)
	if err != nil {
		return err
	}
	if from, ok := sender.(*syscall.SockaddrNetlink); !ok || from.Pid != 0 {
		return fmt.Errorf("unexpected rtnetlink acknowledgment sender")
	}
	messages, err := syscall.ParseNetlinkMessage(response[:count])
	if err != nil {
		return err
	}
	for _, message := range messages {
		if message.Header.Seq == 1 && message.Header.Type == syscall.NLMSG_ERROR && len(message.Data) >= 4 {
			code := int32(binary.NativeEndian.Uint32(message.Data[:4]))
			if code != 0 {
				return syscall.Errno(-code)
			}
			return nil
		}
	}
	return fmt.Errorf("missing rtnetlink acknowledgment")
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected one owned IPvlan interface name")
		os.Exit(2)
	}
	if err := create(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "create benchmark IPvlan L2: %v\n", err)
		os.Exit(1)
	}
}
