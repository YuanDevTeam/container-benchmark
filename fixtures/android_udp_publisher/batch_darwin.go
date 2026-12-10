//go:build darwin && cgo

package main

/*
#include <netinet/in.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>

// Darwin's libSystem vector interface extends msghdr with the datagram length.
struct udp_batch_message { struct msghdr header; size_t length; };
extern ssize_t recvmsg_x(int, struct udp_batch_message *, unsigned int, int);
extern ssize_t sendmsg_x(int, struct udp_batch_message *, unsigned int, int);
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

const replyBatchSize = 16
const udpStorageSize = 65536

func init() {
	batchPeerReplies = publishReadyReplies
	peerIO = "darwin-vector"
}

// Native message headers refer to the same allocation for the life of this
// association. Each slot can hold a whole IPv4 datagram, independent of MTU.
type replyBatch struct {
	headers []C.struct_udp_batch_message
	vectors []C.struct_iovec
	storage []byte
	peer    unsafe.Pointer
	blocks  [4]unsafe.Pointer
}

func (b *replyBatch) allocate(client netip.AddrPort) bool {
	b.blocks = [4]unsafe.Pointer{
		C.calloc(replyBatchSize, C.sizeof_struct_udp_batch_message),
		C.calloc(replyBatchSize, C.sizeof_struct_iovec),
		C.calloc(replyBatchSize, udpStorageSize),
		C.calloc(1, C.sizeof_struct_sockaddr_in),
	}
	for _, block := range b.blocks {
		if block == nil {
			return false
		}
	}
	b.headers = unsafe.Slice((*C.struct_udp_batch_message)(b.blocks[0]), replyBatchSize)
	b.vectors = unsafe.Slice((*C.struct_iovec)(b.blocks[1]), replyBatchSize)
	b.storage = unsafe.Slice((*byte)(b.blocks[2]), replyBatchSize*udpStorageSize)
	b.peer = b.blocks[3]
	addr := (*syscall.RawSockaddrInet4)(b.peer)
	addr.Len = syscall.SizeofSockaddrInet4
	addr.Family = syscall.AF_INET
	addr.Addr = client.Addr().As4()
	binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&addr.Port)), 2), client.Port())
	for i := range b.headers {
		b.headers[i].header.msg_iov = &b.vectors[i]
		b.headers[i].header.msg_iovlen = 1
		b.vectors[i].iov_base = unsafe.Add(b.blocks[2], i*udpStorageSize)
	}
	return true
}

func (b *replyBatch) close() {
	for _, block := range b.blocks {
		C.free(block)
	}
}

func (b *replyBatch) receive(input syscall.RawConn) (int, error) {
	for i := range b.headers {
		msg := &b.headers[i]
		msg.header.msg_name = nil
		msg.header.msg_namelen = 0
		msg.header.msg_flags = 0
		msg.length = 0
		b.vectors[i].iov_len = udpStorageSize
	}
	var n C.ssize_t
	var callErr error
	err := input.Read(func(fd uintptr) bool {
		for {
			n, callErr = C.recvmsg_x(C.int(fd), &b.headers[0], replyBatchSize, 0)
			if n > 0 {
				callErr = nil
				return true
			}
			if n == 0 || errors.Is(callErr, syscall.EAGAIN) {
				return false
			}
			if !errors.Is(callErr, syscall.EINTR) {
				return true
			}
		}
	})
	if err != nil {
		return 0, err
	}
	return int(n), callErr
}

func (b *replyBatch) bytes(first, end int) uint64 {
	var total uint64
	for i := first; i < end; i++ {
		total += uint64(b.vectors[i].iov_len)
	}
	return total
}

func (b *replyBatch) send(output syscall.RawConn, first, end int) (int, error) {
	var n C.ssize_t
	var callErr error
	err := output.Write(func(fd uintptr) bool {
		for {
			n, callErr = C.sendmsg_x(C.int(fd), &b.headers[first], C.uint(end-first), 0)
			if n > 0 {
				callErr = nil
				return true
			}
			if n == 0 || errors.Is(callErr, syscall.EAGAIN) {
				return false
			}
			if !errors.Is(callErr, syscall.EINTR) {
				return true
			}
		}
	})
	if err != nil {
		return 0, err
	}
	return int(n), callErr
}

func publishReadyReplies(ctx context.Context, conn *net.UDPConn, path peerReplyPath) bool {
	input, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	output, err := path.socket.SyscallConn()
	if err != nil {
		return false
	}
	var batch replyBatch
	defer batch.close()
	if !batch.allocate(path.client) {
		return false
	}
	for ctx.Err() == nil {
		n, err := batch.receive(input)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) {
				return false
			}
			path.down.errors.Add(1)
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
				continue
			}
			break
		}
		if !path.allowed(path.client.Addr()) {
			continue
		}
		for i := 0; i < n; i++ {
			msg := &batch.headers[i]
			if msg.length > udpStorageSize || msg.header.msg_flags&syscall.MSG_TRUNC != 0 {
				path.down.errors.Add(1)
				return true
			}
			msg.header.msg_name = batch.peer
			msg.header.msg_namelen = syscall.SizeofSockaddrInet4
			msg.header.msg_flags = 0
			batch.vectors[i].iov_len = msg.length
		}
		path.down.received.Add(uint64(n))
		path.down.bytesIn.Add(batch.bytes(0, n))
		for first := 0; first < n && ctx.Err() == nil && path.allowed(path.client.Addr()); {
			sent, err := batch.send(output, first, n)
			if err == nil {
				path.down.sent.Add(uint64(sent))
				path.down.bytesOut.Add(batch.bytes(first, first+sent))
				first += sent
				continue
			}
			// The failing call consumed no messages. Preserve order and handle
			// single-message errors with the same accounting as the portable path.
			size := int(batch.vectors[first].iov_len)
			begin := first * udpStorageSize
			written, singleErr := path.socket.WriteToUDPAddrPort(batch.storage[begin:begin+size], path.client)
			if singleErr == nil && written == size {
				path.down.sent.Add(1)
				path.down.bytesOut.Add(uint64(written))
			} else if ctx.Err() == nil {
				path.down.errors.Add(1)
				path.faults.add(path.group, singleErr, size)
			}
			first++
		}
	}
	return true
}
