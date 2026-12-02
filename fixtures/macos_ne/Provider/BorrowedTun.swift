import Darwin
import Foundation

struct TunCounters {
    let ingressPackets: UInt64
    let egressPackets: UInt64
    let ingressBytes: UInt64
    let egressBytes: UInt64
    let mtu: Int
}

struct BorrowedTun {
    let fd: Int32
    let name: String
    let originalFlags: Int32
    let control: sockaddr_ctl

    private static func addresses<T>(_ body: (UnsafeMutablePointer<ifaddrs>?) throws -> T) throws -> T {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { throw TestFailure("Cannot inspect tunnel interfaces") }
        defer { freeifaddrs(first) }
        return try body(first)
    }

    private static func interfaceName(ipv4: String) throws -> String {
        try addresses { first in
            var pointer = first
            var names: Set<String> = []
            while let row = pointer {
                let item = row.pointee
                pointer = item.ifa_next
                guard let address = item.ifa_addr, address.pointee.sa_family == AF_INET,
                      let rawName = item.ifa_name else { continue }
                let host = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self)
                if UInt32(bigEndian: host.pointee.sin_addr.s_addr) == TunnelTest.address(ipv4) {
                    names.insert(String(cString: rawName))
                }
            }
            guard names.count == 1, let name = names.first,
                  name.range(of: #"^utun[0-9]+$"#, options: .regularExpression) != nil else {
                throw TestFailure("Expected exactly one configured utun address")
            }
            return name
        }
    }

    private static func peer(_ fd: Int32) -> sockaddr_ctl? {
        var address = sockaddr_ctl()
        var length = socklen_t(MemoryLayout<sockaddr_ctl>.size)
        let result = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getpeername(fd, $0, &length)
            }
        }
        guard result == 0, length == MemoryLayout<sockaddr_ctl>.size,
              address.sc_family == AF_SYSTEM, address.ss_sysaddr == AF_SYS_CONTROL else { return nil }
        return address
    }

    private static func socketName(_ fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var size = socklen_t(buffer.count)
        // Darwin utun control name socket option from net/if_utun.h.
        guard getsockopt(fd, SYSPROTO_CONTROL, 2, &buffer, &size) == 0,
              buffer.contains(0) else { return nil }
        return buffer.withUnsafeBufferPointer {
            $0.baseAddress.map { String(cString: $0) }
        }
    }

    private func verify() throws {
        guard let actual = Self.peer(fd), actual.sc_id == control.sc_id,
              actual.sc_unit == control.sc_unit, Self.socketName(fd) == name else {
            throw TestFailure("Borrowed utun identity changed")
        }
    }

    static func find(ipv4: String, mtu: Int) throws -> BorrowedTun {
        let name = try interfaceName(ipv4: ipv4)
        var query = ctl_info()
        withUnsafeMutableBytes(of: &query.ctl_name) { bytes in
            let source = Array("com.apple.net.utun_control".utf8)
            bytes.copyBytes(from: source)
        }
        // Search only descriptors owned by this test provider. The configured
        // IPv4 narrows the match to its new NE interface, without private KVC.
        // CTLIOCGINFO is Darwin's _IOWR('N', 3, struct ctl_info).
        let ctlIOCGInfo = UInt(0xc0000000 | (MemoryLayout<ctl_info>.size << 16) | 0x4e03)
        let openLimit = Int(sysconf(_SC_OPEN_MAX))
        let limit = min(4096, max(256, openLimit))
        var found: BorrowedTun?
        for value in 1..<limit {
            let fd = Int32(value)
            guard let address = peer(fd), socketName(fd) == name,
                  withUnsafeMutablePointer(to: &query, { ioctl(fd, ctlIOCGInfo, $0) }) == 0,
                  address.sc_id == query.ctl_id else { continue }
            var kind: Int32 = 0
            var size = socklen_t(MemoryLayout<Int32>.size)
            guard found == nil,
                  getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &size) == 0,
                  kind == SOCK_DGRAM, size == MemoryLayout<Int32>.size else {
                throw TestFailure("Ambiguous or invalid utun descriptor")
            }
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0 else { throw TestFailure("Cannot inspect utun descriptor flags") }
            found = BorrowedTun(fd: fd, name: name, originalFlags: flags, control: address)
        }
        guard let found, try found.counters().mtu == mtu else {
            throw TestFailure("No matching real utun descriptor with requested MTU")
        }
        if found.originalFlags & O_NONBLOCK == 0,
           fcntl(found.fd, F_SETFL, found.originalFlags | O_NONBLOCK) != 0 {
            throw TestFailure("Could not set nonblocking on owned utun")
        }
        return found
    }

    func counters() throws -> TunCounters {
        try verify()
        return try Self.addresses { first in
            var pointer = first
            while let row = pointer {
                let item = row.pointee
                pointer = item.ifa_next
                guard let address = item.ifa_addr, address.pointee.sa_family == AF_LINK,
                      let rawName = item.ifa_name, String(cString: rawName) == name,
                      let rawData = item.ifa_data else { continue }
                let data = rawData.assumingMemoryBound(to: if_data.self).pointee
                // Host TX enters the Core, and the Core's writes are host RX.
                return TunCounters(ingressPackets: UInt64(data.ifi_opackets),
                                   egressPackets: UInt64(data.ifi_ipackets),
                                   ingressBytes: UInt64(data.ifi_obytes),
                                   egressBytes: UInt64(data.ifi_ibytes), mtu: Int(data.ifi_mtu))
            }
            throw TestFailure("Missing actual utun interface counters")
        }
    }

    func restoreFlags() throws {
        try verify()
        if originalFlags & O_NONBLOCK == 0, fcntl(fd, F_SETFL, originalFlags) != 0 {
            throw TestFailure("Could not restore the NE-owned utun flags")
        }
    }
}
