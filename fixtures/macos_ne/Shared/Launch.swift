import Darwin
import Foundation

struct TestFailure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

enum TunnelTest {
    static let label = "Vole macOS NE Benchmark"
    static let ownerKey = "voleBenchmarkOwner"
    static let owner = "macos-ne-benchmark-v1"
    static let launchKey = "launchSpec"
    static let uidKey = "launchUID"
    static let providerPathKey = "ownedProviderBundlePath"
    static let groupIdentifier = "group.net.yuandev.vole"

    static func groupDirectory() throws -> URL {
        guard let directory = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: groupIdentifier
        ) else {
            throw TestFailure("Signed benchmark App could not resolve its shared group")
        }
        return directory.resolvingSymlinksInPath()
    }

    static func benchmarkRoot() throws -> URL {
        try groupDirectory().appendingPathComponent("VoleMacNEBenchmark", isDirectory: true)
    }

    static func requireBenchmarkPath(_ url: URL) throws {
        let root = try benchmarkRoot().path
        guard url.path.hasPrefix(root + "/"),
              url.path == url.resolvingSymlinksInPath().standardizedFileURL.path else {
            throw TestFailure("Path is outside the private benchmark subtree of the group")
        }
    }

    static func validRunID(_ runID: String) -> Bool {
        !runID.isEmpty && runID.utf8.count <= 128 && runID.utf8.allSatisfy { byte in
            (48...57).contains(byte) || (65...90).contains(byte)
                || (97...122).contains(byte) || byte == 45 || byte == 95
        }
    }

    static func dictionary(_ data: Data) throws -> [String: Any] {
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw TestFailure("Expected a JSON object")
        }
        return value
    }

    static func address(_ input: String) -> UInt32? {
        var value = in_addr()
        guard input.withCString({ inet_pton(AF_INET, $0, &value) }) == 1 else {
            return nil
        }
        return UInt32(bigEndian: value.s_addr)
    }

    static func privateAddress(_ input: String) -> Bool {
        guard let value = address(input) else { return false }
        return value >> 24 == 10 || value >> 20 == 0xac1 || value >> 16 == 0xc0a8
    }

    static func benchmarkAddress(_ input: String) -> Bool {
        guard let value = address(input) else { return false }
        return value >> 17 == (0xc6120000 >> 17)
    }

    static func interfaceHasIPv4(_ input: String, interface: String) -> Bool {
        guard let expected = address(input) else { return false }
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return false }
        defer { freeifaddrs(first) }
        var next: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = next {
            let item = entry.pointee
            next = item.ifa_next
            guard let socketAddress = item.ifa_addr, socketAddress.pointee.sa_family == AF_INET,
                  let name = item.ifa_name, String(cString: name) == interface else { continue }
            let actual = UnsafeRawPointer(socketAddress).assumingMemoryBound(to: sockaddr_in.self).pointee
            if UInt32(bigEndian: actual.sin_addr.s_addr) == expected { return true }
        }
        return false
    }
}

struct Hy2HopWitnessLaunch: Codable {
    static let environment = "VOLE_HY2_HOP_OBSERVER"
    static let filename = "hy2-hop-paths.jsonl"
    static let maxRows = 4096
    static let maxRowBytes = 256

    let windowID: String
    let acceptanceWindowID: String

    static func ports(for profileID: String) -> [Int]? {
        switch profileID {
        case "hysteria2-native-hop": return Array(25020..<25036)
        case "hysteria2-native-hop-salamander": return Array(25040..<25056)
        default: return nil
        }
    }

    func scope() throws -> (profileID: String, mode: String, ports: [Int]) {
        let parts = acceptanceWindowID.components(separatedBy: "::")
        guard windowID.range(of: #"^w[0-9a-f]{32}$"#, options: .regularExpression) != nil,
              parts.count == 2, ["js", "mixed"].contains(parts[1]),
              let ports = Self.ports(for: parts[0]) else {
            throw TestFailure("Invalid Hysteria2 hop witness window")
        }
        return (parts[0], parts[1], ports)
    }
}

struct LaunchSpec: Codable {
    let runID: String
    let coreConfigFile: String
    let receiptFile: String
    let includedIPv4: [String]
    let physicalInterface: String
    let fixtureClientIPv4: String
    let fixtureDnsIPv4: String
    let proxyEndpointIPv4: String?
    let proxyEndpointPorts: [Int]?
    let tunnelRemoteIPv4: String?
    let maxSessionSeconds: Int?
    let hy2HopWitness: Hy2HopWitnessLaunch?
    let weakNetwork: Bool?

    var inputDirectory: URL { URL(fileURLWithPath: coreConfigFile).deletingLastPathComponent() }
    var receiptURL: URL { URL(fileURLWithPath: receiptFile) }
    var hy2HopReceiptURL: URL {
        receiptURL.deletingLastPathComponent().appendingPathComponent(Hy2HopWitnessLaunch.filename)
    }
    var remoteIPv4: String { tunnelRemoteIPv4 ?? fixtureClientIPv4 }
    var leaseSeconds: Int { maxSessionSeconds ?? 180 }

    func validate(owner uid: uid_t) throws {
        guard uid != 0,
              TunnelTest.validRunID(runID),
              TunnelTest.benchmarkAddress(fixtureClientIPv4),
              TunnelTest.benchmarkAddress(fixtureDnsIPv4), fixtureClientIPv4 != fixtureDnsIPv4,
              (2...16).contains(includedIPv4.count), Set(includedIPv4).count == includedIPv4.count,
              includedIPv4.contains(fixtureDnsIPv4), !includedIPv4.contains(fixtureClientIPv4),
              includedIPv4.allSatisfy({ $0 == fixtureDnsIPv4 || TunnelTest.privateAddress($0) }),
              physicalInterface.range(of: #"^(en|bridge)[0-9]+$"#, options: .regularExpression) != nil,
              physicalInterface.withCString({ if_nametoindex($0) }) != 0,
              !physicalInterface.hasPrefix("bridge") || includedIPv4.count == 3,
              !includedIPv4.contains(remoteIPv4),
              remoteIPv4 == fixtureClientIPv4 || TunnelTest.privateAddress(remoteIPv4),
              (30...240).contains(leaseSeconds) else {
            throw TestFailure("Invalid owned fixture addresses, physical interface, or session identity")
        }
        if let peer = proxyEndpointIPv4 {
            guard TunnelTest.privateAddress(peer), !includedIPv4.contains(peer),
                  peer != fixtureClientIPv4, includedIPv4.count == 3,
                  tunnelRemoteIPv4 == nil || tunnelRemoteIPv4 == peer,
                  let ports = proxyEndpointPorts,
                  (1...50).contains(ports.count), Set(ports).count == ports.count,
                  ports.allSatisfy({ (1024...65535).contains($0) }) else {
                throw TestFailure("Invalid owned PROXY endpoint or port scope")
            }
        } else if proxyEndpointPorts != nil {
            throw TestFailure("PROXY port scope requires an owned endpoint")
        }
        guard coreConfigFile.hasPrefix("/"), receiptFile.hasPrefix("/"),
              URL(fileURLWithPath: coreConfigFile).lastPathComponent == "core-config.json",
              receiptURL.pathExtension == "json",
              receiptURL.path != coreConfigFile,
              [inputDirectory.path, inputDirectory.deletingLastPathComponent().path]
                  .contains(receiptURL.deletingLastPathComponent().path) else {
            throw TestFailure("Receipt must belong to the prepared window directory")
        }
        try TunnelTest.requireBenchmarkPath(inputDirectory)
        try TunnelTest.requireBenchmarkPath(receiptURL)
        try PrivateFiles.requireDirectory(inputDirectory, owner: uid)
        try PrivateFiles.requireDirectory(receiptURL.deletingLastPathComponent(), owner: uid)
        if let witness = hy2HopWitness {
            let scope = try witness.scope()
            guard proxyEndpointIPv4 != nil, proxyEndpointPorts?.sorted() == scope.ports,
                  receiptURL == inputDirectory.deletingLastPathComponent().appendingPathComponent("receipt.json") else {
                throw TestFailure("Hysteria2 hop witness requires the owned full port range and window root")
            }
            try PrivateFiles.requireDirectory(hy2HopReceiptURL.deletingLastPathComponent(), owner: uid, mode: 0o700)
        }
    }
}

enum PrivateFiles {
    static func requireDirectory(_ url: URL, owner: uid_t, mode: mode_t? = nil) throws {
        var info = stat()
        let resolved = url.resolvingSymlinksInPath().standardizedFileURL
        guard url.path == resolved.path, url.path != "/",
              lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_mode & 0o077 == 0, info.st_uid == owner,
              mode == nil || info.st_mode & 0o777 == mode else {
            throw TestFailure("Expected canonical private window directory owned by benchmark user")
        }
    }

    static func read(_ url: URL, owner: uid_t, limit: Int, mode: mode_t? = nil) throws -> Data {
        guard url.path == url.resolvingSymlinksInPath().standardizedFileURL.path else {
            throw TestFailure("Expected a canonical private input path")
        }
        let fd = Darwin.open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw TestFailure("Could not open private input") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0, info.st_uid == owner,
              mode == nil || info.st_mode & 0o777 == mode,
              info.st_size > 0, info.st_size <= limit,
              let bytes = try handle.read(upToCount: limit + 1),
              bytes.count == info.st_size else {
            throw TestFailure("Invalid private benchmark input")
        }
        return bytes
    }

    static func writeReceipt(_ value: [String: Any], to url: URL, owner: uid_t) throws {
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        try write(data, to: url, owner: owner)
    }

    static func write(_ data: Data, to url: URL, owner: uid_t) throws {
        let parent = url.deletingLastPathComponent()
        try requireDirectory(parent, owner: owner)
        let directory = Darwin.open(parent.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else { throw TestFailure("Could not open private output directory") }
        defer { Darwin.close(directory) }
        var directoryInfo = stat()
        guard fstat(directory, &directoryInfo) == 0,
              directoryInfo.st_mode & 0o077 == 0, directoryInfo.st_uid == owner else {
            throw TestFailure("Private directory ownership changed")
        }
        let scratch = ".vole-ne-write-" + UUID().uuidString
        let fd = openat(directory, scratch, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw TestFailure("Could not create private output") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer {
            try? handle.close()
            unlinkat(directory, scratch, 0)
        }
        if geteuid() != owner, fchown(fd, owner, gid_t.max) != 0 {
            throw TestFailure("Could not give output to its benchmark owner")
        }
        try handle.write(contentsOf: data)
        try handle.synchronize()
        guard renameatx_np(directory, scratch, directory, url.lastPathComponent, UInt32(RENAME_EXCL)) == 0 else {
            throw TestFailure("Private output already exists or could not be published")
        }
    }
}
