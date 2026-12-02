import Darwin
import Foundation

enum StagedWindow {
    private static let datLimit = 64 * 1024 * 1024
    private static let envelopeLimit = 180 * 1024 * 1024
    private static let launchName = "launch.json"
    private static let receiptName = "receipt.json"
    private static let markerName = ".vole-ne-stage.json"

    static func stage(_ input: FileHandle) throws -> [String: String] {
        var envelope = try TunnelTest.dictionary(readBounded(input))
        guard let runID = envelope.removeValue(forKey: "runID") as? String,
              TunnelTest.validRunID(runID),
              var core = envelope.removeValue(forKey: "coreConfig") as? [String: Any],
              let includedIPv4 = envelope.removeValue(forKey: "includedIPv4") as? [String],
              let physicalInterface = envelope.removeValue(forKey: "physicalInterface") as? String,
              let fixtureClientIPv4 = envelope.removeValue(forKey: "fixtureClientIPv4") as? String,
              let fixtureDnsIPv4 = envelope.removeValue(forKey: "fixtureDnsIPv4") as? String else {
            throw TestFailure("Invalid owned staging envelope")
        }
        let geoIP = try decodeDAT(envelope.removeValue(forKey: "geoIPBase64"))
        let geoSite = try decodeDAT(envelope.removeValue(forKey: "geoSiteBase64"))
        let proxy = envelope.removeValue(forKey: "proxyEndpointIPv4")
        let proxyPorts = envelope.removeValue(forKey: "proxyEndpointPorts")
        let remote = envelope.removeValue(forKey: "tunnelRemoteIPv4")
        let lease = envelope.removeValue(forKey: "maxSessionSeconds")
        let weakNetwork = envelope.removeValue(forKey: "weakNetwork")
        let witness: Hy2HopWitnessLaunch?
        if let raw = envelope.removeValue(forKey: "hy2HopWitness") {
            guard let value = raw as? [String: String], Set(value.keys) == ["windowID", "acceptanceWindowID"],
                  let window = value["windowID"], let acceptance = value["acceptanceWindowID"] else {
                throw TestFailure("Invalid Hysteria2 hop witness staging envelope")
            }
            witness = Hy2HopWitnessLaunch(windowID: window, acceptanceWindowID: acceptance)
        } else {
            witness = nil
        }
        guard envelope.isEmpty, proxy == nil || proxy is String,
              proxyPorts == nil || proxyPorts is [Int],
              remote == nil || remote is String, lease == nil || lease is Int,
              weakNetwork == nil || weakNetwork is Bool else {
            throw TestFailure("Unsupported fields in owned staging envelope")
        }

        let uid = getuid()
        let root = try TunnelTest.benchmarkRoot()
        guard mkdir(root.path, 0o700) == 0 || errno == EEXIST else {
            throw TestFailure("Could not create the private benchmark subtree")
        }
        try PrivateFiles.requireDirectory(root, owner: uid)
        let window = root.appendingPathComponent(runID + "-" + UUID().uuidString.lowercased(), isDirectory: true)
        try createDirectory(window, owner: uid)
        var ready = false
        defer {
            if !ready { try? FileManager.default.removeItem(at: window) }
        }
        let inputs = window.appendingPathComponent("inputs", isDirectory: true)
        let geodata = inputs.appendingPathComponent("geodata", isDirectory: true)
        let launchFile = window.appendingPathComponent(launchName)
        let receiptFile = window.appendingPathComponent(receiptName)
        try createDirectory(inputs, owner: uid)
        try createDirectory(geodata, owner: uid)

        let coreFile = inputs.appendingPathComponent("core-config.json")
        let launch = LaunchSpec(
            runID: runID, coreConfigFile: coreFile.path, receiptFile: receiptFile.path,
            includedIPv4: includedIPv4, physicalInterface: physicalInterface,
            fixtureClientIPv4: fixtureClientIPv4, fixtureDnsIPv4: fixtureDnsIPv4,
            proxyEndpointIPv4: proxy as? String, proxyEndpointPorts: proxyPorts as? [Int],
            tunnelRemoteIPv4: remote as? String, maxSessionSeconds: lease as? Int,
            hy2HopWitness: witness, weakNetwork: weakNetwork as? Bool
        )
        try launch.validate(owner: uid)
        core["dataDir"] = inputs.path
        let coreData = try JSONSerialization.data(withJSONObject: core, options: [.sortedKeys])
        guard coreData.count <= 4 * 1024 * 1024 else { throw TestFailure("Core staging input exceeds its bound") }
        try PrivateFiles.write(geoIP, to: geodata.appendingPathComponent("geoip.dat"), owner: uid)
        try PrivateFiles.write(geoSite, to: geodata.appendingPathComponent("geosite.dat"), owner: uid)
        try PrivateFiles.write(coreData, to: coreFile, owner: uid)
        try PrivateFiles.write(JSONEncoder().encode(launch), to: launchFile, owner: uid)
        try PrivateFiles.writeReceipt(
            ["owner": TunnelTest.owner, "runID": runID, "windowName": window.lastPathComponent],
            to: window.appendingPathComponent(markerName),
            owner: uid
        )
        ready = true
        return ["launchFile": launchFile.path, "receiptFile": receiptFile.path, "windowPath": window.path]
    }

    static func checkedWindow(_ launchFile: URL) throws -> URL {
        let uid = getuid()
        let root = try TunnelTest.benchmarkRoot()
        let window = launchFile.deletingLastPathComponent()
        guard window.deletingLastPathComponent().path == root.path,
              launchFile.lastPathComponent == launchName else {
            throw TestFailure("Discard requires the exact staged launch file")
        }
        try TunnelTest.requireBenchmarkPath(launchFile)
        try PrivateFiles.requireDirectory(root, owner: uid)
        try PrivateFiles.requireDirectory(window, owner: uid)
        let launch = try JSONDecoder().decode(
            LaunchSpec.self, from: PrivateFiles.read(launchFile, owner: uid, limit: 65536)
        )
        let name = window.lastPathComponent
        let prefix = launch.runID + "-"
        guard TunnelTest.validRunID(launch.runID),
              name.hasPrefix(prefix),
              let uuid = UUID(uuidString: String(name.dropFirst(prefix.count))),
              name == prefix + uuid.uuidString.lowercased(),
              launch.coreConfigFile == window.appendingPathComponent("inputs/core-config.json").path,
              launch.receiptFile == window.appendingPathComponent(receiptName).path else {
            throw TestFailure("Discard window does not match its staged paths")
        }
        let marker = try TunnelTest.dictionary(PrivateFiles.read(
            window.appendingPathComponent(markerName), owner: uid, limit: 4096
        ))
        guard marker["owner"] as? String == TunnelTest.owner,
              marker["runID"] as? String == launch.runID,
              marker["windowName"] as? String == name else {
            throw TestFailure("Missing owned staging marker")
        }
        return window
    }

    private static func createDirectory(_ directory: URL, owner: uid_t) throws {
        guard mkdir(directory.path, 0o700) == 0 else { throw TestFailure("Could not create an owned window directory") }
        try PrivateFiles.requireDirectory(directory, owner: owner)
    }

    private static func decodeDAT(_ value: Any?) throws -> Data {
        guard let base64 = value as? String, base64.utf8.count <= 4 * ((datLimit + 2) / 3),
              let bytes = Data(base64Encoded: base64), !bytes.isEmpty, bytes.count <= datLimit else {
            throw TestFailure("Invalid bounded GeoData staging payload")
        }
        return bytes
    }

    private static func readBounded(_ input: FileHandle) throws -> Data {
        var data = Data()
        while let bytes = try input.read(upToCount: min(1024 * 1024, envelopeLimit + 1 - data.count)),
              !bytes.isEmpty {
            data.append(bytes)
            guard data.count <= envelopeLimit else { throw TestFailure("Staging JSON exceeds its bound") }
        }
        return data
    }
}
