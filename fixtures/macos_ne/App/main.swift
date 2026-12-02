import Darwin
import Foundation
import NetworkExtension

private var extensionID: String {
    Bundle.main.object(forInfoDictionaryKey: "BenchmarkExtensionID") as? String ?? ""
}

private enum Controller {
    @MainActor
    static func findOwnedManager() async throws -> NETunnelProviderManager? {
        guard !extensionID.isEmpty else { throw TestFailure("Missing test extension identity") }
        let candidates = try await NETunnelProviderManager.loadAllFromPreferences().filter { manager in
            guard let profile = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                return false
            }
            return profile.providerBundleIdentifier == extensionID
                && profile.providerConfiguration?[TunnelTest.ownerKey] as? String == TunnelTest.owner
        }
        guard candidates.count <= 1 else { throw TestFailure("Duplicate test extension profiles") }
        guard let manager = candidates.first else { return nil }
        let profile = manager.protocolConfiguration as? NETunnelProviderProtocol
        guard manager.localizedDescription == TunnelTest.label,
              profile?.providerConfiguration?[TunnelTest.ownerKey] as? String == TunnelTest.owner,
              profile?.providerConfiguration?[TunnelTest.uidKey] as? UInt32 == getuid() else {
            throw TestFailure("VPN configuration does not match this benchmark owner")
        }
        return manager
    }

    @MainActor
    static func ownedManager(create: Bool = false) async throws -> NETunnelProviderManager {
        if let manager = try await findOwnedManager() { return manager }
        if create { return NETunnelProviderManager() }
        throw TestFailure("Owned benchmark VPN configuration is absent")
    }

    static func savedLaunch(_ manager: NETunnelProviderManager) throws -> LaunchSpec {
        guard let profile = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let data = profile.providerConfiguration?[TunnelTest.launchKey] as? Data else {
            throw TestFailure("Missing exact saved benchmark launch")
        }
        let launch = try JSONDecoder().decode(LaunchSpec.self, from: data)
        try launch.validate(owner: getuid())
        return launch
    }

    @MainActor
    static func start(_ path: String) async throws -> [String: Any] {
        let launchURL = URL(fileURLWithPath: path)
        try TunnelTest.requireBenchmarkPath(launchURL)
        let launch = try JSONDecoder().decode(
            LaunchSpec.self, from: PrivateFiles.read(launchURL, owner: getuid(), limit: 65536)
        )
        try launch.validate(owner: getuid())
        if launch.hy2HopWitness != nil {
            _ = try StagedWindow.checkedWindow(launchURL)
        }
        guard !FileManager.default.fileExists(atPath: launch.receiptFile) else {
            throw TestFailure("Benchmark receipt already exists")
        }
        let manager = try await ownedManager(create: true)
        guard [.disconnected, .invalid].contains(manager.connection.status) else {
            throw TestFailure("Owned VPN already active")
        }
        try confirmOtherVPNsIdle()
        guard let plugIns = Bundle.main.builtInPlugInsURL else {
            throw TestFailure("Missing benchmark App PlugIns directory")
        }
        let providerURL = plugIns.appendingPathComponent("VoleMacNEProvider.appex", isDirectory: true)
            .resolvingSymlinksInPath()
        guard Bundle(url: providerURL)?.bundleIdentifier == extensionID else {
            throw TestFailure("Missing the embedded benchmark Packet Tunnel extension")
        }
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = extensionID
        config.serverAddress = launch.remoteIPv4
        config.includeAllNetworks = false
        config.enforceRoutes = false
        config.disconnectOnSleep = true
        config.providerConfiguration = [
            TunnelTest.ownerKey: TunnelTest.owner,
            TunnelTest.launchKey: try JSONEncoder().encode(launch),
            TunnelTest.uidKey: getuid(),
            TunnelTest.providerPathKey: providerURL.path,
        ]
        manager.protocolConfiguration = config
        manager.localizedDescription = TunnelTest.label
        manager.isOnDemandEnabled = false
        manager.onDemandRules = []
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        let installedLaunch = try savedLaunch(manager)
        guard installedLaunch.runID == launch.runID,
              let session = manager.connection as? NETunnelProviderSession else {
            throw TestFailure("VPN configuration changed during startup")
        }
        try confirmOtherVPNsIdle()
        do {
            try session.startVPNTunnel()
            try await waitStatus(session, desired: .connected, seconds: 20)
            let status = try await providerMessage(manager, command: "status")
            guard status["runID"] as? String == launch.runID,
                  status["providerBundlePath"] as? String == providerURL.path,
                  status["running"] as? Bool == true,
                  status["includedIPv4"] as? [String] == launch.includedIPv4,
                  status["physicalInterface"] as? String == launch.physicalInterface,
                  status["proxyEndpointIPv4"] as? String == launch.proxyEndpointIPv4,
                  status["proxyEndpointPorts"] as? [Int] == launch.proxyEndpointPorts,
                  status["mtu"] as? Int == 1500,
                  let interface = status["interfaceName"] as? String,
                  interface.range(of: #"^utun[0-9]+$"#, options: .regularExpression) != nil,
                  let pid = status["pid"] as? Int, pid > 0, pid != getpid(),
                  let seconds = status["processStartSeconds"] as? UInt64, seconds > 0,
                  status["processStartMicroseconds"] is NSNumber else {
                throw TestFailure("Provider did not prove exact utun settings and distinct process identity")
            }
            return status
        } catch {
            session.stopVPNTunnel()
            try? await waitStatus(session, desired: .disconnected, seconds: 12)
            throw error
        }
    }

    static func confirmOtherVPNsIdle() throws {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/scutil")
        task.arguments = ["--nc", "list"]
        let output = Pipe()
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        try task.run()
        let result = try output.fileHandleForReading.readToEnd() ?? Data()
        task.waitUntilExit()
        guard task.terminationStatus == 0, result.count < 64 * 1024,
              let lines = String(data: result, encoding: .utf8)?.split(whereSeparator: \.isNewline),
              lines.first?.hasPrefix("Available network connection services") == true else {
            throw TestFailure("Unable to establish that other VPN sessions are idle")
        }
        let idle = lines.dropFirst().allSatisfy { line in
            line.prefix(32).contains("(Disconnected)") || line.prefix(32).contains("(Invalid)")
        }
        guard idle else { throw TestFailure("Existing or unknown system VPN state blocks the benchmark") }
    }

    @MainActor
    static func providerMessage(_ manager: NETunnelProviderManager, command: String) async throws -> [String: Any] {
        let launch = try savedLaunch(manager)
        guard manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession else {
            throw TestFailure("Owned benchmark provider is disconnected")
        }
        let json = try JSONSerialization.data(withJSONObject: ["runID": launch.runID, "command": command])
        let reply: Data? = try await withCheckedThrowingContinuation { continuation in
            let gate = ReplyGate(continuation)
            DispatchQueue.global().asyncAfter(deadline: .now() + 4) {
                gate.finish(.failure(TestFailure("Owned provider command timed out")))
            }
            do {
                try session.sendProviderMessage(json) { reply in gate.finish(.success(reply)) }
            } catch { gate.finish(.failure(error)) }
        }
        guard let reply, reply.count <= 128 * 1024 else {
            throw TestFailure("Owned provider command was rejected")
        }
        let result = try TunnelTest.dictionary(reply)
        guard result["runID"] as? String == launch.runID else {
            throw TestFailure("Owned provider receipt does not match its run")
        }
        return result
    }

    @MainActor
    static func waitStatus(_ connection: NEVPNConnection, desired: NEVPNStatus, seconds: Int) async throws {
        let deadline = DispatchTime.now() + .seconds(seconds)
        while DispatchTime.now() < deadline {
            let observed = connection.status
            if observed == desired { return }
            if desired == .disconnected, observed == .invalid { return }
            if desired == .connected, observed == .invalid { break }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw TestFailure("Owned VPN did not reach \(desired.rawValue), observed \(connection.status.rawValue)")
    }

    @MainActor
    static func stop() async throws -> [String: Any] {
        let manager = try await ownedManager()
        let launch = try savedLaunch(manager)
        manager.connection.stopVPNTunnel()
        try await waitStatus(manager.connection, desired: .disconnected, seconds: 12)
        var receipt = try TunnelTest.dictionary(PrivateFiles.read(launch.receiptURL, owner: getuid(), limit: 128 * 1024))
        guard receipt["runID"] as? String == launch.runID,
              var provider = receipt["networkExtension"] as? [String: Any] else {
            throw TestFailure("Final provider receipt missing or from another run")
        }
        provider["disconnected"] = true
        receipt["networkExtension"] = provider
        receipt["receiptFile"] = launch.receiptFile
        if let witness = launch.hy2HopWitness {
            do {
                receipt["hy2HopWitness"] = try hy2HopReceipt(launch, witness, receipt, provider)
            } catch {
                // Preserve the independently collected stop and cleanup receipt.
                receipt["hy2HopWitnessUnavailable"] = true
            }
        }
        return receipt
    }

    private static func hy2HopReceipt(
        _ launch: LaunchSpec, _ witness: Hy2HopWitnessLaunch,
        _ receipt: [String: Any], _ provider: [String: Any]
    ) throws -> [String: Any] {
        let scope = try witness.scope()
        let lifecycle = receipt["coreLifecycle"] as? [String: Any]
        let shutdown = provider["shutdown"] as? [String: Any]
        guard provider["disconnected"] as? Bool == true,
              provider["joined"] as? Bool == true, provider["freshWindow"] as? Bool == true,
              provider["forcedTermination"] as? Bool == false,
              lifecycle?["stopOK"] as? Bool == true, lifecycle?["destroyOK"] as? Bool == true,
              shutdown?["utunFlagsRestored"] as? Bool == true,
              let peer = launch.proxyEndpointIPv4 else {
            throw TestFailure("Hysteria2 hop witness provider did not join cleanly")
        }
        let receiptURL = launch.hy2HopReceiptURL
        try TunnelTest.requireBenchmarkPath(receiptURL)
        let data = try PrivateFiles.read(
            receiptURL, owner: getuid(),
            limit: Hy2HopWitnessLaunch.maxRows * Hy2HopWitnessLaunch.maxRowBytes, mode: 0o600
        )
        let lines = data.split(separator: 0x0a, omittingEmptySubsequences: false)
        guard (2...(Hy2HopWitnessLaunch.maxRows + 1)).contains(lines.count), lines.last?.isEmpty == true,
              lines.dropLast().allSatisfy({ (1..<Hy2HopWitnessLaunch.maxRowBytes).contains($0.count) }),
              let first = lines.first else {
            throw TestFailure("Invalid bounded Hysteria2 hop witness file")
        }
        let start = try TunnelTest.dictionary(Data(first))
        guard start["event"] as? String == "generation_start", start["peer"] as? String == peer else {
            throw TestFailure("Hysteria2 hop witness did not start on the owned peer")
        }
        return [
            "windowID": witness.windowID,
            "acceptanceWindowID": witness.acceptanceWindowID,
            "profileID": scope.profileID,
            "processingMode": scope.mode,
            "peerIPv4": peer,
            "candidatePorts": scope.ports,
            "receiptBase64": data.base64EncodedString(),
        ]
    }

    @MainActor
    static func discard(_ path: String) async throws -> [String: Any] {
        let launchFile = URL(fileURLWithPath: path)
        let window = try StagedWindow.checkedWindow(launchFile)
        if let manager = try await findOwnedManager(),
           ![.disconnected, .invalid].contains(manager.connection.status) {
            throw TestFailure("Stop the owned benchmark before discarding its staged files")
        }
        guard try StagedWindow.checkedWindow(launchFile).path == window.path else {
            throw TestFailure("Owned staging window changed while checking the VPN")
        }
        try FileManager.default.removeItem(at: window)
        return ["discarded": true, "windowPath": window.path]
    }

    @MainActor
    static func remove() async throws -> [String: Any] {
        let manager = try await ownedManager()
        guard [.disconnected, .invalid].contains(manager.connection.status) else {
            throw TestFailure("Stop the owned benchmark before removing its VPN configuration")
        }
        try await manager.removeFromPreferences()
        return ["removed": true]
    }
}

private final class ReplyGate: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data?, Error>?

    init(_ continuation: CheckedContinuation<Data?, Error>) { self.continuation = continuation }

    func finish(_ result: Result<Data?, Error>) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

Task { @MainActor in
    do {
        let arguments = Array(CommandLine.arguments.dropFirst())
        let value: [String: Any]
        switch arguments {
        case ["container"]:
            let group = try TunnelTest.groupDirectory()
            let benchmark = try TunnelTest.benchmarkRoot()
            value = ["containerPath": group.path, "windowRoot": benchmark.path]
        case ["stage"]:
            value = try StagedWindow.stage(.standardInput)
        case ["status"]:
            value = try await Controller.providerMessage(Controller.ownedManager(), command: "status")
        case ["phase", "active"], ["phase", "weak"], ["phase", "recovery"], ["phase", "drain"]:
            value = try await Controller.providerMessage(Controller.ownedManager(), command: arguments[1])
        case ["stop"]:
            value = try await Controller.stop()
        case ["remove"]:
            value = try await Controller.remove()
        default:
            guard arguments.count == 2 else {
                throw TestFailure("Usage: container | stage | start <launch.json> | status | phase active|weak|recovery|drain | stop | discard <launch.json> | remove")
            }
            switch arguments[0] {
            case "start":
                value = try await Controller.start(arguments[1])
            case "discard":
                value = try await Controller.discard(arguments[1])
            default:
                throw TestFailure("Unknown benchmark command")
            }
        }
        let output = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        FileHandle.standardOutput.write(output + Data([10]))
        exit(0)
    } catch {
        FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
        exit(1)
    }
}
RunLoop.main.run()
