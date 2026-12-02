import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let lane = DispatchQueue(label: "vole.benchmark.macos.ne")
    private let core = BenchmarkCore()
    private var launch: LaunchSpec?
    private var owner: uid_t?
    private var tunnel: BorrowedTun?
    private var baseline: TunCounters?
    private var startup: ((Error?) -> Void)?
    private var lease: DispatchSourceTimer?
    private var phaseSamples: [String: Any] = [:]
    private var begunAt: DispatchTime?
    private var generationUsed = false
    private var running = false

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        lane.async {
            do {
                guard !self.generationUsed, self.startup == nil,
                      let config = self.protocolConfiguration as? NETunnelProviderProtocol,
                      config.providerBundleIdentifier == Bundle.main.bundleIdentifier,
                      !config.includeAllNetworks, !config.enforceRoutes,
                      let saved = config.providerConfiguration,
                      saved[TunnelTest.ownerKey] as? String == TunnelTest.owner,
                      saved[TunnelTest.providerPathKey] as? String
                        == Bundle.main.bundleURL.resolvingSymlinksInPath().path,
                      let data = saved[TunnelTest.launchKey] as? Data,
                      let uid = saved[TunnelTest.uidKey] as? UInt32 else {
                    throw TestFailure("Missing owned start request or already used NE generation")
                }
                let launch = try JSONDecoder().decode(LaunchSpec.self, from: data)
                try launch.validate(owner: uid)
                guard !FileManager.default.fileExists(atPath: launch.receiptFile) else {
                    throw TestFailure("Benchmark receipt already exists")
                }
                // A Vole instance's runtime and Mach peak belong to this generation.
                // A reused provider process cannot qualify another window.
                self.begunAt = .now()
                self.generationUsed = true
                self.launch = launch
                self.owner = uid
                self.startup = completionHandler
                self.phaseSamples["initialization"] = Footprint.snapshot()
                self.installLease(seconds: launch.leaseSeconds)

                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: launch.remoteIPv4)
                let ipv4 = NEIPv4Settings(addresses: [launch.fixtureClientIPv4],
                                          subnetMasks: ["255.255.255.255"])
                ipv4.includedRoutes = launch.includedIPv4.map {
                    NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
                }
                settings.ipv4Settings = ipv4
                settings.mtu = 1500
                self.setTunnelNetworkSettings(settings) { error in
                    self.lane.async { self.settingsReady(launch, uid: uid, error: error) }
                }
            } catch {
                completionHandler(error)
            }
        }
    }

    private func settingsReady(_ launch: LaunchSpec, uid: uid_t, error: Error?) {
        guard let completion = startup else { return }
        do {
            if let error { throw error }
            let tunnel = try BorrowedTun.find(ipv4: launch.fixtureClientIPv4, mtu: 1500)
            self.tunnel = tunnel
            baseline = try tunnel.counters()
            try core.start(launch: launch, owner: uid, tun: tunnel)
            running = true
            startup = nil
            completion(nil)
        } catch {
            startup = nil
            let cleanup = closeCore()
            if !cleanup || tunnel != nil { cancelTunnelWithError(TestFailure("Owned startup cleanup failed")) }
            completion(error)
        }
    }

    private func installLease(seconds: Int) {
        let timer = DispatchSource.makeTimerSource(queue: lane)
        timer.schedule(deadline: .now() + .seconds(seconds))
        timer.setEventHandler { [weak self] in
            self?.cancelTunnelWithError(TestFailure("Owned benchmark session lease expired"))
        }
        lease = timer
        timer.resume()
    }

    private func tunRecord() -> [String: Any] {
        guard let tunnel, let baseline, let current = try? tunnel.counters(),
              current.ingressPackets >= baseline.ingressPackets,
              current.egressPackets >= baseline.egressPackets,
              current.ingressBytes >= baseline.ingressBytes,
              current.egressBytes >= baseline.egressBytes else { return [:] }
        return [
            "kind": "macos-ne-utun",
            "interfaceName": tunnel.name,
            "extensionPID": getpid(),
            "mtu": current.mtu,
            "ingressPackets": current.ingressPackets - baseline.ingressPackets,
            "egressPackets": current.egressPackets - baseline.egressPackets,
            "ingressBytes": current.ingressBytes - baseline.ingressBytes,
            "egressBytes": current.egressBytes - baseline.egressBytes,
        ]
    }

    private func status() -> [String: Any] {
        var record = Footprint.generation()
        let tun = tunRecord()
        record["runID"] = launch?.runID
        record["providerBundlePath"] = Bundle.main.bundleURL.resolvingSymlinksInPath().path
        record["interfaceName"] = tun["interfaceName"]
        record["mtu"] = tun["mtu"]
        record["includedIPv4"] = launch?.includedIPv4
        record["physicalInterface"] = launch?.physicalInterface
        record["proxyEndpointIPv4"] = launch?.proxyEndpointIPv4
        record["proxyEndpointPorts"] = launch?.proxyEndpointPorts
        record["tun"] = tun
        record["memory"] = Footprint.snapshot()
        record["freshWindow"] = generationUsed
        record["running"] = running
        return record
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        lane.async {
            guard let completionHandler, let launch = self.launch,
                  let message = try? TunnelTest.dictionary(messageData),
                  message["runID"] as? String == launch.runID,
                  let command = message["command"] as? String else {
                completionHandler?(nil)
                return
            }
            switch command {
            case "status":
                break
            case "active" where self.running && self.phaseSamples["drain"] == nil:
                self.phaseSamples["active"] = self.phaseSamples["active"] ?? Footprint.snapshot()
            case "weak" where launch.weakNetwork == true && self.running
                && self.phaseSamples["active"] != nil && self.phaseSamples["recovery"] == nil:
                self.phaseSamples["weak"] = self.phaseSamples["weak"] ?? Footprint.snapshot()
            case "recovery" where launch.weakNetwork == true && self.running
                && self.phaseSamples["weak"] != nil && self.phaseSamples["drain"] == nil:
                self.phaseSamples["recovery"] = self.phaseSamples["recovery"] ?? Footprint.snapshot()
            case "drain" where self.running && self.phaseSamples["active"] != nil
                && (launch.weakNetwork != true || self.phaseSamples["recovery"] != nil):
                self.phaseSamples["drain"] = self.phaseSamples["drain"] ?? Footprint.snapshot()
            default:
                completionHandler(nil)
                return
            }
            completionHandler(try? JSONSerialization.data(withJSONObject: self.status()))
        }
    }

    @discardableResult
    private func closeCore() -> Bool {
        running = false
        lease?.cancel()
        lease = nil
        let stopped = core.stop()
        if let tunnel, stopped.destroyed {
            do {
                try tunnel.restoreFlags()
                self.tunnel = nil
            } catch { return false }
        }
        return stopped.stopped && stopped.destroyed
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lane.async {
            let completion = self.startup
            self.startup = nil
            completion?(TestFailure("Owned benchmark stopped while preparing"))
            let wasRunning = self.running
            self.running = false
            self.lease?.cancel()
            self.lease = nil
            let result = self.core.stop()
            let counters = self.tunRecord()
            var restored = false
            if let tunnel = self.tunnel, result.destroyed {
                restored = (try? tunnel.restoreFlags()) != nil
                self.tunnel = nil
            }
            guard let launch = self.launch, let owner = self.owner else {
                completionHandler()
                return
            }
            var coverage = ["initialization"]
            coverage += ["active", "weak", "recovery", "drain"].filter { self.phaseSamples[$0] != nil }
            if wasRunning && result.stopped { coverage.append("core-stop") }
            if wasRunning && result.destroyed { coverage.append("core-destroy") }
            // Footprint has no sampling worker. The lease is canceled and all
            // preceding provider observations have joined this serial lane.
            coverage += ["observer-join", "final-kernel-read"]
            var extensionRecord = Footprint.generation()
            extensionRecord["freshWindow"] = self.generationUsed
            extensionRecord["joined"] = result.stopped && result.destroyed && restored
            // The host sets disconnected only after observing the framework state.
            extensionRecord["disconnected"] = false
            extensionRecord["forcedTermination"] = false
            extensionRecord["stopReason"] = reason.rawValue
            extensionRecord["memory"] = Footprint.snapshot(final: true, coverage: coverage)
            extensionRecord["stageMemory"] = self.phaseSamples
            extensionRecord["usage"] = Footprint.cpuUsage()
            if let credit = self.core.collectH2MuxCreditWitness() {
                extensionRecord["nativeH2MuxReceiveCredit"] = credit
            }
            if let begunAt = self.begunAt {
                extensionRecord["actualWallSeconds"] = Double(
                    DispatchTime.now().uptimeNanoseconds - begunAt.uptimeNanoseconds
                ) / 1_000_000_000
            }
            extensionRecord["shutdown"] = [
                "cleanupStopOK": result.stopped,
                "cleanupDestroyOK": result.destroyed,
                "utunFlagsRestored": restored,
            ]
            let receipt: [String: Any] = [
                "runID": launch.runID,
                "networkExtension": extensionRecord,
                "tun": counters,
                "coreLifecycle": ["stopOK": result.stopped, "destroyOK": result.destroyed],
            ]
            do {
                try PrivateFiles.writeReceipt(receipt, to: launch.receiptURL, owner: owner)
            } catch {
                // Missing receipt fails the harness and never masquerades as a pass.
            }
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        cancelTunnelWithError(TestFailure("Mac slept during an owned benchmark session"))
        completionHandler()
    }
}
