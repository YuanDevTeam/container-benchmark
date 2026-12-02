import Foundation

final class BenchmarkCore {
    private var id: String?

    private func invoke(_ method: String, payload: [String: Any] = [:], instance: String? = nil) throws -> [String: Any] {
        var request: [String: Any] = ["method": method, "payload": payload]
        if let instance { request["instanceId"] = instance }
        let data = try JSONSerialization.data(withJSONObject: request)
        let text = String(decoding: data, as: UTF8.self)
        guard let raw = text.withCString({ VoleInvoke($0) }) else {
            throw TestFailure("Core could not allocate an Invoke response")
        }
        defer { VoleFree(raw) }
        let status = try TunnelTest.dictionary(Data(String(cString: raw).utf8))
        guard status["success"] as? Bool == true else {
            // Avoid echoing configuration, certificate, or key bytes.
            throw TestFailure("Core \(method) rejected the benchmark request")
        }
        return status["data"] as? [String: Any] ?? [:]
    }

    func start(launch: LaunchSpec, owner: uid_t, tun: BorrowedTun) throws {
        let inputs = try TunnelTest.dictionary(PrivateFiles.read(
            URL(fileURLWithPath: launch.coreConfigFile), owner: owner, limit: 4 * 1024 * 1024
        ))
        guard var config = inputs["config"] as? [String: Any],
              var tunConfig = config["tun"] as? [String: Any],
              tunConfig["enable"] as? Bool == true,
              tunConfig["auto-route"] as? Bool == false,
              tunConfig["auto-detect-interface"] as? Bool == false,
              tunConfig["mtu"] as? Int == 1500,
              tunConfig["dns-hijack"] as? [String] == ["\(launch.fixtureDnsIPv4):53"],
              config["ipv6"] as? Bool == false,
              config["geo-auto-update"] as? Bool == false,
              (config["proxies"] as? [[String: Any]] ?? []).isEmpty,
              (config["proxy-providers"] as? [String: Any] ?? [:]).isEmpty,
              (config["rule-providers"] as? [String: Any] ?? [:]).isEmpty,
              let groups = config["proxy-groups"] as? [[String: Any]],
              !groups.isEmpty,
              groups.allSatisfy({ $0["type"] as? String == "select" && $0["proxies"] as? [String] == ["DIRECT"] }),
              let hosts = config["hosts"] as? [String: String], !hosts.isEmpty,
              Set(hosts.values) == Set(launch.includedIPv4.filter { $0 != launch.fixtureDnsIPv4 }),
              let rules = config["rules"] as? [String], rules.last == "MATCH,REJECT",
              let controller = config["external-controller"] as? String,
              controller.range(of: #"^127\.0\.0\.1:[0-9]+$"#, options: .regularExpression) != nil,
              inputs["dataDir"] as? String == launch.inputDirectory.path,
              let plugin = inputs["httpPluginYaml"] as? String, !plugin.isEmpty,
              let httpContext = inputs["httpContext"] as? [String: Any],
              httpContext["mitmEnabled"] as? Bool == true,
              httpContext["rewriteEnabled"] as? Bool == true else {
            throw TestFailure("Core configuration is outside the bounded DIRECT benchmark scope")
        }
        for key in ["port", "socks-port", "mixed-port", "redir-port", "tproxy-port"] {
            guard config[key] == nil else { throw TestFailure("Benchmark cannot create proxy listeners") }
        }
        tunConfig["file-descriptor"] = tun.fd
        config["tun"] = tunConfig
        config["interface-name"] = launch.physicalInterface
        let configData = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
        _ = try invoke("initialize", payload: ["dataDir": launch.inputDirectory.path])
        let created = try invoke("createInstance")
        guard let instance = created["instanceId"] as? String, !instance.isEmpty else {
            throw TestFailure("Core returned no instance identity")
        }
        id = instance
        _ = try invoke("start", payload: [
            "configYaml": String(decoding: configData, as: UTF8.self),
            "httpConfigYaml": plugin,
            "httpContext": httpContext,
        ], instance: instance)
    }

    func stop() -> (stopped: Bool, destroyed: Bool) {
        guard let id else { return (true, true) }
        let stopped = (try? invoke("stop", instance: id)) != nil
        let destroyed = (try? invoke("destroyInstance", instance: id)) != nil
        if destroyed { self.id = nil }
        return (stopped, destroyed)
    }
}
