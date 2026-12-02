import Darwin
import Foundation

final class BenchmarkCore {
    private var id: String?
    private var h2MuxCreditWitness = false

    private func armH2MuxCreditWitness(_ config: [String: Any]) {
        guard let nodes = config["proxies"] as? [[String: Any]], nodes.count == 1,
              let node = nodes.first, node["type"] as? String == "vless",
              node["tls"] as? Bool == true,
              (node["network"] as? String ?? "tcp") == "tcp",
              let mux = node["smux"] as? [String: Any],
              mux["protocol"] as? String == "h2mux", mux["max-connections"] as? Int == 1,
              (try? invoke("getHttpDiagnostics"))?["nativeH2MuxReceiveCredit"] is [String: Any]
        else { return }
        h2MuxCreditWitness = setenv("VOLE_H2MUX_CREDIT_WITNESS", "1", 1) == 0
    }

    func collectH2MuxCreditWitness() -> [String: Any]? {
        guard h2MuxCreditWitness else { return nil }
        h2MuxCreditWitness = false
        defer { unsetenv("VOLE_H2MUX_CREDIT_WITNESS") }
        return (try? invoke("getHttpDiagnostics"))?["nativeH2MuxReceiveCredit"] as? [String: Any]
    }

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
              (config["proxy-providers"] as? [String: Any] ?? [:]).isEmpty,
              (config["rule-providers"] as? [String: Any] ?? [:]).isEmpty,
              let groups = config["proxy-groups"] as? [[String: Any]],
              !groups.isEmpty,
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
            throw TestFailure("Core configuration is outside the bounded benchmark scope")
        }
        if let peer = launch.proxyEndpointIPv4 {
            try requireOwnedProxy(config, tunConfig: tunConfig, groups: groups, hosts: hosts,
                                  rules: rules, launch: launch, peer: peer)
        } else if !(config["proxies"] as? [[String: Any]] ?? []).isEmpty
                    || !groups.allSatisfy({
                        $0["type"] as? String == "select" && $0["proxies"] as? [String] == ["DIRECT"]
                    }) {
            throw TestFailure("Core configuration is outside the bounded DIRECT benchmark scope")
        }
        for key in ["port", "socks-port", "mixed-port", "redir-port", "tproxy-port"] {
            guard config[key] == nil else { throw TestFailure("Benchmark cannot create proxy listeners") }
        }
        armH2MuxCreditWitness(config)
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

    private func requireOwnedProxy(
        _ config: [String: Any], tunConfig: [String: Any], groups: [[String: Any]],
        hosts: [String: String], rules: [String], launch: LaunchSpec, peer: String
    ) throws {
        let coreFields: Set<String> = [
            "log-level", "external-controller", "secret", "geodata-mode", "geo-auto-update",
            "ipv6", "proxy-groups", "dns", "hosts", "sniffer", "tun", "tls", "rules", "proxies",
        ]
        let tunFields: Set<String> = ["enable", "mtu", "auto-route", "auto-detect-interface", "dns-hijack"]
        guard Set(config.keys).isSubset(of: coreFields), Set(tunConfig.keys).isSubset(of: tunFields),
              let nodes = config["proxies"] as? [[String: Any]], nodes.count == 1,
              let node = nodes.first, let name = node["name"] as? String, name == "edge",
              node["server"] as? String == peer, let port = node["port"] as? Int,
              launch.proxyEndpointPorts?.contains(port) == true,
              groups.count == 2, Set(groups.compactMap { $0["name"] as? String }) == ["CN", "OTHER"],
              groups.allSatisfy({
                  Set($0.keys) == ["name", "type", "proxies"]
                      && $0["type"] as? String == "select" && $0["proxies"] as? [String] == [name]
              }),
              hosts.count == 2, Set(hosts.values).count == 2, rules.count == 6,
              rules[0] == "GEOSITE,cn,CN", rules[2] == "GEOIP,cn,REJECT",
              hosts.keys.contains(where: { rules[1] == "DOMAIN,\($0),REJECT" }),
              Set(rules[3..<5]) == Set(hosts.values.map { "IP-CIDR,\($0)/32,OTHER,no-resolve" }) else {
            throw TestFailure("PROXY requires the exact owned peer and CN/OTHER split")
        }
        try OwnedProxyNode.validate(node)
        if node["certificate"] != nil || node["private-key"] != nil {
            guard let cert = node["certificate"] as? String, cert.hasPrefix("-----BEGIN CERTIFICATE-----"),
                  let key = node["private-key"] as? String,
                  ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"].contains(where: {
                      key.hasPrefix("-----BEGIN \($0)-----")
                  }) else {
                throw TestFailure("PROXY client TLS requires an inline fixture identity")
            }
        }
        try requireOwnedDns(config["dns"], hosts: hosts, interface: launch.physicalInterface)
    }

    private func requireOwnedDns(_ value: Any?, hosts: [String: String], interface: String) throws {
        let fields: Set<String> = ["enable", "use-hosts", "use-system-hosts", "nameserver", "nameserver-policy"]
        guard let dns = value as? [String: Any], Set(dns.keys) == fields,
              dns["enable"] as? Bool == true, dns["use-hosts"] as? Bool == false,
              dns["use-system-hosts"] as? Bool == false,
              let servers = dns["nameserver"] as? [String], servers.count == 1,
              let url = URLComponents(string: servers[0]), let relay = url.host,
              let port = url.port, (1024...65535).contains(port),
              servers[0] == "udp://\(relay):\(port)#DIRECT", TunnelTest.privateAddress(relay),
              !hosts.values.contains(relay), TunnelTest.interfaceHasIPv4(relay, interface: interface),
              let policy = dns["nameserver-policy"] as? [String: [String]],
              Set(policy.keys) == Set(hosts.keys),
              let originServer = policy.values.first, originServer.count == 1,
              hosts.values.contains(where: { originServer[0] == "udp://\($0):24004#DIRECT" }),
              policy.values.allSatisfy({ $0 == originServer }) else {
            throw TestFailure("PROXY DNS is outside the owned DIRECT relay and origin scope")
        }
    }

    func stop() -> (stopped: Bool, destroyed: Bool) {
        guard let id else { return (true, true) }
        let stopped = (try? invoke("stop", instance: id)) != nil
        let destroyed = (try? invoke("destroyInstance", instance: id)) != nil
        if destroyed { self.id = nil }
        return (stopped, destroyed)
    }
}

enum OwnedProxyNode {
    private static let commonFields: Set<String> = ["type", "name", "server", "port", "udp"]
    private static let protocolFields: [String: Set<String>] = [
        "vless": [
            "uuid", "tls", "network", "packet-encoding", "servername", "alpn", "reality-opts",
            "jls-opts", "ech-opts", "xhttp-opts", "ws-opts", "grpc-opts", "http-opts",
            "skip-cert-verify", "fingerprint", "client-fingerprint", "name-cert-verify", "smux",
            "certificate", "private-key", "flow", "encryption", "mptcp", "shadow-tls-opts",
        ],
        "socks5": ["tls", "name-cert-verify", "fingerprint", "skip-cert-verify"],
        "anytls": ["password", "sni", "fingerprint", "skip-cert-verify"],
        "ss": ["cipher", "password", "udp-over-tcp", "udp-over-tcp-version", "plugin", "plugin-opts"],
        "trojan": [
            "password", "sni", "fingerprint", "skip-cert-verify", "network", "alpn", "ws-opts", "grpc-opts",
        ],
        "vmess": [
            "uuid", "alterId", "cipher", "tls", "servername", "fingerprint", "skip-cert-verify",
            "network", "alpn", "packet-encoding", "ws-opts", "grpc-opts", "http-opts", "h2-opts",
        ],
    ]
    private static let fixtureIdentity = "fixture.invalid"

    static func validate(_ node: [String: Any]) throws {
        guard let type = node["type"] as? String, let fields = protocolFields[type],
              Set(node.keys).isSubset(of: commonFields.union(fields)) else {
            throw TestFailure("Unsupported owned PROXY protocol or fields")
        }
        try requireTransportOptions(node)
        if type == "vless" { return }
        try requireFixtureTLS(node)
        if type == "ss" { try requireShadowsocksPlugin(node) }
        if let raw = node["ws-opts"], let options = raw as? [String: Any],
           let headers = options["headers"], headers as? [String: String] != ["Host": fixtureIdentity] {
            throw TestFailure("PROXY WebSocket headers must identify the fixture")
        }
        if let raw = node["http-opts"], let options = raw as? [String: Any],
           options["headers"] as? [String: [String]] != ["Host": [fixtureIdentity]] {
            throw TestFailure("PROXY HTTP camouflage must identify the fixture")
        }
        if let raw = node["h2-opts"], let options = raw as? [String: Any],
           options["host"] as? [String] != [fixtureIdentity] {
            throw TestFailure("PROXY H2 authority must identify the fixture")
        }
    }

    private static func requireFixtureTLS(_ options: [String: Any]) throws {
        for field in ["sni", "servername", "name-cert-verify"] {
            if let raw = options[field], raw as? String != fixtureIdentity {
                throw TestFailure("PROXY TLS name must identify the fixture")
            }
        }
        if let raw = options["fingerprint"] {
            guard let pin = raw as? String, pin.utf8.count == 64,
                  pin.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw TestFailure("PROXY TLS requires a bounded fixture pin")
            }
        }
        if let raw = options["skip-cert-verify"], raw as? Bool != false {
            throw TestFailure("PROXY TLS certificate verification must stay enabled")
        }
    }

    private static func requireShadowsocksPlugin(_ node: [String: Any]) throws {
        if node["plugin"] == nil && node["plugin-opts"] == nil { return }
        guard let plugin = node["plugin"] as? String, let options = node["plugin-opts"] as? [String: Any],
              options["host"] as? String == fixtureIdentity else {
            throw TestFailure("Shadowsocks plugin must use the owned identity")
        }
        let fields = Set(options.keys)
        switch plugin {
        case "shadow-tls":
            guard fields == ["host", "version", "password", "fingerprint", "skip-cert-verify"],
                  options["version"] as? Int == 3, let password = options["password"] as? String,
                  !password.isEmpty, password.utf8.count <= 256 else {
                throw TestFailure("Unsupported owned ShadowTLS options")
            }
            try requireFixtureTLS(options)
        case "obfs":
            guard fields == ["host", "mode"], let mode = options["mode"] as? String,
                  ["http", "tls"].contains(mode) else {
                throw TestFailure("Unsupported owned obfs options")
            }
        case "v2ray-plugin":
            guard fields == ["host", "mode", "path", "mux", "tls"],
                  options["mode"] as? String == "websocket", options["path"] as? String == "/interop-ss-plugin/",
                  options["mux"] as? Bool == true, options["tls"] as? Bool == false else {
                throw TestFailure("Unsupported owned WebSocket plugin options")
            }
        default:
            throw TestFailure("Unsupported owned Shadowsocks plugin")
        }
    }

    private static func requireTransportOptions(_ node: [String: Any]) throws {
        let optionFields: [String: Set<String>] = [
            "ws-opts": ["path", "headers", "max-early-data", "early-data-header-name",
                        "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"],
            "grpc-opts": ["grpc-service-name"],
            "http-opts": ["method", "path", "headers"],
            "h2-opts": ["host", "path"],
            "reality-opts": ["public-key", "short-id"],
            "jls-opts": ["username", "password"],
            "shadow-tls-opts": ["version", "password"],
            "smux": ["enabled", "protocol", "max-connections", "padding", "only-tcp", "brutal-opts"],
            "xhttp-opts": ["path", "mode", "download-settings"],
            "ech-opts": ["enable", "config"],
        ]
        for (name, fields) in optionFields {
            guard let raw = node[name] else { continue }
            guard let options = raw as? [String: Any], Set(options.keys).isSubset(of: fields) else {
                throw TestFailure("Unsupported owned PROXY transport options")
            }
            if name == "xhttp-opts", let download = options["download-settings"],
               (download as? [String: Any])?.isEmpty != true {
                throw TestFailure("PROXY XHTTP download settings must inherit the owned peer")
            }
            if name == "ech-opts" {
                guard Set(options.keys) == fields, options["enable"] as? Bool == true,
                      let inline = options["config"] as? String, !inline.isEmpty else {
                    throw TestFailure("PROXY ECH must use the owned static config")
                }
            }
            if name == "smux", let rawBrutal = options["brutal-opts"] {
                guard let brutal = rawBrutal as? [String: Any],
                      Set(brutal.keys) == ["enabled", "up", "down"] else {
                    throw TestFailure("Unsupported owned TCP Brutal options")
                }
            }
        }
    }
}
