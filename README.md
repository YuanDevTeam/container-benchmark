# Vole / Mihomo TUN benchmark

在隔离环境中运行协议互通、Vole 真实 TUN 压测和 Vole／Mihomo 同负载比较。 [结果总览](docs/benchmark.md)

## 环境

- 协议对端、原站和 DNS 使用自有容器。Linux 压测客户端使用真实 raw-IP TUN，macOS 综合压测使用独立 Network Extension（NE）和真实 utun。测试限于合成流量、自有地址和身份，保留宿主 VPN、路由、DNS、防火墙和无关资源。 [容器服务端](docs/server-containers.md) · [隔离与授权](AGENTS.md)
- Apple Silicon 使用 `container`，Windows 使用 `wslc`，来宾架构匹配宿主。编译和运行共用预制 Ubuntu LTS 镜像。专用编译容器为 5 CPU／16 GiB，客户端运行容器为 5 CPU／4 GiB。停止 builder 后启动负载。 [预制镜像](docs/prepared-image.md) · [Windows / wslc](docs/windows-wslc.md)
- 自有容器使用最新维护中的 Linux 7.3 stable，验证 MPTCP、匹配且可信的 TCP Brutal 模块和默认 BBR。需要 MPTCP 或 Brutal 的场景另验业务连接。 [内核环境](docs/kernel-environment.md)
- 每次会话冻结 Core、官方对端、镜像、工具链及同一 MetaCubeX/meta-rules-dat revision 的完整 CN GeoSite／GeoIP，核验实际路由和原站来源。完整多端口集合在分配前展开去重，最多 50 个。 [服务端选择](docs/server-selection.md) · [端口预算](docs/port-budget.md)

显式提供 Vole checkout，例如 `--source vole=/absolute/path/to/Vole`。真实 TUN 窗口记录包路径及正常 Stop／join／清理。Controller 只作管理入口。

## MITM＋JS 综合压测

Linux 与 macOS 共用 1 Gbps 负载，为每个组合定义纯 JS 和 JS＋内置规则两窗。macOS 另有 100 Mbps 弱网内存专项。运行参数、验收标准、参考客户端和断点见专用文档。 [综合压测](docs/mac-full-pressure.md)

```sh
uv run --locked python -m container_benchmark.linux_compound --list
uv run --locked python -m container_benchmark.mac_full_campaign --list
```

## 互通与传输压力入口

下列目录可离线查看。旧运行入口的服务端适配说明见 [容器服务端](docs/server-containers.md)。

```sh
uv run --locked container-benchmark interop --list
uv run --locked container-benchmark stress --list
uv run --locked container-benchmark compare --list
uv run --locked container-benchmark experience --list
```

| 入口 | 作用 |
| --- | --- |
| `interop` | 用 `--protocol`／`--backend`选择功能代表，按协议字段选择对端 |
| `stress` | Vole 定速窗口，`--campaign --reference-on-failure`支持从断点续跑及匹配 Mihomo 参考 |
| `compare` | 同输入比较两客户端，使用 `--rates`、`--seconds`、`--transports`、`--protocols`选择范围 |
| `experience` | 用 `--scenarios`选择 `daily`、`mixed-slow`、`single-tcp` 或 `high-concurrency` |

传输压力默认 1 Gbps、60 秒、64 条业务流和额外 1,000 QPS DNS。两客户端的 TUN／eth0 `txqueuelen` 为 4096，业务期间 Controller 保持空闲。覆盖 TCP、UDP 和混合，纯 TCP 组合只执行适用的窗口。验收使用运行时完整 CN 正反见证，`--geoip-format metadb`用于单客户端测试。 [测量与验收](docs/validation-strategy.md)

`stress --campaign` 支持用 `--window-selection`、`--tls13-window-selection`精确指定窗口。默认跳过有效的已通过窗口。公共层改动使用 `--retest-passed` 回归受影响窗口。 `--smoke-only`用于功能前检。 [批量编排](docs/batch-orchestration.md)

## 专项入口

功能专项以 `uv run --locked python -m container_benchmark.interop.MODULE --help` 查看参数。通常提供 `--source vole=PATH`、`--binary CLI` 和 `--output PATH`。

| 功能 | 模块 |
| --- | --- |
| HTTP 改写、配置代次、ECH／GREASE／H3 旁路 | `http_processing`、`http_generations`、`http_transparency` |
| 接口／mark／代理链、功能出站、进程与订阅 | `egress_policy`、`functional_outbounds`、`process_rules`、`provider_input` |
| Controller、在线配置、DNS、前台控制 | `controller_streams`、`config_apply`、`maintenance`、`dns_stale`、`deferred_control`、`foreground_control` |
| 流式安全、SS2022 半关闭和插件 | `security_wrappers`、`ss2022_half_close`、`ss_plugins` |
| QUIC 字段、证书、UDP 与路径 MTU | `quic_clients`、`client_inputs`、`quic_socket`、`passive_pmtu`、`final_representatives` |
| TUN 及 TCP 选项 | `native_tun_network`、`tcp_options` |

- HTTP 专项保留 Linux Invoke／Free、选择性 TLS 和 CA 代次检查。CA 私钥使用临时 `0600` 文件，测试信任由客户端持有。旧 `http_pressure`、`http_experience` 和 `http_body_experience` 的参数见各模块 `--help`。 [Android HTTP JS 功能探针](fixtures/android_http_js/README.md)
- MPTCP 与 TCP Brutal 分别核验实际协商或 socket 算法。传输压力代表为 `vless-tcp-plain-mptcp` 和 `vless-tcp-tls-h2mux-brutal`。`brutal-h2mux-local-absent` 在预加载模块的环境中为 `NOT_APPLICABLE`。

## 离线检查与清理

```sh
uv run --locked container-benchmark self-test
uv run --locked ruff check .
uv run --locked ruff format --check .
```

共享依赖放 `.cache/`，单次输入、构建和日志放 `.work/`，最终结论和正式运行账本放 `conclusions/`。停止并等待本次自有资源退出后，保留结论和恢复所需记录，清理本次临时资源。实验室抓包和会话密钥只用于获授权的自有合成测试，随临时资源清理。 [资源归属与授权](AGENTS.md)

## MITM＋JS 压测结论（2026-12-02）

Linux DIRECT 与 macOS 弱网专项均使用 Core `228f823`、Linux 来宾 `7.3.7-vole-kata430` 和同一版完整 GeoData（`a2d2ba3b`）。Linux 两窗走真实 TUN，供给为 1 Gbps。

| Linux DIRECT | 有效吞吐 | UDP 丢包 | DNS 成功 | 峰值 RSS（参考） |
| --- | ---: | ---: | ---: | ---: |
| 纯 JS | 998.94 Mbps | 0% | 60,000／60,000 | 42.45 MiB |
| JS＋内置规则 | 998.37 Mbps | 0% | 60,000／60,000 | 42.90 MiB |

macOS 弱网使用真实 NE／utun 和 100 Mbps 综合供给，175 个组合各跑两窗，**350／350** 窗通过内存验收。NE 生命周期 `phys_footprint` 最高 **35.28 MiB**，出现在 `masque-h3-ip-dns::js`，门槛为 45 MiB。

逐窗结论保存在本地 `conclusions/apple-weak-228f823-summary.json` 和 `conclusions/linux-direct-final-v5/`。
