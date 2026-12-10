# MITM＋JS 综合压测

Linux 和 macOS 共用负载、插件 YAML、原站和业务验收。两端均使用[容器服务端](server-containers.md)。Linux 客户端运行 Release Vole CLI 并借用网络命名空间中的真实 TUN fd。macOS 使用独立的 Network Extension（NE）进程和真实 utun。 [macOS 测试宿主](../fixtures/macos_ne/README.md)

## 运行入口

- **Linux** 用 `python -m container_benchmark.linux_compound --list` 离线列出目录。用 `--build all --source vole=PATH --root PATH --image REF` 生成 Core、发生器和原站构建记录。正式运行同样提供源码和镜像，另用新工作目录及 `--core-build`、`--driver-build`、`--origin-build`、`--assets` 和 `--revision`。
- **macOS** 用 `macos_ne_host_build` 构建签名测试宿主，用 `native_load_generator_build` 构建 Release 负载发生器 `vole-load-generator`。向 `macos_ne_direct` 提供 `--source PATH`、`--root PATH`、`--host PATH`、`--ne-build PATH`、`--generator-build PATH`、`--origin PATH`、`--assets PATH`、`--revision REV` 和 `--apple-container-image REF`。镜像为冻结的 ARM64 Apple Container 预制镜像，原站与对端均为匹配架构的 Linux 程序。原站可通过 Linux 入口的 `--build origin` 构建。

两端默认测 DIRECT 的 `js` 和 `mixed` 两窗。用 `--mode` 选择单窗，用 `--profile` 选择代理组合并配套提供 `--peer-artifacts`。macOS 的 `--preflight-only` 只执行有限预检。Linux 独立核验 Core 与发生器的可执行文件、PID 和 TUN 流量，记录峰值 RSS，正式结论写入 `conclusions/<运行目录名>/`。

macOS 发生器使用夹具清单的 Release profile。构建器从 Cargo 子进程环境移除继承的 profile 和编译器覆盖。

## 负载与指标

每个 profile 分别执行纯 `js` 与 `mixed`（原生规则后再执行 JS）。两种模式均开启 MITM 与 JS，使用 1 Gbps 综合供给、64 条流、60 秒活动及固定 10 秒排空。HTTP 请求和响应覆盖完整 64 KiB 正文，按上／下行、CN 命中／未命中等分。

| profile | 64 流分配 | 带宽分配 |
| --- | --- | --- |
| 支持 UDP | HTTP、HTTPS/H1、HTTPS/H2、UDP 各 16 流 | 每族 250 Mbps |
| 仅 TCP | HTTP 24 流、HTTPS/H1 20 流、HTTPS/H2 20 流 | 每族三分之一 |

额外叠加 1000 QPS 唯一名称 DNS，每查询期限 2 秒，走 Core 的 DIRECT 路径。使用同一 revision 的完整官方非 lite GeoSite／GeoIP，核验实际 CN／OTHER 分流。每个多端口代理组合启用前检查完整候选集合 ≤50。UDP 业务目标数按 profile 冻结。

- HTTP 请求完整提交正文后才算准入。活动边界未准入且没有原站收据的规定情形单列，其余准入前失败和已准入后的错误继续验收。GET 的请求正文为零，响应正文仍须完整改写。
- `js` 将原正文 `a` 改写为 `c`。`mixed` 先由内置规则改为 `b`，脚本验证该阶段后改写为 `c`。按原始 URL 匹配，独立原站收据和接收端验证实际正文。
- UDP 丢包率以实际发送为分母，接收端校验来源、内容和唯一交付。未发送单列。固定排空期内完成的在途发送按实际计数，活动期后的接收不计吞吐。
- 默认有效吞吐 ≥800 Mbps，计活动期内完成验证的 HTTP 改写和唯一有效 UDP 字节。适用的加权 UDP 丢包 ≤1%。整个 macOS NE 进程的 `phys_footprint` 峰值 ≤45 MiB。
- 正文完整性、TLS／ALPN、实际发送的 DNS 交付、分流、原站封账、对端身份与健康以及 Stop／destroy／join 分开验收。原生 HY2 跳跃使用官方对端，已有 nft 端口包计数只作诊断，缺少同一实际连接的跨端口业务证据时判定为 UNKNOWN。

Apple Container 的原生 HY2 跳跃正式窗可启用 `--hy2-hop-witness`，签名 NE 须使用含 `interop-test-hy2-hop` 的 Core。原站的有效 UDP ACK 须唯一归属同一认证连接的端口时段，并有该端口重定向前计数增加。至少两个端口各有一份有效证据。Mihomo 对照前封账。

真实 utun 正式窗把原站的活动开始、活动结束和排空结束映射到 Mac 单调时钟。各边界须落在计划时刻前后 62.5 ms。可用邻近探针独立验证各边界，完整且重合的首尾校准区间可补足探针尚缺的一侧界限。

## macOS 弱网内存专项

`macos_ne_direct --weak-kernel PATH --apple-container-image REF --all-rounds` 使用独立的弱网工作负载。沿用协议目录和六轮顺序，首轮包含 DIRECT 的两种改写模式。每窗 100 Mbps、64 流和 100 QPS DNS。20 秒干净活动后同时启用链路整形与应用慢读，60 秒后恢复，继续供给 30 秒并排空 10 秒。

整形限于自有容器内的本窗业务地址、协议及端口。PROXY 使用上行 30、下行 60 Mbps。DIRECT 的 CN 和 OTHER 原站各为上行 15、下行 30 Mbps。双向单程附加 40 ms，抖动 ±10 ms，各以冻结种子模拟 0.5% 丢包。

窗口以真实 utun、分阶段整形／慢读、正常清理和同一 NE 进程的最终内核读数确认可测性。唯一验收指标为生命周期 `phys_footprint` 峰值 ≤45 MiB。HTTP、UDP、DNS、吞吐、资源观察和恢复情况随结果记录。弱网结论独立存储，已通过窗可从同一锁定输入的断点恢复。

## Linux Mihomo 协议容量参考

macOS 入口同时提供 `--reference-build` 和 `--reference-image` 可启用对照。默认性能失败且 macOS 窗口正常停止、原站封账后，复用本窗原站和对端运行 Linux 真实 TUN。使用官方稳定 Mihomo 直接转发载荷。Mac 与 Linux 构建共用 Rust 负载源码及 h2 来源，分别记录平台、二进制、驱动和输入身份。

原始容量采用 `mihomo-raw-delivery-v1`，统计实际发送和接收载荷，包括部分传输。UDP 丢包为 `max(0, 1 - received / sent)`。未发送量另记，全部未发送时丢包率不可用。固定排空期收发计入交付比例，吞吐仅计活动期实际接收。内容、交付完整性、DNS 回答与发送配额完成情况作为诊断。

参考资格使用 `mihomo-actual-io-v1`，要求实际收发计数、窗口、分流、真实 TUN、官方程序及正常封账和清理证据。匹配参考的初期门槛为 `min(800, Mihomo Mbps)` 和 `max(1%, Mihomo UDP 丢包率)`。精确窗口满足严格阶段结束条件后，才使用 40% 相对比例，门槛分别为 `min(800, 0.6 × Mihomo Mbps)` 和 `max(1%, min(100%, 1.4 × Mihomo UDP 丢包率))`。Vole 的完整性、改写、DNS、内存和生命周期规则继续独立生效。

## 计划与断点

```sh
uv run --locked python -m container_benchmark.mac_full_campaign --list
```

按协议连续分组，每组最多 10 个组合，每轮最多 5 组串行。VLESS XHTTP/H3＋SMux 放在 VLESS 末组。批量执行使用 `--all-rounds`、`--round N` 或等同 `--round 1` 的 `--first-round`。常规批次排除 DIRECT，各组首窗单独预检。正式测量前须登记当前构建的 DIRECT 两窗 P0。

`--resume-from` 沿用同一队列及冻结输入的通过结果。可用 `--start-at PROFILE::MODE` 指定起点，或通过 `--window-selection PATH` 的 JSON 数组显式选择待测或受公共层修改影响的窗口。两者互斥。正式窗口出现 HTTP 提前终止时用相同配置复测一次，再次提前终止时停止本轮。前检、执行有效性和隔离异常也会停止本轮。

## 主机隔离

macOS 从自有容器的 NAT 网桥发现业务接口，并核验原站实际看到的 DIRECT 和 PROXY 来源。NE 的 IPv4 捕获只包含本窗业务和测试 DNS 地址。上游与控制连接走原出口，宿主默认路由、系统 DNS、代理和其他应用网络保持原配置。测试域名和 CA 由发生器私有使用。复用已签名的测试 App ID 和扩展 ID，结束后断开测试 VPN 并清理本窗材料，保留测试 App 和 VPN 配置。

官方 TUIC v2.0.0 在 ACL 前拒绝私网目的地址。Apple Container 的专用对端来宾先安装只允许两路原站各自业务端口及监听会话回包的出口规则，再启用私网原站访问。TUIC 本身继续拒绝回环及 ACL 未声明的目标。该设置随专用来宾结束。

Apple Container 的 `ss-rust-eih-aes128` 使用官方 `ssserver --worker-threads 1`，关闭该对端的多 worker UDP 接收汇聚。运行回执核验实际进程参数，Vole 与同窗 Mihomo 对照共用该对端。
