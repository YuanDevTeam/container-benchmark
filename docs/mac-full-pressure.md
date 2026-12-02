# MITM＋JS 综合压测

macOS 综合压力使用独立的包隧道 Network Extension（NE）进程和真实 utun。原站、DNS 后端与协议服务端运行在自有 Linux VM。P0 使用常规 Packet Tunnel App Extension，沿用 VoleVPN macOS 的 Bundle ID 和自动签名。 [测试宿主](../fixtures/macos_ne/README.md) · [VM 服务端](server-vm.md)

Linux 入口 `python -m container_benchmark.linux_compound` 共用负载、插件 YAML、原站和业务验收。它使用正常 Release Vole CLI，在自有来宾内借用网络命名空间中的真实 TUN fd。`--list` 离线列出共用目录。`--build all --source vole=PATH --root PATH --image REF` 生成 Core、发生器和原站的构建记录，也可按组件单独构建。正式运行提供 `--core-build`、`--driver-build`、`--origin-build`、`--assets` 和 `--revision`。Core、发生器、原站和 GeoData 在两窗间冻结。默认运行 DIRECT 的 `js` 和 `mixed`，也可通过 `--mode` 单独选择。

Linux 核验运行中 Core 和发生器的实际可执行文件、PID 和真实 TUN 流量。Core 的 DIRECT DNS 上游指向本窗的 CN Linux 原站，由原站按来宾来源、查询序号和回包计数独立封账。峰值 RSS 随结论记录。正式结论写入 `conclusions/<运行目录名>/`，通过窗清理运行中间文件。Linux 原始传输压力和 Mihomo 容量参考保持各自入口和指标。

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

Apple Container 的两个原生 HY2 跳跃组合可由 `--hy2-hop-witness` 为正式窗启用取证。测试 App 的构建记录需指明实际 Core 档案包含非默认的 `interop-test-hy2-hop`。同一 Mac 的现有 UDP 上行业务 ACK 和 NE 路径事件共用单调时钟。只有验证通过的首个原站 ACK 完整落在同一已认证连接、可唯一归属的物理端口时段，并且该端口在 Mac 窗口内的重定向前计数增加，才计为该端口的业务样本。至少两个端口需归属于同一连接。端口计数在 Mihomo 对照前封账。公开结果仅保留样本计数、取证方式和判定。

真实 utun 正式窗以两座原站的启动时钟区间安排负载。在活动开始、活动结束和排空结束附近，发生器用独立线程读取原站单调时钟，把原站声明和封账记录中的各个边界映射到 Mac 的时间区间。双网卡拓扑下，这些探针和收尾时钟采样走 Host Only 管理网卡的 SSH 转发，业务流量沿用桥接网卡。每个边界区间需落在计划时刻前后一个负载节拍分段内，即 62.5 ms。首尾偏移区间分离时可以独立验证各个边界。探针已提供一侧界限时，允许以完整且重合的首尾校准区间与临近样本交叉核对，补足另一侧。吞吐仍以各接收端实际记录的 60 秒活动期有效字节计算，收发完整性和排空要求照常验收。

## macOS 弱网内存专项

`macos_ne_direct --weak-kernel PATH --apple-container-image REF --all-rounds` 使用独立的弱网工作负载。沿用协议目录和六轮顺序，首轮包含 DIRECT 的两种改写模式。每窗 100 Mbps、64 流和 100 QPS DNS。20 秒干净活动后同时启用链路整形与应用慢读，60 秒后恢复，继续供给 30 秒并排空 10 秒。

整形限于自有 Linux 来宾的虚拟接口和本窗业务地址、协议及端口。PROXY 使用上行 30、下行 60 Mbps。DIRECT 的 CN 和 OTHER 原站各分配上行 15、下行 30 Mbps，各自持有额度。双向单程附加 40 ms，抖动 ±10 ms，各以冻结种子模拟 0.5% 丢包。管理与测试 DNS 路径保持独立。

窗口以真实 utun、分阶段整形／慢读、正常清理和同一 NE 进程的最终内核读数确认可测性。唯一验收指标为生命周期 `phys_footprint` 峰值 ≤45 MiB。HTTP、UDP、DNS、吞吐、资源观察和恢复情况随结果记录。弱网结论独立存储，已通过窗可从同一锁定输入的断点恢复。

## Linux Mihomo 协议容量参考

`--reference-on-failure` 显式开启。默认性能失败且 Mac owner 正常关闭、原站已封账时，在相同 owned origin／peer 上追加 Linux 真实 TUN 参考。使用官方稳定 Mihomo，通过原文处理测量容量。Mac 与 Linux 构建绑定共同 Rust 发生器及 h2 来源，分别记录平台、二进制、驱动和输入身份。

原始容量采用 `mihomo-raw-delivery-v1`，统计实际发送和接收载荷，包括部分传输。UDP 丢包为 `max(0, 1 - received / sent)`。未发送量另记，全部未发送时丢包率不可用。固定排空期收发计入交付比例，吞吐仅计活动期实际接收。内容、交付完整性、DNS 回答与发送配额完成情况作为诊断。

参考资格使用 `mihomo-actual-io-v1`，要求实际收发计数、窗口、分流、真实 TUN、官方程序及正常封账和清理证据。匹配参考的初期门槛为 `min(800, Mihomo Mbps)` 和 `max(1%, Mihomo UDP 丢包率)`。精确窗口满足严格阶段结束条件后，才使用 40% 相对比例，门槛分别为 `min(800, 0.6 × Mihomo Mbps)` 和 `max(1%, min(100%, 1.4 × Mihomo UDP 丢包率))`。Vole 的完整性、改写、DNS、内存和生命周期规则继续独立生效。

## 计划与断点

```sh
uv run --locked python -m container_benchmark.mac_full_campaign --list
```

按客户端代理协议分组，同一协议的组连续编排。VLESS XHTTP/H3＋SMux 单独成组，排在 VLESS 组的末尾。每组最多 10 个组合，每轮最多 5 组串行。正式测量前登记当前构建的 DIRECT 两窗 P0，通过有限预检后仍需完成正式窗口。轮末保存与当前源码、NE 构建、真实 utun 路径、发生器、对端和输入绑定的断点；公共层改动明确登记受影响的已通过窗口。历史模拟结果保留当时的运行身份。

## 主机隔离

NE 的 IPv4 捕获仅包含本轮专用的合成业务地址及显式测试 DNS 地址。上游和控制连接走原出口。保持宿主默认路由、系统 DNS、代理、既有 VPN 和其他应用网络策略；测试域名和 CA 由测试发生器私有使用。确认设置前后默认网络路径一致，发现冲突或清理未完成时停止推进。ChatGPT 等应用的连接与正文不进入测试采集范围。

`macos_ne_host_build` 以显式 Core 静态库构建和签名测试 App，`macos_native_client_build` 通过当前 Core 的 Cargo.lock 构建原生 socket 发生器。`macos_ne_direct` 接收两份构建记录、Linux 原站程序、固定 GeoData 和 VM 配置。`--vm-config` 支持独立管理网卡，也支持异机单网卡桥接。后者通过 DHCP 地址管理与采样，校验管理地址保留物理路由，并按 SSH 发现的来宾架构选取原站及对端。旧配置通过 `--management-config` 单独提供管理地址。可省略 `--physical-interface`，由第一个原站的路由发现业务接口。`--preflight-only` 只执行有限 P0 窗口。Apple 签名和系统授权由本机 Xcode 及 Network Extension 提供。[VM 配置](server-vm.md#网络和输入)

用 `--mode js` 或 `--mode mixed` 单独执行指定模式的预检和正式测量。始终复用同一个签名测试 App ID 和扩展 ID。升级时在原安装路径覆盖同一签名身份。测完断开测试 VPN 并清理当窗材料，保留测试 App 和 VPN 配置供后续复用。

PROXY 用独立的 VM IPv4 监听地址发布代理，VM 内代理命名空间的私网 IPv4 作为两个原站的预期业务来源。代理监听入口走有线网卡，独立管理地址保持原 Host Only 路由。用 `--profile vless-xhttp-reality --preflight-only --mode js` 单独校验来源和分流。批量执行使用 `--all-rounds`、`--round N` 或等同 `--round 1` 的 `--first-round`。队列排除 DIRECT，并在每个剩余组首窗做有限预检。

需要 Apple Container 对照时，用 `--apple-container-image REF` 选择已验证的 ARM64 预制镜像，并提供同架构原站和官方对端。两处原站及所选代理各使用独立来宾，Mac 自动校验业务 IP 位于自有 benchmark NAT 网桥。DIRECT 原站校验 Mac 网桥地址，PROXY 校验代理来宾地址。管理与时钟探针使用网桥上的限定连接，负载继续经过真实 utun。

官方 TUIC v2.0.0 在 ACL 前拒绝私网目的地址。Apple Container 的专用对端来宾先安装只允许两路原站各自业务端口及监听会话回包的出口规则，再启用私网原站访问。TUIC 本身继续拒绝回环及 ACL 未声明的目标。该设置随专用来宾结束。

Apple Container 的 `ss-rust-eih-aes128` 使用官方 `ssserver --worker-threads 1`，关闭该对端的多 worker UDP 接收汇聚。运行回执核验实际进程参数，Vole 与同窗 Mihomo 对照共用该对端。

正式测量有效且已恢复隔离时，遇到 HTTP 提前终止先保存首窗，再用相同配置在独立目录复测一次。逐窗摘要保留复测结果和首窗记录。复测仍提前终止时登记为重复断流，在下一窗前停下定位。复测无提前终止时按原门槛评估，首次断流记录保留。前检、执行有效性和隔离异常立即停止。其余未通过窗口在轮末集中处理。

`--resume-from` 要求原队列、构建和冻结输入一致，沿用已通过行并重试待测和未通过行。`--start-at PROFILE::MODE` 从选中队列内的精确窗开始，记录略过的前缀。构建或目录变化后可以使用 `--window-selection PATH`，用 JSON 数组显式选择本轮待测和回归的 `PROFILE::MODE`，归档结果保留原输入身份。两种选择方式互斥。提供官方 `--peer-artifacts` 并在每窗校验所需对端的实际摘要。使用 `--reference-build` 和 `--reference-image` 为默认性能未达标的窗口启用 Linux Mihomo 对照。
