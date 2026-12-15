# MITM＋JS 综合压测

Linux、macOS、Android、Windows UWP 和 OpenWrt 25 使用相同的协议目录、插件 YAML、[发生器](load-generator.md)、[容器服务端](server-containers.md)与[验收规则](validation-strategy.md)。平台适配器负责真实流量路径、进程生命周期和网络隔离。macOS 单独保留弱网内存专项。

## 运行入口

在 benchmark 根目录使用 `container-benchmark matrix`。离线查看目录不会启动任何测试资源。以下示例以 OpenWrt 25 平台为例。

```sh
uv run --locked container-benchmark matrix --platform openwrt-25 --list
uv run --locked container-benchmark matrix --help
```

运行时显式指定 Vole 源码与工作目录。根据平台准备并核验 Core、发生器、原站、协议对端和规则文件的来源与摘要。真实客户端路径、构建身份与收据必须归属同一窗口。 [OpenWrt 25](openwrt-25.md) · [macOS 测试宿主](../fixtures/macos_ne/README.md) · [Windows 容器](windows-docker.md)

Windows 普通矩阵使用 `matrix --platform windows-uwp` 和[固定出口签名宿主](../fixtures/windows_uwp/README.md)。[Windows 自动路由与动态选卡](windows-docker.md#自动路由与动态选卡专项)覆盖 Wintun 及签名 UWP，需独立取证。现有 WSL 直连结果仅适用于固定出口。

## Linux 和 OpenWrt 客户端

两个平台使用[同一 LAN 适配器](../src/container_benchmark/linux_lan.py)和生产版 Vole CLI。发生器在容器内独立网络命名空间运行，经过 veth 和策略路由进入 Core 创建的 `vole0`。CLI 自行打开 `/dev/net/tun`，启动参数和配置均不接收外部 TUN fd。两端使用相同的 MTU、DNS 劫持地址和 LAN 输入范围。

- 两端均可用 `--check-link` 单独确认 LAN 转发余量。普通窗口开启 `auto-route` 和 `auto-detect-interface`。仅 `vless-tcp-plain-mptcp` 两窗关闭自动选卡，保留自动路由与 SO_MARK，避免物理接口绑定导致 TCP 回退。第 13 轮的 MPTCP 和 TCP Brutal 均需核对客户端和对端的业务 socket。
- Ubuntu 使用 nftables，OpenWrt 使用 fw4 和 nftables。仅允许发生器访问指定的两个原站控制端口时绕过 TUN。业务流量必须经过 TUN，Core 自身的出站走 WAN。所有网络设置都限定在当前客户端容器。
- 记录 CLI 持有的 TUN、LAN 路由、双向接口及转发计数、实际队列长度和退出后的清理结果。旧 Linux 传入 fd 的检查点与当前 Linux 矩阵分开，OpenWrt 维持独立的检查点。官方 Linux Mihomo 容量对照保持自己的真实 TUN 路径。

## 负载与指标

每个组合先运行纯 JS（`js`），再运行 JS＋内置规则（`mixed`）。两窗均启用 MITM，保持 4 MiB 共享正文预算。每窗共 64 流、1 Gbps 综合供给、60 秒活动和 10 秒排空。HTTP 业务正文 64 KiB，UDP 业务载荷 1,200 B。各族在上／下行和 CN／OTHER 两个分支间等分。

| 组合 | 64 流分配 | 带宽分配 |
| --- | --- | --- |
| 168 个支持 UDP | HTTP、HTTPS/H1、HTTPS/H2、UDP 各 16 流 | 每族 250 Mbps |
| 7 个仅 TCP | HTTP 24 流、HTTPS/H1 20 流、HTTPS/H2 20 流 | 每族三分之一 |

额外叠加 1000 QPS 唯一名称 DNS，每查询期限 2 秒，走 Core 的 DIRECT 路径。使用同一 revision 的完整官方非 lite GeoSite／GeoIP，核验实际 CN／OTHER 分流。每个多端口代理组合启用前检查完整候选集合 ≤50。UDP 业务目标数按 profile 冻结。

- HTTP 请求完整提交正文后才算准入。活动边界未准入且没有原站收据的规定情形单列，其余准入前失败和已准入后的错误继续验收。GET 的请求正文为零，响应正文仍须完整改写。
- `js` 将原正文 `a` 改写为 `c`。`mixed` 先由内置规则改为 `b`，脚本验证该阶段后改写为 `c`。按原始 URL 匹配，独立原站收据和接收端验证实际正文。
- UDP 丢包率以实际发送为分母，接收端校验来源、内容和唯一交付。未发送单列。固定排空期内完成的在途发送按实际计数，活动期后的接收不计吞吐。
- 默认有效吞吐 ≥800 Mbps，计活动期内完成验证的 HTTP 改写和唯一有效 UDP 字节。适用的加权 UDP 丢包 ≤1%。整个 macOS NE 进程的 `phys_footprint` 峰值 ≤45 MiB。
- 正文完整性、TLS／ALPN、实际发送的 DNS 交付、分流、原站封账、对端身份与健康以及 Stop／destroy／join 分开验收。原生 HY2 跳跃使用官方对端，已有 nft 端口包计数只作诊断，缺少同一实际连接的跨端口业务证据时判定为 UNKNOWN。

Apple Container 的原生 HY2 跳跃正式窗可启用 `--hy2-hop-witness`，签名 NE 须使用含 `interop-test-hy2-hop` 的 Core。原站的有效 UDP ACK 须唯一归属同一认证连接的端口时段，并有该端口重定向前计数增加。至少两个端口各有一份有效证据。Mihomo 对照前封账。

真实 utun 正式窗把原站的活动开始、活动结束和排空结束映射到 Mac 单调时钟。各边界须落在计划时刻前后 62.5 ms。可用邻近探针独立验证各边界，完整且重合的首尾校准区间可补足探针尚缺的一侧界限。

## macOS 弱网内存专项

仅在 macOS 上执行。使用相同的 175 个组合、37 组、15 轮、350 个窗口，独立记录版本和断点。每窗供给 100 Mbps、64 流和 100 QPS DNS。先运行 20 秒正常负载，接着同时启用 60 秒链路整形和应用慢读，恢复正常供给 30 秒，最后排空 10 秒。

整形限于自有容器内的本窗业务地址、协议及端口。PROXY 上行合计 30 Mbps，下行合计 60 Mbps。DIRECT 的 CN 和 OTHER 原站各为上行 15 Mbps、下行 30 Mbps。双向单程附加 40±10 ms 延迟，各以冻结种子模拟 0.5% 丢包。指定慢读流暂停 2 秒后按 32 KiB/s 读取。

核对真实 utun、分阶段整形及慢读生效、同一 NE 进程最终内核读数和正常回收。唯一性能门槛为生命周期 `phys_footprint` 峰值 ≤45 MiB。吞吐、HTTP、UDP、DNS 和恢复情况随结果记录，不追加 Mihomo 对照。

## Linux Mihomo 协议容量参考

普通窗未达到默认性能时，先结束并结算 Vole，保留原站、DNS 与协议对端，使用独立的 Linux 真实 TUN 客户端运行官方稳定版 Mihomo。保持窗口、节点和供给一致，记录客户端平台差异、产物、发生器和输入身份。Mihomo 关闭 MITM 和 JS。

原始容量采用 `mihomo-raw-delivery-v1`，统计实际发送和接收载荷，包括部分传输。UDP 丢包为 `max(0, 1 - received / sent)`。未发送量另记，全部未发送时丢包率不可用。固定排空期收发计入交付比例，吞吐仅计活动期实际接收。载荷内容、交付完整性、DNS 回答正确性和发送配额完成情况均不参与对照判定。

参考资格使用 `mihomo-actual-io-v1`，要求实际收发计数、窗口、分流、真实 TUN、官方程序及正常封账和清理证据。严格及后续阶段的相对门槛按[验收策略](validation-strategy.md#普通矩阵)分别计算。

## 计划与断点

[轮次表](../src/container_benchmark/matrix_schedule.py)将完整目录按协议分组，每组不超过 10 个组合，每轮不超过 5 组、20 个组合。先生成完整目录及稳定编号，再按 `--round`、`--group`、`--profile` 或 `--mode` 筛选。用 `--all-rounds` 覆盖全量。Windows 第 13 轮保留 4 个平台不支持的位置，其余平台核对真实 MPTCP 与 TCP Brutal。

组首先做有限前检。DIRECT 和 `vless-xhttp-reality` 的两种改写模式构成启动基线，合格的正式结果计入 350 窗。前检、容量对照和同版本复测不增加正式窗口数。轮内先跑基线，轮末再集中处理未通过的窗口。断流复测、候选计数及公共改动复验见[复测与优化](validation-strategy.md#复测与优化)。

用 `--resume` 从上次保存的剩余精确窗口继续。核对平台、场景、判定版本、窗口身份、构建和对端后，只复用仍有效的通过结果。平台、普通矩阵和弱网分别记账。成功后先确认进程、路由和资源均已回收，再清理临时产物，保留结论与恢复所需记录。

自动捕获、切网、故障注入及恢复诊断单独记录，不计入 350 个正式窗、生产候选次数或 Linux Mihomo 容量对照。Windows 固定出口和动态出口的收据与断点分开保存。仅在普通性能窗未达默认门槛时运行同窗对照。

## 主机隔离

macOS 从自有容器的 NAT 网桥发现业务接口，并核验原站实际看到的 DIRECT 和 PROXY 来源。NE 的 IPv4 捕获只包含本窗业务和测试 DNS 地址。上游与控制连接走原出口，宿主默认路由、系统 DNS、代理和其他应用网络保持原配置。测试域名和 CA 由发生器私有使用。复用已签名的测试 App ID 和扩展 ID，结束后断开测试 VPN 并清理本窗材料，保留测试 App 和 VPN 配置。

官方 TUIC v2.0.0 在 ACL 前拒绝私网目的地址。Apple Container 的专用对端来宾先安装只允许两路原站各自业务端口及监听会话回包的出口规则，再启用私网原站访问。TUIC 本身继续拒绝回环及 ACL 未声明的目标。该设置随专用来宾结束。

Apple Container 的 `ss-rust-eih-aes128` 使用官方 `ssserver --worker-threads 1`，关闭该对端的多 worker UDP 接收汇聚。运行回执核验实际进程参数，Vole 与同窗 Mihomo 对照共用该对端。
