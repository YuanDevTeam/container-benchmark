# Vole 统一出口网络管理与连接复用计划 · Windows 验证交接

2026-12-13 · 临时交接文件。P0–P6 已有实现。**下一步只在专用 Windows 环境补验 Wintun 与签名 UWP**。Windows 原生链接、COM、真实双网卡切换、热替换及受控重建均为 `NOT RUN`。全量压力矩阵保持暂停。

## Windows 从这里开始

| 仓库 | 分支 | 交接基线 |
|---|---|---|
| Vole | `feat/openwrt-optimization` | [ca8932fb8759a5c110b9b6750a419b1e86e1890e](https://github.com/YuanDevTeam/Vole/commit/ca8932fb8759a5c110b9b6750a419b1e86e1890e) |
| container-benchmark | `feat/unified-stress-openwrt-25` | [0703ebf50d02ab476ddbb3c406945f66392736a5](https://github.com/YuanDevTeam/container-benchmark/commit/0703ebf50d02ab476ddbb3c406945f66392736a5) 加本次文档提交 |

先核对两边的分支和 `git rev-parse HEAD`。记录实测提交、目标架构、构建特性和签名包版本。使用受控双网卡和可从原站辨别来源的两条路径，保存切换前后的路由、接口、DNS 及会话状态。保持管理连接独立，避免影响其他应用。只向自有测试原站和协议对端发流，结束后核对本次的网络设置已恢复。

1. **原生构建与 COM**。在对应架构的 Windows 开发环境中，从 Vole 根目录运行下列命令。使用与目标一致的 `x64` 或 `arm64` 路径。先检查普通构建，再单独验证签名测试包。构建入口见 [Vole Windows 构建](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/scripts/src/vole_scripts/builds.py) 和 [测试说明](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/tests/README.md)。

   ```powershell
   uv run --project scripts --locked vole-scripts build windows --backend wintun
   uv run --project scripts --locked vole-scripts build windows --backend uwp
   $arch = 'x64'  # ARM64 机器改为 'arm64'
   python scripts/check_windows_com.py --dll "dist/windows/$arch/uwp/vole.dll"
   ```

2. **P2 Wintun**。由宿主在可执行文件目录提供同架构的官方 `wintun.dll`。覆盖两个开关均省略及四种开关组合。默认宿主管理，只有 `auto-route` 开启而自动选卡关闭时要求显式全局 `interface-name`。核对真实接口 GUID、物理源地址、接口索引、双栈路由和 DNS。验证权限不足、重名、地址冲突、半途失败及停止回滚。
3. **P3 UWP 和 P4 复用**。按[签名测试宿主说明](../fixtures/windows_uwp/README.md)与 [Windows 容器说明](windows-docker.md)准备环境。[现有矩阵入口](../src/container_benchmark/windows_uwp_host.py)限定 x64、固定 `policy.testIpv4Egress` 且关闭 `allowLocalNetwork`，可作固定路径对照。动态切网须在独立验证配置中移除固定出口，启用 `tun.auto-detect-interface`，使用 `interop-test` 签名包。跨网卡正例开启 `allowLocalNetwork`、无显式 CIDR 排除，先保持主传输 A 有效，再验证业务切到 B。覆盖排除策略、禁止局域网和固定绑定的负例。现有 x64 包不能证明 ARM64 结果，缺少对应宿主时单列为 `NOT RUN`。
4. **P5 和 P6 分开验证**。两项开关均在编译时读取。在独立的测试构建中分别设置 `VOLE_UWP_VERIFY_REPLACEMENT=1` 或 `VOLE_UWP_VERIFY_REBUILD=1`，每次使用新包版本，记录构建开关并在完成后清除。P5 先验证同一物理地址上的替换及双向唤醒。P6 从前台主动启动、非 AlwaysOn 会话开始，检查受控断开后至多一次重建，以及主动停止、崩溃、超时均不重启。详见 [UWP 签名测试包约束](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/docs/windows-vpn.md#签名测试包的切网验证)。生产默认绑定和验证开关保持原样。

逐项记录 `PASS`、`FAIL` 或 `NOT RUN`，附首跳来源、事件顺序、复用情况、中断时长、残留资源与安全回滚结果。对 x64 和 ARM64、Wintun 和 UWP 分开出结论。仅保留脱敏证据，禁止提交证书私钥、签名包、原始日志和抓包。

## 此前已验证的范围

- Windows x64 和 ARM64 的 Rust metadata 检查通过。跨目标检查没有执行 MSVC 原生链接、驱动加载或安装包激活。
- OpenWrt 25 在 Apple Container 中通过六阶段出口切换。无关 IPv6 地址变化后保留直连 DNS 的有效映射，真实出口改变后重新解析。独立 HTTP/H1 实验中 12 次带 JS 改写的请求由 3 条上游连接完成。
- 1 Gbps 定向验证共 10 窗。DIRECT、XHTTP REALITY、H3 StreamUp 两种模式共 6 窗达到默认门槛。SMux、H2Mux 共 4 窗按官方 Linux Mihomo 严格对照通过。H2Mux 的总丢包率为 8.6491% 和 9.9331%，丢包集中在上行。这些数据只代表 OpenWrt。

## 交付目标

- 同一运行会话只有一个业务出口决策者。公共 Dialer 为实际物理首跳确定出口，协议实现不各自检测网卡。Linux 与 OpenWrt 共用 Linux 后端，Wintun 与 UWP 共用 Windows 后端。
- 动态选卡时默认允许所有满足协议、身份和路由约束的复用。按机制一次覆盖全部适用组合。禁止用压测窗口名、目标 IP 或端口控制生产优化。
- 有效出口变化后，新请求不再分配到旧出口的载体。原路径仍可用时让活动流完成，失效时及时释放。已有 TCP 不承诺迁移。网络抖动不应让整个会话永久失去复用能力。
- UWP 保留两个后台进程。全信任 Session Host 决定业务出口，AppContainer Provider 持有 Windows VPN 接口、路由、系统 DNS 和主传输。允许两者使用不同的网卡，前提是对当前路由策略和唤醒路径有验证证据。

## 基线和工作边界

| 项目 | 开发起点 | 记录 |
|---|---|---|
| Vole | `feat/openwrt-optimization` · `f4b256c`，本地 main 为 `18f465c` | 保留已有 Linux 绑定复用和并发快照修改。分开记录已实现、已测、候选三种状态 |
| container-benchmark | `feat/unified-stress-openwrt-25` · `9855f60` | 测试宿主、故障注入、运行收据和结论在 benchmark。Linux 和 OpenWrt 均用 CLI 自建 TUN |
| 参考实现 | 本地 Mihomo `v1.19.35`、sing-tun `v0.4.30` | 借鉴系统通知、按目标选卡和 DNS 重置。保留 Vole 的分族选卡、防环及出口变化后的复用隔离 |

Linux 与 OpenWrt 使用 [CLI 自建 TUN 契约](mac-full-pressure.md#linux-和-openwrt-客户端)。Windows 本次只做出口与复用专项。保持产品 App、第三方源码和既定发生器负载不变。

## 统一的行为契约

### 选卡与防环

| 场景 | 路由归属 | 业务选卡 |
|---|---|---|
| Linux / OpenWrt 自建 TUN | `auto-route` 默认 true，保留策略表、原有非零 mark、私有防环 mark 和清理 | `auto-detect-interface` 默认 true，关闭后按显式接口或系统路由 |
| Linux 借用 fd | 宿主 | 保留原有宿主契约，不注入自建 TUN 策略 |
| Windows Wintun | 支持 `auto-route` 显式启用，关闭时宿主管理 | 支持自动选卡，关闭时按显式接口或宿主路由。自动捕获前必须证明物理出站能绕过自身 |
| Windows UWP | Provider 始终应用 Windows VPN 必需的路由和 DNS，保留两条 /1 及局域网、CIDR 排除策略 | 自动模式跟踪物理出口，关闭时固定本会话初始物理绑定。两种模式都要求源 IP 和接口索引 |

Wintun 两键默认关闭。UWP 默认固定绑定，显式开启自动选卡时，发布构建仍只接受主传输所在 GUID 上、经 Provider 批准的物理来源。UWP 的 `auto-route: false` 不取消系统 VPN 必需的路由和 DNS。

1. 区分 TUN 捕获范围与物理出站。保留回环例外、指定 DNS 来源与接口约束、节点覆盖全局、Linux mark、链式代理真实首跳。显式接口不可用或与强制绑定冲突时拒绝该次拨号，禁止自动退回其他网卡。
2. 自动模式按目标地址族依次检查本机地址、直连前缀和默认路由。校验候选接口在线、源地址可用、路由可达，排除本会话 TUN 和捕获路由。重叠前缀按最长匹配、系统路由优先级和稳定次序消歧。Linux 保留分族主表最低 metric，尊重现有策略路由和 mark 语义。Windows 比较路由与接口的合计 metric，以指定接口复核目标路由和源地址。
3. 在没有可用出口时，暂停对应路径的新拨号或返回明确的网络不可达错误。其他仍有效的地址族和显式路径继续工作。现有 MPTCP 约束、正文预算、TUN 队列及协议超时保持不变。

### 出口快照与生命周期

公共层放在 [Dialer](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/dialer.rs) 与 [运行时](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/runtime.rs) 之间。由运行会话拥有监控任务，Dialer 克隆共享不可变快照发布器。系统 API 留在平台适配层，不进入 netstack。

- 快照保存接口稳定身份、分族索引、地址与前缀、网关、可用状态及相关路由。每次物理拨号只取一份快照，选择、绑定、DNS 来源和复用键基于同一份数据。连接完成及归池前复验，过期的在途结果不能进入新池。
- 复用键在原有协议、节点、资源、认证、TLS、目标和代理组等约束上增加实际出口身份和路径代次。按相关接口、地址族和路径失效。无关网卡通知、相同快照、仅 IPv6 变化不应使健康 IPv4 池整体退出。A→B→A 不可复活旧代次。
- 将“停止接收新流”和“取消在途读写”拆开。仍可用的旧载体停止接受新流，及时关空闲连接，活动流按既有生命周期排空。原绑定失效时取消相关拨号、关联及失效载体。不可自动重放已提交的 HTTP 请求或 UDP 包。
- DNS 重置涵盖普通 DNS、系统和 DHCP 数据源、查询合并、缓存回写以及 DoT、DoH、DoQ、H3。防止新请求等待旧网查询或旧结果回写。保留活动 Fake-IP 映射、GeoData 和 JS 静态计划。跨 VPN 会话仅复用符合资源、身份和私密材料生命周期约束的数据。
- 启动先注册再读取并复核，避免错过变化。稳定期不逐包查路由。通知合并后重算，已确认的接口失效立即禁止新分配。监听断开、消息溢出、快照读取失败时重新同步，保留受限的按需重查兜底。Stop 等待监听、回调和在途任务退出，逆序恢复本次创建的系统资源。

## 阶段与依赖

P0 是共同前置。P1 和 P2 可并行，P2 后做 P3，P4 按公共机制一次接入并分平台验收。OpenWrt 可以在 P1 和 P4 的 Linux 路径完成后独立验证。P5、P6 在 Windows 机器上验证，受控重建不能依赖热替换一定成功。

### P0　固定契约并建立公共层

1. 盘点 [Linux 现有策略](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/platform/linux_network/native.rs)、[Windows 路由监听](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/windows/route_epoch.rs)、[绑定复用](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/outbound/bound_route.rs)、DIRECT UDP、DNS、HTTP 各层及代理载体。输出每类连接的持有者、当前复用条件、失效事件和受影响窗口。按仓库要求核对参考实现与实测瓶颈。
2. 在运行时引入统一出口选择、快照发布、绑定复验、停止新分配与强制撤销。先适配现有固定绑定和 Linux 现有选择器，保持线上行为，不同时改路由、协议参数或负载。
3. 用可控制事件序列验证双栈、并发拨号跨切换、乱序通知、旧连接归池、A→B→A、无路由恢复、Stop 竞争和无 TUN 构建边界。只检查对外行为及真实故障。

完成条件为同一会话所有拨号路径读取一致结果，过期连接无法重新入池，稳定网络无额外逐包系统调用。输出影响清单供后续复验。

### P1　Linux 和 OpenWrt 共用动态选卡

在现有 Netlink 适配层监听链路、地址和 IPv4/IPv6 路由。以事件刷新替代 1 秒缓存作为正常选卡方式，保留并发单次刷新。检查自身路由安装引发的通知、网卡索引复用和策略路由防环。保留 DNS 接管和启动失败回滚。

完成条件为隔离环境中默认出口切换、同卡换址、无路由恢复及 Stop 均可追踪。只有目标受影响时才换代。验证有线优先级改变后新连接走新出口，未受影响池保持复用，宿主网络不变。

### P2　Windows 共用网络后端与 Wintun

抽出 GUID/LUID、双栈地址和路由枚举、IP Helper 事件、目标路由校验及 WinSock 绑定。Wintun 单独负责地址、路由、DNS、防环与回收，保留宿主提供 DLL、编译互斥及不自动降级。权限、接口冲突、半途失败都须恢复现场。不得把 UWP 的 WinRT 依赖带入桌面构建。

完成条件为 Windows 桌面真实 Wintun 验证显式和自动选卡、自动路由开关、双栈、断连恢复、权限失败及正常停止。可复用路径同时覆盖直连和经网关目标。单独记录未验证项。

### P3　UWP 重新划分进程职责

| 参与者 | 职责 |
|---|---|
| 前台宿主 | 启停意图、Profile、配置和状态。退出界面不影响正在运行的 VPN |
| 全信任 Session Host | 唯一业务选卡决策者。运行 Windows 网络后端、Core、DNS、连接池和受管进程。提出系统通道需求，协调恢复 |
| AppContainer Provider | 持有 VpnChannel、提交路由和系统 DNS、管理主传输、WinRT 缓冲区与包通道。校验系统约束并报告实际状态，无逐流选卡或转发决策 |

1. 将 [当前 IPC](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/src/windows/packet_channel.rs) 中的一次性物理绑定拆为系统通道所需的绑定和业务出口快照。Provider 仍由系统激活并启动 Session Host。先完成身份和 token 校验，再由 Session Host 提交主传输候选与路由所需信息，Provider 校验并应用。保留共享包队列，控制消息带会话身份和递增序号。双方确认同一状态才允许相关新流，过期确认无效。新握手只调整包内协议，不改公开 Invoke。
2. 保留非回环的配对 UDP 唤醒、系统缓冲归还规则、超时和停止屏障。普通业务 socket 使用 Session Host 的源地址和接口绑定。发布包不开放测试专用字段，测试版双卡能力仅用于构造验证夹具。
3. 先验证主传输在 A、业务在 B，A 仍有效。比较当前和候选的实际系统路由、局域网前缀、CIDR 排除落点和 DNS。策略仍满足且双向唤醒可用时，仅发布业务新出口。无法确认则保留仍安全的旧路径或停止受影响路径并进入重建流程。

完成条件为签名 MSIX 中的双网卡切换有真实出口、双向回包、局域网和排除策略证据。必须覆盖经网关的受控目标、IPv6、前台退出和两种 `allowLocalNetwork`。现有 [私网 IPv4 测试入口](../src/container_benchmark/windows_uwp_host.py) 只能证明限定目标的固定分离。

### P4　按机制开放复用

逐类核对下列路径。已有复用直接接入统一生命周期，缺失机制先证明收益。每类修改默认覆盖全部符合条件的出站，不按组合添加分支。安全边界或协议语义不允许复用时保留原因和可观测证据。

| 机制 | 开发要点 | 验收重点 |
|---|---|---|
| HTTP/H1、HTTPS/H1、HTTPS/H2 | 移除仅因动态选卡禁止复用的判断，保留可复用响应完整性、源站和 TLS 身份 | 稳定期握手减少，切换后旧池不收新请求，已准入正文完整 |
| 外层 H2、gRPC、XHTTP、SMux、H2Mux | 检查实际载体、上下行不同首跳、并发建链、取消和排空 | 新 stream 不进入旧代，多腿连接不混用出口，持续读写无提前截断 |
| QUIC、H3、TUIC、HY2 | 区分传输会话和 UDP socket，保留协议自身跳端口与身份边界 | 跳端口与切网可区分，无串流，不依赖未验证的 QUIC 迁移 |
| DIRECT UDP、代理 UDP 和 DNS | 按实际路径隔离 socket、关联、应答来源、请求 ID、连接池和并发查询 | 晚到包不命中新关联，无重复应答、错误合并或无界积累 |
| 代理链、动态 Provider、探测与下载 | 使用真实首跳，不跨路由、用户凭据、代理组选择或资源代次误用 | 选组、更新与切网并发时仍保持旧请求语义 |

先测 DIRECT、VLESS XHTTP REALITY、历史失败的 H3 StreamUp、SMux/H2Mux，再按目录补其他实际受影响机制。记录物理建链、握手、复用命中与退出原因、CPU、吞吐、丢包及内存。稳定期验证与主动断网的故障注入分开，诊断数据不计作正式通过。JS 静态执行计划独立于物理出口，不扩展本次脚本范围。

### P5　验证 UWP 主传输热替换

在测试包内独立验证 [ReplaceAndAssociateTransport](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnchannel.replaceandassociatetransport?view=winrt-26100)。仅在现有路由和 DNS 分配仍适用时尝试。按 API 契约准备未连接的替代传输，交换配对端口，完成替换后检查双向回包、空闲唤醒、系统排除路由、实际来源与旧资源释放。成功后确认新状态。旧主传输先失效、替换失败、控制超时或状态不明确时停止受影响流量并转 P6。

不依赖官方标注未实现的 [StartReconnectingTransport](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnchannel.startreconnectingtransport?view=winrt-26100)。替换 transport 不足以证明 [启动时提交的路由和 DNS](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnchannel.startwithmaintransport?view=winrt-26100) 已更新。热替换不可靠时关闭该优化，保留独立业务切网与受控重建。

### P6　UWP 受控重建

只对明确的网络重建事件尝试。先验证全信任 Session Host 能否在原 Provider 退出后短暂存活并协调同包重新激活。按用户、包和活动 Profile 保证单实例，处理系统已自动重连的竞争，不引入常驻服务。

1. 记录仅本次有效的重建意图。销毁旧数据通道、流量关联、运行时和受管进程，等待系统确认 Disconnected。停止中、已连接时不得反复调用启动接口。
2. 核对用户意图、Profile 和配置身份，限次、有截止时间地请求 [连接原 Profile](https://learn.microsoft.com/en-us/uwp/api/windows.networking.vpn.vpnmanagementagent.connectprofileasync?view=winrt-26100)。新 Provider 重新认证并创建新的 IPC、队列、绑定和系统路由，验证完成后才报告在线。不得将旧包、旧凭据或私钥带入新会话。
3. 用户主动停止永远优先。未知 EOF、崩溃、身份不符、受管进程异常退出及超时禁止自行拉起。跨进程存活或权限不可用时，回到明确的断开状态，由系统或宿主按用户意图恢复。

完成条件包括无人值守与用户取消两条路径、无重复宿主或孤儿进程、无旧队列回灌和路由残留。必须记录重建耗时、流量中断和系统绕行风险。重建期间无法证明持续接管时，不承诺无缝或全局断网保护。

## 切网专项验收

在 benchmark 固定双出口 A/B、两个可观测的上游来源和一条持续业务流。分别记录系统事件、出口发布、物理拨号、旧池最后一次分配、原站来源和首个成功回包的时间。用持续流与新流并行区分排空和重建。先保留时间分布，不添加毫秒级门槛。

| 注入变化 | 必须看到的行为 |
|---|---|
| 无关路由增删、VPN 自身装路由、重复事件 | 稳定路径继续复用，无重复重连 |
| A 在线，B 优先级升高 | 自动模式新流按有效路径走 B，固定绑定仍走 A。原路径可用的活动流允许完成 |
| A 被拔除、原 IP 消失、相同索引被重新使用 | 失效绑定立即退出分配。明确固定 A 的普通业务不偷偷走 B。UWP 独立核对主传输和路由 |
| 只有 IPv6 路由变化、DNS 变化、A→B→A | 只失效相关路径。旧请求和旧 DNS 应答不能污染新代次 |
| 所有出口消失再恢复、切换期间用户停止 | 无回灌或错误旁路。有效网络恢复后可重新复用，用户停止后不得重启 |

## OpenWrt 矩阵恢复边界

本节仅供将来恢复 OpenWrt 时使用。原始断点和报告保存在原机器的 `conclusions/`，不随 Git 同步。Windows 验证不依赖这些文件。

- 旧断点 `ow25-matrix05/checkpoint.json` 的 SHA-256 为 `66590c9b05ee49da100fcfa3a1522a0ed878afba2fae8e1af1fe371e8bb067ce`。共 33 个通过窗和历史未达标的 H3 StreamUp 纯 JS 窗。
- 新断点 `ow25-eg2-vless-xray-xhttp-h3-h2mux/checkpoint.json` 覆盖其中 9 个历史通过窗及 H3 StreamUp 纯 JS 窗。另有 24 个历史通过窗待回归，316 个窗口未结算。
- 恢复前按 [OpenWrt 25 环境](openwrt-25.md) 和[断点逻辑](../src/container_benchmark/matrix.py)复核 Core、benchmark、二进制、输入与对端。不同平台和不同版本的证据不得直接互认。保留原始摘要，不手改断点。
- 沿用 [综合负载](mac-full-pressure.md) 和 [验收策略](validation-strategy.md)。175 组合、37 组、15 轮、350 窗，协议内每组最多 10 组合，每轮最多 5 组且最多 20 组合。纯 JS 后跑混合，1 Gbps、64 流、60 秒活动、10 秒排空、1000 QPS DNS、4 MiB 共享正文预算。默认有效吞吐 ≥800 Mbps，适用 UDP 丢包 ≤1%，OpenWrt 内存只记录。分流、来源、DNS、改写、完整性和正常退出不放宽。
- 仅普通窗未达默认性能时追加同对端官方 Linux Mihomo，沿用严格、2–9、≥10 候选的分段标准，每窗上限 20 个独立生产候选。HTTP 提前断流同版复测一次，稳定复现则先修复。仅 MPTCP 两窗关闭自动选卡，R13 核验实际协商和 Brutal 使用。轮末按机制优化，记录前后收益。成功保留文字和恢复证据，失败保留必要诊断产物。

## 交付与文档

每阶段按实际范围做格式、静态检查、显式纯内存回归及适用目标构建。涉及系统网络的证据必须来自隔离真实 TUN，切网实验只动测试环境的虚拟链路或专用 Windows 测试机，不改变开发 Mac 和其他应用的网络。Windows Wintun 与签名 UWP 独立取证，分别覆盖 x64、ARM64、COM、启动失败、停止和资源释放。未执行的平台标记为 NOT RUN，不拿其他平台结果替代。

随实现同步修订 [网络职责约束](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/AGENTS.md)、[术语](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/CONTEXT.md)、[TUN 契约](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/docs/tun-platform.md)、[Windows VPN](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/docs/windows-vpn.md)、配置和测试说明。P2 修订 [ADR 0008](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/docs/adr/0008-support-windows-wintun-beside-winrt-vpn.md) 的首版宿主管理约束。P3、P6 记录对 [ADR 0007](https://github.com/YuanDevTeam/Vole/blob/ca8932fb8759a5c110b9b6750a419b1e86e1890e/docs/adr/0007-activate-windows-session-host-from-vpn-provider.md) 激活顺序及每会话进程寿命的调整，保留 ADR 0004 的受管进程清理和 ADR 0010 的私密材料边界。仅把已落地行为写入仓库。

每个独立改动在相关检查后单独提交，使用简短英文祈使句。性能候选与验证记录分开，明确待验证平台、未通过窗口及回退点。
