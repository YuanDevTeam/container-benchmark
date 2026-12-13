# Windows / Docker Desktop

Windows 宿主用 Python／uv 编排 Docker Desktop 的本地 `desktop-linux` Linux 引擎。Docker 使用与 Windows 宿主匹配的 Linux 架构。Go 用于构建 Linux 合成原站及 IPvlan 辅助程序，UWP 流量发生器使用 Rust 和 Cargo。

在 benchmark 根目录可以列出互通用例并运行离线检查。

```powershell
uv run --locked container-benchmark matrix --help
uv run --locked container-benchmark matrix --platform windows-uwp --list
uv run --locked container-benchmark interop --list
uv run --locked container-benchmark self-test
```

## 通用 Linux 容器压测

通用编译和负载运行使用预制 Ubuntu LTS 镜像。提供明确的 Vole 源码绝对路径，例如 `--source vole=D:/work/vpn/Vole/Vole`。benchmark 在获取输入前确认 Docker context 对应本地 Linux 引擎，按原生架构冻结镜像并读回资源限额（编译容器 5 CPU／16 GiB，运行容器 5 CPU／4 GiB）。 [共享依赖镜像](prepared-image.md)

设置 `BENCHMARK_DOCKER_KERNEL_MANIFEST` 指向冻结清单，完成 Docker Desktop 共享 VM 的内核前检。通用负载使用带工程标签的 Docker bridge NAT，核对 masquerade 与 MTU 1500。真实 TUN 场景通过 `/dev/net/tun` 和所需网络能力在隔离容器内运行。按准确的 owner 标签核对停止和清理结果。 [内核清单与运行态验证](kernel-environment.md#windows--docker-desktop)

## UWP 综合压测

Windows UWP、Linux、macOS、Android 与 OpenWrt 使用相同的目录、验收门槛、协议对端与 Linux Mihomo 对照。[签名宿主与正式窗示例](../fixtures/windows_uwp/README.md) 使用固定出口，覆盖普通矩阵。自动路由和双网卡切换另行验证。

- `LinuxGuest(..., ipvlan_addresses=...)` 通过 [uwp_docker_ipvlan.go](../fixtures/interop/uwp_docker_ipvlan.go) 与 [windows_uwp_docker_net.py](../src/container_benchmark/windows_uwp_docker_net.py) 在 `--network none` 的受控容器内接入 IPvlan L2 地址（`172.24.63.248`／`.249` 为双业务原站与 DNS，`.250` 为协议对端，`.246` 为 Linux 对照客户端），直接驱动共享的 `mac_full_runtime.Origin` 与 `mac_full_peer.serving` → `pressure_peers.PeerLab`，覆盖全量 175 个协议组合。
- 默认性能未达标（有效吞吐低于 800 Mbps 或适用 UDP 丢包率高于 1%）时，通过共享 `mac_full_runtime._maybe_reference(..., ipvlan_addresses=(REFERENCE,))` 与 `mac_full_linux_reference` 在同原站、同对端下运行真实 Linux TUN + 官方 Mihomo 对照。 [容量参考口径](mac-full-pressure.md#linux-mihomo-协议容量参考)
- Windows 适配器负责签名 UWP VPN 生命周期、路由和 DNS 前检与复原、Caddy mTLS 应用沙箱凭据租约、发生器调用与 HY2 端口跳转收据。目录与检查点使用[统一轮次](../src/container_benchmark/matrix_schedule.py)，15 轮、37 组、350 窗。第 13 轮 MPTCP 与 TCP Brutal 的 4 窗保留编号。[统一断点](../src/container_benchmark/matrix.py) 写 `UNSUPPORTED`，底层单窗入口返回 `PLATFORM_UNSUPPORTED`。

各阶段的默认门槛、优化候选与对照规则见[测量与验收](validation-strategy.md)，对端规则见[服务端选择](server-selection.md)。

### 候选阶段与断点

`matrix --platform windows-uwp` 已将 `--stage` 传到 [Windows 执行器](../src/container_benchmark/windows_uwp_compound.py)和[最终结算](../src/container_benchmark/mac_full_runtime.py)。恢复普通矩阵后，可在原有完整执行参数上追加 `--profile direct --mode js --stage <stage.json>`，换成需要评估的精确窗口。文件为 [CandidateLedger.policy](../src/container_benchmark/mac_full_rounds.py) 从同窗已绑定的清单生成的公开 JSON。未传时沿用默认及严格对照门槛。

- 仅接受单个受支持的正式窗。列表、构建、前检专用及断点管理操作不能附带阶段。调度产生的组前检不带阶段，正式窗和同次断流复测使用同一份候选证据。
- 启动前核对窗口、负载版本、独立生产改动、构建、已关闭的完整测量收据和审计摘要。2–9 个候选须显式记录提前结束严格阶段的理由，满 10 个候选自动放宽。每窗上限仍为 20 个。详见[验收口径](validation-strategy.md#普通矩阵)。
- 结算时用实际输入和对照环境重算 `scopeSHA256`，并核对 Windows 实测的 `environmentIdentity`。阶段与实测范围不符时按正常流程保存报告、检查清理，记录 `INVALID_STAGE` 并拒绝入账。查看 `public-report.json` 中的 `acceptance.stage`、`acceptance.performance` 和 `acceptanceManifest.comparisonContext`。断点用 `stageSHA256` 绑定正式窗的阶段内容，更换同路径文件也会重新判定，已有合格前检可复用。

[离线回归](../tests/test_windows_stage.py)覆盖分段结算和恢复。历史报告保留当时的判定，未重算 195 账本。

## 自动路由与动态选卡专项

入口见 [Windows 双出口功能验证](../fixtures/windows_egress/README.md)，顺序见[切网专项验收](2026-12-13-vole-egress-and-reuse.md#切网专项验收)。`uv run --locked python -m container_benchmark.windows_egress --list` 只列场景，输出 `NOT RUN`。Wintun 和签名 UWP 分别实测。`matrix` 没有 Wintun 平台，`--check-egress` 仍仅供 OpenWrt 25 使用。

| 环节 | 固定出口 UWP 矩阵 | 双出口专项 |
| --- | --- | --- |
| 构建与配置 | [x64 测试包](../fixtures/windows_uwp/build.ps1)带互通特性。[输入](../src/container_benchmark/mac_full_inputs.py)使用 MTU 1400，两个网络开关均关闭 | 使用 Wintun 原生宿主或 `build.ps1 -Egress` 构建的独立签名 x64 包 `Vole.Egress.Dev`，后者使用 `ffi,windows-uwp`。主场景两个开关均开启 |
| 流量入口 | [Python](../src/container_benchmark/windows_uwp_host.py) 与 [C++](../fixtures/windows_uwp/Matrix.cpp) 固定 `testIpv4Egress`、`captureOnlyDestinations`，关闭 LAN 直出，限定 VPN `/32` 并拒绝分拆默认路由 | [独立宿主](../fixtures/windows_egress/Egress.cpp)用 `vole-egress.exe start <privateIPv4>` 捕获指定私网目标，保留 VPN DNS，允许 LAN，省略互通测试字段。用 `status` 查询，结束用 `stop`。仅覆盖 IPv4 DIRECT |
| 拓扑 | [当前前检](../src/container_benchmark/windows_uwp_lab.py)要求同一 WSL 直连接口，测量期间接口须保持不变 | 两张卡均须能经默认网关访问同一个非直连的自有容器目标。管理通道独立。VMware 双以太网与实机有线加 Wi-Fi 分开记录 |
| 证据 | [发生器](../fixtures/native_load_generator/src/scoped.rs)的业务绑定 TUN，`physicalInterfaceIndex` 对应控制连接 | [观察器](../src/container_benchmark/windows_egress.py)关联未绑接口的探测连接、TUN 选路、Core 新 socket 的源地址和端口、接口身份及对端回包。系统 DNS 劫持和自动恢复另取证 |

**当前阶段的[自动切换专项](../fixtures/windows_egress/README.md#独立-ubuntu-虚拟机与自动切换)使用另一台电脑上的 Ubuntu 虚拟机。** 对端直接运行原生回显服务，Windows 使用 Wintun CLI 或签名的 `Vole.BindingProbe.Dev`。执行 `uv run --locked python -m container_benchmark.windows_egress_auto --list` 可离线查看场景。默认保持有线在线。需要 Wi-Fi 主传输时可加 `--anchor b --manual-cable`，按提示拔插原有线网卡，确认双卡恢复后再由助手控制 Wi-Fi 失效。专用前缀与默认网关路径分别留证。此低频专项不依赖 Docker Desktop，不改变上表中的普通矩阵或外部控制观察器。专用前缀路径[16 项按各自标准通过](../fixtures/windows_egress/README.md#跨机实测结果)。双断、195 账本和全量压测继续暂停。

**普通 `-Egress` 包会向 Windows 分配系统 DNS。** 仅在专用隔离主机执行，开始前记录基线，结束后恢复原优先级并核对路由、DNS、Profile 和旧资源。真实 IP Helper 枚举及无发包 Winsock 绑定、真实 TUN 启动、远端端到端切换、自动恢复分别出结论。缺少实测时记 `NOT RUN`。专项不写普通矩阵断点，也不触发 Mihomo 容量对照。
