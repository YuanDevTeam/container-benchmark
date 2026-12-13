# Windows / Docker Desktop

Windows 宿主用 Python／uv 编排 Docker Desktop 的本地 `desktop-linux` Linux 引擎。Docker 使用与 Windows 宿主匹配的 Linux 架构。Go 用于构建 Linux 合成原站及 IPvlan 辅助程序，UWP 流量发生器使用 Rust 和 Cargo。

在 benchmark 根目录可以列出互通用例并运行离线检查。

```powershell
uv run --locked container-benchmark matrix --help
uv run --locked container-benchmark interop --list
uv run --locked container-benchmark self-test
```

## 通用 Linux 容器压测

通用编译和负载运行使用预制 Ubuntu LTS 镜像。提供明确的 Vole 源码绝对路径，例如 `--source vole=D:/work/vpn/Vole/Vole`。benchmark 在获取输入前确认 Docker context 对应本地 Linux 引擎，按原生架构冻结镜像并读回资源限额（编译容器 5 CPU／16 GiB，运行容器 5 CPU／4 GiB）。 [共享依赖镜像](prepared-image.md)

设置 `BENCHMARK_DOCKER_KERNEL_MANIFEST` 指向冻结清单，完成 Docker Desktop 共享 VM 的内核前检。通用负载使用带工程标签的 Docker bridge NAT，核对 masquerade 与 MTU 1500。真实 TUN 场景通过 `/dev/net/tun` 和所需网络能力在隔离容器内运行。按准确的 owner 标签核对停止和清理结果。 [内核清单与运行态验证](kernel-environment.md#windows--docker-desktop)

## UWP 综合压测

Windows UWP、Linux、macOS、Android 与 OpenWrt 使用相同的目录、验收门槛、协议对端与 Linux Mihomo 对照。

- `LinuxGuest(..., ipvlan_addresses=...)` 通过 [uwp_docker_ipvlan.go](../fixtures/interop/uwp_docker_ipvlan.go) 与 [windows_uwp_docker_net.py](../src/container_benchmark/windows_uwp_docker_net.py) 在 `--network none` 的受控容器内接入 IPvlan L2 地址（`172.24.63.248`／`.249` 为双业务原站与 DNS，`.250` 为协议对端，`.246` 为 Linux 对照客户端），直接驱动共享的 `mac_full_runtime.Origin` 与 `mac_full_peer.serving` → `pressure_peers.PeerLab`，覆盖全量 175 个协议组合。
- 默认性能未达标（有效吞吐低于 800 Mbps 或适用 UDP 丢包率高于 1%）时，通过共享 `mac_full_runtime._maybe_reference(..., ipvlan_addresses=(REFERENCE,))` 与 `mac_full_linux_reference` 在同原站、同对端下运行真实 Linux TUN + 官方 Mihomo 对照。 [容量参考口径](mac-full-pressure.md#linux-mihomo-协议容量参考)
- Windows 适配器负责签名 UWP VPN 生命周期、路由和 DNS 前检与复原、Caddy mTLS 应用沙箱凭据租约、发生器调用与 HY2 端口跳转收据。目录与检查点使用[统一轮次](../src/container_benchmark/matrix_schedule.py)，15 轮、37 组、350 窗。第 13 轮的 MPTCP 与 TCP Brutal 共 4 窗在 Windows 记作 `PLATFORM_UNSUPPORTED`。

各阶段的默认门槛、优化候选与对照规则见[测量与验收](validation-strategy.md)，对端规则见[服务端选择](server-selection.md)。
