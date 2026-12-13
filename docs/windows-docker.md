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

**恢复正式优化前的待办。** 当前 `matrix --platform windows-uwp` 解析了 `--stage`，但设备调度没有把该参数传到 [Windows 执行器](../src/container_benchmark/windows_uwp_compound.py)，[结算](../src/container_benchmark/mac_full_runtime.py)也没有向 `assess_window` 提交候选阶段。需补齐精确窗口、环境及候选收据校验，验证第 2–9 个候选提前结束严格阶段和满 10 个候选的分段标准均能生效。验收前以实际报告里的阶段证据为准。预检、切网注入和同包复测均不增加候选数。

## 自动路由与动态选卡专项

计划和预期结果见 [Windows 验证交接](2026-12-13-vole-egress-and-reuse.md#windows-自动路由验收目标)。**当前尚无 Windows 双网卡专项命令。** `matrix` 没有 Wintun 平台，`--check-egress` 仅供 OpenWrt 25 使用。下表区分现有固定路径和待开发的专项。

| 环节 | 固定出口 UWP 矩阵 | 新专项需要补齐 |
| --- | --- | --- |
| 构建与配置 | [x64 测试包](../fixtures/windows_uwp/build.ps1)带互通特性。[输入](../src/container_benchmark/mac_full_inputs.py)使用 MTU 1400，两个网络开关均关闭 | Wintun 原生宿主与签名 UWP 发布功能集独立验收。以两个开关都开启为主场景，覆盖省略和单独开关。测试探针的证据单列 |
| 流量入口 | [Python](../src/container_benchmark/windows_uwp_host.py) 与 [C++](../fixtures/windows_uwp/Matrix.cpp) 固定 `testIpv4Egress`、`captureOnlyDestinations`，关闭 LAN 直出，限定 VPN `/32` 并拒绝分拆默认路由 | 单独的动态宿主省略固定测试字段。用未绑接口的合成流验证系统捕获、范围外旁路和 DNS。排除样本要有成功旁路的证据 |
| 拓扑 | [当前前检](../src/container_benchmark/windows_uwp_lab.py)要求同一 WSL 直连接口，测量期间接口须保持不变 | 两张卡都能经网关到达同一受控容器目标。另用本地目标验证直连。记录每次变化前后的接口、路由、DNS、Profile、会话和旧资源回收 |
| 证据 | [发生器](../fixtures/native_load_generator/src/scoped.rs)的业务绑定 TUN，`physicalInterfaceIndex` 对应控制连接 | 关联请求、TUN 收发、Core 实际出站 socket 的 GUID、索引、源地址、NAT 前首跳和有效响应。代理看客户端到协议对端，UWP 主传输单独记录 |

保留现有固定路径的校验和隔离。动态专项在隔离网络中执行，另留独立管理链路。先记录基线，完成后核对恢复。按场景、后端、架构、构建、有效策略及拓扑分别保存证据。无真实切网记录时标为 `NOT RUN`。故障注入不写普通矩阵断点，也不触发 Mihomo 容量对照。
