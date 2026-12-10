# Windows / Docker Desktop

Windows 宿主用 Python／uv 编排 Docker Desktop 的本地 `desktop-linux` Linux 引擎。Docker 使用与 Windows 宿主匹配的 Linux 架构。Go 用于构建 Linux 合成原站及 IPvlan 辅助程序，UWP 流量发生器使用 Rust 和 Cargo。

在 benchmark 根目录查看离线入口：

```powershell
uv run --locked container-benchmark interop --list
uv run --locked container-benchmark stress --list
uv run --locked container-benchmark compare --list
uv run --locked container-benchmark experience --list
uv run --locked python -m container_benchmark.windows_uwp_compound --list
uv run --locked python -m container_benchmark.mac_full_campaign --list --packet-path windows-uwp
uv run --locked container-benchmark self-test
```

## 通用 Linux 容器压测

通用编译和负载运行使用预制 Ubuntu LTS 镜像。提供明确的 Vole 源码绝对路径，例如 `--source vole=D:/work/vpn/Vole/Vole`。benchmark 在获取输入前确认 Docker context 对应本地 Linux 引擎，按原生架构冻结镜像并读回资源限额（编译容器 5 CPU／16 GiB，运行容器 5 CPU／4 GiB）。 [共享依赖镜像](prepared-image.md)

设置 `BENCHMARK_DOCKER_KERNEL_MANIFEST` 指向冻结清单，完成 Docker Desktop 共享 VM 的内核前检。通用负载使用带工程标签的 Docker bridge NAT，核对 masquerade 与 MTU 1500。真实 TUN 场景通过 `/dev/net/tun` 和所需网络能力在隔离容器内运行。按准确的 owner 标签核对停止和清理结果。 [内核清单与运行态验证](kernel-environment.md#windows--docker-desktop)

## UWP 综合压测（统一架构）

Windows UWP 压测与 macOS、iOS、Android 共享同一套目录、验收门槛、协议对端与 Linux Mihomo 对照主干：

- **统一对端与原站**：`LinuxGuest(..., ipvlan_addresses=...)` 通过 [uwp_docker_ipvlan.go](../fixtures/interop/uwp_docker_ipvlan.go) 与 [windows_uwp_docker_net.py](../src/container_benchmark/windows_uwp_docker_net.py) 在 `--network none` 的受控容器内接入 IPvlan L2 地址（`172.24.63.248`／`.249` 为双业务原站与 DNS，`.250` 为协议对端，`.246` 为 Linux 对照客户端），直接驱动共享的 `mac_full_runtime.Origin` 与 `mac_full_peer.serving` → `pressure_peers.PeerLab`，覆盖全量 175 个协议组合。
- **统一同窗 Linux 对照**：默认性能未达标（有效吞吐低于 800 Mbps 或适用 UDP 丢包率高于 1%）时，通过共享 `mac_full_runtime._maybe_reference(..., ipvlan_addresses=(REFERENCE,))` 与 `mac_full_linux_reference` 在同原站、同对端下运行真实 Linux TUN + 官方 Mihomo 对照。 [容量参考口径](mac-full-pressure.md#linux-mihomo-协议容量参考)
- **统一单窗与多轮编排**：
  - 单窗入口为 `python -m container_benchmark.windows_uwp_compound`（负责签名 UWP VPN 生命周期、路由/DNS 前检与复原、Caddy mTLS 应用沙箱凭据租约、冻结 Windows 发生器执行与 HY2 端口跳转 QPC 收据拼接），采集与验收完全走 `mac_full_collect` 与 `mac_full_acceptance`。
  - 多轮调度与检查点统一由 `python -m container_benchmark.mac_full_campaign --packet-path windows-uwp` 管理，默认使用 15 轮、37 组、350 窗的 `windows-v3` 计划（[windows_uwp_plan.py](../src/container_benchmark/windows_uwp_plan.py)），其中第 13 轮 MPTCP 与 TCP Brutal 4 窗在 Windows 记作 `PLATFORM_UNSUPPORTED`。

### 验收门槛

同一 `协议::处理模式` 的默认门槛为有效吞吐至少 800 Mbps、适用 UDP 丢包率至多 1%。默认未达标时参照同窗 Linux Mihomo 对照（设实收吞吐为 M、按实发包计算的丢包率为 U）：

| 已封账的独立生产候选 | 吞吐下限 | 适用 UDP 丢包上限 |
| --- | ---: | ---: |
| 严格阶段 | min(800 Mbps, M) | max(1%, U) |
| 2–9 个且有提前结束严格阶段的记录 | min(800 Mbps, 0.6 × M) | max(1%, min(100%, 1.4 × U)) |
| 满 10 个 | min(800 Mbps, 0.5 × M) | 只记录实测值 |

每阶段均校验实际发送、接收、去重、来源、业务完整性与正常清理。 [测量与验收](validation-strategy.md) · [批量编排](batch-orchestration.md) · [服务端选择](server-selection.md)
