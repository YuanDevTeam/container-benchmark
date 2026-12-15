# 客户端内存政策与观测接口

依据被测进程实际运行的系统选择内存政策。Apple Container 中的 Linux 或 OpenWrt 客户端使用 Linux 政策。Windows 的签名 UWP VPN 使用 Windows 政策，同机 Docker 内的 Linux 对照独立记录。

| 客户端 | 政策 | 观测对象 |
| --- | --- | --- |
| macOS 普通和弱网 | `budget`，≤45 MiB（47,185,920 字节，含等值） | 整个 Network Extension 进程的 `phys_footprint` 生命周期峰值 |
| Linux | `informational` | Core PID 的 RSS 与 VmHWM |
| OpenWrt 25 | `informational` | Core PID 的 RSS 与 VmHWM，另记来宾系统可用内存 |
| Android | `informational` | 独立 `:vpn` 进程的 PSS、RSS 采样峰值，前台发生器独立记录 |
| Windows UWP | `informational` | 按 PID 与启动时间分别记录 Provider 和 Session Host 的工作集和峰值 |

iOS 和 tvOS 暂不接入。macOS 报告将 Mach 字段 `phys_footprint` 记为 `physical_footprint`。最终读数来自同一 NE，在 Core stop／destroy 及观察器 join 后采集。该读数不覆盖之后的回包序列化及进程退出尾段。读数缺失时不能用前台 App、RSS 或旧采样代替。

参考政策下 `requiredForAcceptance=false`、`limitBytes=null`、`gateMet=null`。缺值保留原因，避免记成零。内存大小或仅采集失败不影响业务判定，真实 OOM、LMK、意外退出与强杀仍失败。容器资源上限保持不变。

## 公共接口

[memory_policy.py](../src/container_benchmark/memory_policy.py) 区分观测与验收。平台适配器按实际进程采集，记录字节数、来源、时间范围及不可用原因。分别保存当前值、采样最大值和内核生命周期高水位。多个进程的峰值不可直接相加作为同一时刻的总峰值。

- `policy_for` 返回目标平台的指标、门槛和适用范围。
- `assess_memory` 评估观测的来源、有效性及峰值。
- `memory_gate_allows` 对预算政策要求有效通过，对参考政策保留观测结果。
- `execution_scope` 记录系统、架构、后端、TUN 类型和政策身份。

## 报告与恢复

恢复时核对平台、实际包路径、场景、窗口、政策版本和输入身份。OpenWrt LAN 与普通 Linux 真实 TUN 独立记账，macOS 弱网与普通矩阵亦分别保存。历史报告保留当时的数值、门槛和结论。 [恢复规则](mac-full-pressure.md#计划与断点)
