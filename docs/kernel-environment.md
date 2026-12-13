# Linux 测试内核

所有自有编译和运行容器使用最新维护中的 **Linux 7.3 stable**。每次会话核对 [kernel.org 发布列表](https://www.kernel.org/releases.json)，冻结源码、配置、工具链、Image 与匹配的签名 TCP Brutal 模块。环境不符时在编译或负载之前停止。

## Apple container

由执行者使用冻结的官方 Linux 源码与 Kata 配置基线构建 ARM64 Image。配置保留 VM 启动、VirtIO、TUN 和文件系统能力，并开启以下选项。

- MPTCP 与 IPv6 MPTCP
- 模块加载与卸载、强制模块签名
- SYSCTL、modversions 与 Basic modversions

保存上游与产物 SHA-256、源码签名核验、最终配置和模块公钥。每台 VM 通过 `--kernel` 使用显式 Image。普通运行读取 `.cache/kernels/apple-arm64-current.json`。能力复验可显式传入 `LinuxGuest(..., kernel_manifest=PATH)`，候选通过启动、能力核对和正常关闭后再更新默认清单。

在所有构建和负载入口核对以下实际读数。

- guest 架构与运行内核和冻结记录一致。
- `/proc/sys/net/mptcp/enabled` 为 `1`。
- 匹配签名的 Brutal 模块已加载，算法已注册且版本正确。默认拥塞算法为 BBR。

[OpenWrt 25 被测容器](openwrt-25.md)同样使用上述 ARM64 来宾内核。分别记录 rootfs 发布版本与实际运行的内核和模块，禁止加载为其他固件内核编译的模块。

基础设施使用 `SYS_MODULE` 加载受信任模块。MPTCP 连接须另外验证协商，Brutal 场景须另外验证业务 socket。内核前检只证明环境能力。

## Windows / Docker Desktop

升级内核时，将已核验的 `bzImage` 和匹配的模块 VHDX 配置到 `.wslconfig`，并选择新清单。Windows 内核前检核对清单、产物摘要和每日稳定版本。若实际内核仍是旧版，前检会在所有容器及其他 WSL 发行版退出后自动停止 Docker Desktop、关闭 WSL 共享 VM 并重新启动 Docker Desktop。前检确认原引擎已运行目标内核后，下一窗照常创建自有容器。若仍有活动负载，等其退出后重试前检。

恢复账本前也可执行 `container-benchmark kernel-restart --manifest PATH`。若电脑刚重启且 Docker Desktop 已停止，此命令可启动本地引擎。目标内核已生效时直接返回。

Docker Desktop 的 Linux 容器共享实际运行的 VM 内核。通用 Windows 入口在启动前核对本地引擎的内核版本、原生来宾架构和每日稳定版本。随后在自有容器内核验实际配置 SHA-256、启动 ID、MPTCP、默认 BBR、TCP Brutal 2.0.1 的注册状态、已加载模块的 GNU Build ID 和签名相关内核 taint。试验容器对已加载模块执行只读核验。 [Windows 前提](windows-docker.md)

通过 `BENCHMARK_DOCKER_KERNEL_MANIFEST` 指定冻结清单，默认路径为 `.cache/kernels/docker-desktop-current.json`。清单记录 `schemaVersion` 为 `1`、`backend` 为 `docker-desktop`、`architecture`、`expectedRelease`、`brutalVersion`、`defaultCongestionControl` 和 `artifacts`。`artifacts` 的 `image`、`config`、`module`、`certificate` 各含一个 `sha256`。对应产物 `bzImage`、`config`、`brutal.ko` 和 `signing-cert.x509` 放在清单同目录。

专用编译容器使用 5 CPU／16 GiB，运行容器使用 5 CPU／4 GiB。两者共用预制依赖镜像，编译容器须在负载开始前正常关闭。 [共享依赖镜像](prepared-image.md)
