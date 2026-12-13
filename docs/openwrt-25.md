# OpenWrt 25 综合压测

本轮只验证 Apple Container 内的 OpenWrt 25.12 ARM64 用户空间。Linux Mihomo 仅作容量参考，Linux 原站、DNS、协议对端和构建容器提供测试设施。Linux Vole、macOS、Android、Windows UWP 与 macOS 弱网均不进入本轮队列。

## 冻结输入

- 准备官方 `armsr/armv8` 的 `openwrt-25.12.*-armsr-armv8-rootfs.tar.gz`、同版 `sha256sums` 与 `sha256sums.asc`、官方发布公钥 `openwrt-build-system.asc`。同一输入目录只放一个目标版本。由[镜像适配器](../src/container_benchmark/openwrt_image.py)核对签名者、校验和文件的签名及 rootfs 摘要。
- 原站、DNS、协议对端、对照与构建容器使用[预制 Ubuntu LTS](prepared-image.md)。OpenWrt 客户端保留官方 musl、BusyBox 和 fw4，单独引入发生器及观测工具需要的运行依赖。镜像按 rootfs、签名者、工具来源和制作代码的摘要在 `.cache/openwrt-25/` 下复用，重新载入时核对镜像身份。
- 使用显式提供的 Core 提交、原生 ARM64 工具链和[隔离构建](../src/container_benchmark/openwrt_build.py)生成 `aarch64-unknown-linux-musl` 静态 Release CLI。核对 ELF 与产物摘要，确认构建容器已退出。测试宿主直接向 Core 提供 `-http-config`、`-http-mitm` 和 `-http-ca`。使用同一份插件 YAML、QuickJS-NG 和 4 MiB 共享正文预算。以 TLS 和实际改写收据核验能力，透传流量无法代替改写。
- 记录 OpenWrt 版本、镜像摘要和[实际来宾内核](kernel-environment.md)身份。内核仍使用 Apple Container 的 Linux 7.3 系列，核验 TUN、veth、netns、fw4、nftables、MPTCP、匹配的 TCP Brutal 及默认 BBR。不得加载为 OpenWrt 固件内核构建的模块。结论仅适用于记录中的用户空间和来宾内核。

## 网络路径与前检

```text
发生器进程（独立 LAN 命名空间）
  → veth → OpenWrt LAN → 策略路由与 nftables → Core 自建真实 TUN
  → Core WAN 出站 → DIRECT 或本窗协议对端 → CN／OTHER 原站
```

[Linux 和 OpenWrt 共用的 LAN 适配器](../src/container_benchmark/linux_lan.py)只在当窗路由器容器内设置转发、接口和规则。只接管 LAN 业务输入，允许精确的原站控制连接和 Core 自身上游绕行，禁止业务直接从 LAN 到 WAN。保持 Mac 默认网络、现存 VPN、系统 DNS、防火墙和 ChatGPT 流量不变。

先确认 LAN 转发余量，再核对 Core PID 所持 TUN fd、接口类型、双向流量计数与 LAN 路由。以原站来源、CN／OTHER 分流及 DIRECT DNS 的实际收据确认路径。发生器和 Core 使用独立进程，分别观测 CPU，记录 Core RSS、VmHWM 和系统可用内存。停止后核对进程退出、TUN 与命名空间回收、路由和转发状态恢复。

### 隔离双出口切换

使用已冻结的普通 OpenWrt CLI 构建和带有 Python 3.14 的路由器镜像。启动前检查来宾的 `os.setns` 能力。此检查只验证网络切换和清理，不计入压力窗口。

```sh
uv run --locked container-benchmark matrix --platform openwrt-25 --check-egress \
  --source "vole=$VOLE" --core-build "$CORE_BUILD" \
  --image "$UBUNTU_IMAGE" --router-image "$ROUTER_IMAGE" --root "$NEW_RUN"
```

在同一个 OpenWrt 来宾中，保留 `eth0` 到 Ubuntu 原站的直连路由，临时用两对 veth 和两个独立网络命名空间提供默认出口。CLI 只启动一次。LAN 请求经真实 TUN 对同一合成目标逐次新建 TCP 连接。每次切换后等 250 ms，只观察第一次新连接，失败不会重试。

1. 优先 A，降低 B 的 metric。要求新连接选 B，A 上原连接保持双向收发。
2. 添加与目标无关的路由。新连接仍选 B，A、B 的原有长连接均能回包。
3. 替换 B 的地址。旧 B 连接退出，新连接使用 B 的新源地址。
4. 保留两张网卡和原有地址，仅撤销两个默认路由。要求旧 A 连接退出并且没有新连接抵达任一 WAN。
5. 恢复 A 的默认路由，新连接重新通过 A 完成往返。

每条成功连接核对 WAN 接收端的对端地址、Core PID 持有的实际 TCP 四元组、`SO_BINDTODEVICE` 和非零 mark。WAN 接收端将实测来源和挑战值交给 Ubuntu 原站，响应经同一连接返回 LAN。Ubuntu 侧直接看到的是来宾 `eth0`，出口 A、B 的来源证据来自各自的 WAN 接收端。失效连接须在 LAN 端关闭或复位，Core 不再持有对应的上游连接。各阶段以路由器来宾的单调时钟记录变更起止、新拨号、收包与旧流退出的观测时间，单位纳秒。正常停止后核对 CLI、网络命名空间、路由和来宾回收，结果写入 `egress/result.json`。

## 按轮执行

```sh
uv run --locked container-benchmark matrix --platform openwrt-25 --list
uv run --locked container-benchmark matrix --help
```

1. 按入口要求提供冻结的构建、镜像、GeoData 和运行目录。先测 `direct` 的 `js`、`mixed` 两窗，再测 `vless-xhttp-reality` 的相同两窗。代理前检需核对实际入口和原站观察到的对端出口。
2. 有效的四个正式基线窗计入 350 窗。按[统一轮次](mac-full-pressure.md#计划与断点)继续剩余 346 窗。仅在默认性能未达标时触发[同对端 Linux Mihomo 参考](validation-strategy.md)。第 13 轮独立核验实际 MPTCP 协商和 TCP Brutal 业务 socket。
3. 保留每窗结果、来源及恢复所需记录。中断后通过 `--resume` 核对并跳过仍有效的通过窗。汇总按实际运行的 OpenWrt 窗口统计，单列缺证据、环境受阻与性能未达标。

### 版本变更后的断点

默认仅跳过构建和输入都相同且收据仍可核验的通过窗。局部修改后，可同时传入 `--resume` 和 `--impact-review`。后者是 JSON 文件，包含旧断点文件的 `checkpointSHA256`、新版本的 `coreCommit` 与 `benchmarkCommit`（完整提交 ID）、影响分析 `reason` 和逐项列出的 `unaffectedWindowIDs`。只有已验收且发生器、原站、规则数据版本、对端、镜像及对照产物均保持一致的窗口可以沿用。保留原构建和实测结果，另记适用版本与原因。未列出的受影响窗口按原要求复测。

### HY2 原生跳跃

两种原生跳跃组合的四个正式窗使用专用取证构建。用相同源码、预制镜像和 musl 工具链运行 `--build hop-core`，将其 `hop-core/build.json` 作为 `--hop-core-build` 与普通构建一并传入。只额外启用 Core 自有的 `interop-test-hy2-hop`，对端仍使用原版 Hysteria。校验实际 TUN 与进程身份，将同一代连接的客户端路径、原站确认和对照启动前的端口计数关联到至少两个端口。其他窗口使用普通构建。

### 第 13 轮业务连接

仅 MPTCP 组合关闭自动探测出口网卡，避免绑定单张网卡导致普通 TCP 回退。保留 LAN 输入限制、自动路由和 Core 出站标记。MPTCP 和 TCP Brutal 两组均核对 Core 与 Mihomo 对端实际连接的反向四元组。前者验证已协商且没有回退，后者验证发送字节、算法、版本与速率。只加载模块无法证明业务连接使用了该算法。
