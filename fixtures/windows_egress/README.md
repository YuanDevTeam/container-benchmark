# Windows 双出口功能验证

`container_benchmark.windows_egress` 对已启动的 Wintun 或签名 UWP 会话发送少量 DIRECT 合成探测。宿主负责启动、停止、切换和复原。观察器只读取 Windows 状态并打开自己的测试连接，不改路由、网卡、VPN、DNS 或防火墙。**普通 `-Egress` 签名包启动 VPN 时会向 Windows 分配系统 DNS，即使业务只捕获一个目标。** 仅在专用隔离环境使用，管理通道和无关流量必须独立。

本轮先做有线 A、Wi-Fi B 始终在线的系统优先级反转，两个后端各做三轮 A→B→A。等待明确提示后再手动拔插网线。快速切换和单卡启动放在后续。双断、195 账本和全量压测保持暂停。专项独立于 `matrix` 和 Linux 容量对照。

从 benchmark 根目录离线查看场景和检查合成证据。列举场景时状态为 `NOT RUN`，两条命令均不启动测试资源。

```powershell
uv run --locked python -m container_benchmark.windows_egress --list
.\tests\test_windows_binding.ps1
```

## 测试拓扑

### 本机无业务发包的优先级检查

先检查两个物理接口都有 IPv4 默认网关且有线优先。仅用于独占的测试名称和地址。预留 `VoleUplinkTest`、`10.253.0.5/32` 和 `198.18.0.0/30`，退出其他 VPN。编译以下两个独立程序。

- 用 Vole 的 `cli,windows-wintun` 特性执行 `cargo test --locked --no-default-features --features cli,windows-wintun --lib --no-run`，将打印的测试可执行文件放在新的 `$RunDir\binding-test.exe`，旁边放官方 Wintun 0.14.1 x64 的 `wintun.dll`。核验签名、来源和散列。记录本次构建测试文件的 SHA-256 到 `$TestHash`。
- 在 VS x64 开发环境执行下面的签名构建。诊断包与普通 `-Egress` 隔离，使用独立包名、别名和 `ci-release` 编译设置。诊断包保留真实 Provider 审批、回显和业务选卡，禁用系统 DNS 分配，避免改变日常解析。只接受测试目标，不能用于性能验收。

```powershell
.\fixtures\windows_uwp\build.ps1 -Source "vole=$Core" -LabRoot $Lab -Version $Version -Thumbprint $Thumbprint -Egress -BindingProbe -Install
```

先在管理员 PowerShell 运行第一条。它会对 WLAN 的 IPv4 ActiveStore 临时设置 metric 5，切回时恢复原设置。仅适用于使 Wi-Fi 加上路由 metric 后能严格优先的环境。用实际接口编号替换示例。第二条由当前桌面用户在普通 PowerShell 运行，等待前一项成功后启动并停止自己的 UWP 会话。管理员进程最多等待 480 秒。仅复核 UWP 可用 `-Backend Uwp`。只测 Wintun 可用 `-Backend Wintun` 并省略第二条。

```powershell
.\fixtures\windows_egress\priority.ps1 -RunDir $RunDir -Ethernet 51 -Wifi 13 -Backend Both -TestSHA256 $TestHash
.\fixtures\windows_egress\observe-binding.ps1 -RunDir $RunDir -Ethernet 51 -Wifi 13
```

两个程序各期待 7 次观测，首个有线基线与三轮 Wi-Fi → 有线。保存同一会话的进程、每次批准、源地址匹配、接口编号、绑定及旧路径状态。另核对退出码、路由与 DNS 的恢复。此项既不连接业务目标，也不发送业务数据，不能证明原有 TCP 流能继续收发或通过远端验收。

### 本机手动拔插

优先级检查结束后，先恢复有线优先，保持 Wi-Fi 在线。每个后端创建新的运行目录。Wintun 目录放置上述测试程序和 DLL。先在交互桌面的普通 PowerShell 7 打开提示窗，再在另一终端运行对应后端。只有 Wintun 的驱动测试需要管理员权限。两次测试互相独立，均不修改接口度量。

```powershell
# 第一组
.\fixtures\windows_egress\cable-prompts.ps1 -RunDir $WintunRun -Backend Wintun
.\fixtures\windows_egress\priority.ps1 -RunDir $WintunRun -Ethernet 51 -Wifi 13 -Backend ManualWintun -TestSHA256 $TestHash

# 第二组
.\fixtures\windows_egress\cable-prompts.ps1 -RunDir $UwpRun -Backend UWP
.\fixtures\windows_egress\observe-binding.ps1 -RunDir $UwpRun -Ethernet 51 -Wifi 13 -Manual
```

仅需检查 UWP 初次跨卡批准和正常退出时，用独立目录将 `-Manual` 换成 `-ApprovalOnly`，无需提示窗或拔线。提示窗只读日志，关闭窗口不取消验证。可以在对应目录创建 `cancel` 文件通知脚本停止。Wintun 子进程会等当前绑定检查自行结束再释放虚拟网卡。

每次看到提示后在 150 秒内操作一次，依次拔、插、拔、插。允许有线适配器暂时消失，要求回插后同一 GUID 与接口索引恢复。UWP 观察到链路变化后给新绑定 35 秒，时间包含系统查询。首个主传输失效需要旧队列清理、Provider 确认断开、一次自动激活和新会话独立队列的证据。主传输仍在时，拔线核对失效路径已撤销，插回核对健康旧路径可排空。最后核对 VPN 停止、临时路由清理、DNS 复原和双方退出日志。保存 `priority.log`、`wintun.out` 或 `uwp.log` 以及当次 Provider 和 Session Host 日志。中途失败时先接回有线，单独记录失败环节。

### 快速拔插和 Wi-Fi 单卡启动

常规拔插通过后再执行。沿用相同接口参数，每次用新目录打开对应后端的提示窗，另外运行以下测试脚本。快速拔插分别在观察到有线离线约 1 秒和 3 秒后发出插回提示。看到提示应立即操作。分别记录提示延迟、设备重现时间和链路实际恢复时间。人的操作、USB 重新枚举和链路协商都会影响实际间隔，不能把提示延迟当作实际断网时长。

```powershell
# 管理员终端，两次快速拔插后关闭设备，再次拔线后从 Wi-Fi 启动新进程
.\fixtures\windows_egress\priority.ps1 -RunDir $WintunRapid -Ethernet 51 -Wifi 13 -Backend RapidWintun -TestSHA256 $TestHash

# 普通终端，两项分别执行，等待上次 VPN 和提示窗退出
.\fixtures\windows_egress\observe-binding.ps1 -RunDir $UwpRapid -Ethernet 51 -Wifi 13 -Rapid
.\fixtures\windows_egress\observe-binding.ps1 -RunDir $UwpWifi -Ethernet 51 -Wifi 13 -WifiStart
```

只需复核 Wintun 单卡启动时选择 `-Backend WifiWintun`。两个后端的单卡场景都从双卡在线开始。记录原接口身份后提示拔线，仅在 Wi-Fi 可用、有线已离线时启动。首个绑定应在 Wi-Fi 上，回插后在同一会话切到有线。UWP 的主传输仍在 Wi-Fi 上，切换前须已验证跨卡批准。Wintun 单卡阶段标准输出另存 `wintun-wifi.out`。

### 业务流量的独立验收

- 默认 `--topology physical` 在 Windows 实机使用有线 A 和 Wi-Fi B。通过 `Get-NetAdapter` 确认两张卡的实际接口索引。`--ethernet`、`--wifi` 分别是 `--uplink-a`、`--uplink-b` 的别名。
- `--topology virtual` 在 VMware **Windows 来宾内部**使用两张以太网卡。来宾须能识别 VMware 机型和两个不同的硬件或 PCI 适配器。每个出口均需真实默认网关和独立、可归属的源地址。宿主 VMnet、WSL、VPN 接口和仅主机互通不能代替两条出口。虚拟结果单独归档，物理 Wi-Fi 验收仍待实测。
- 使用专用隔离环境，保留不参与切换的管理链路，例如 VMware 控制台。两张卡分别能经网关访问**同一个**自有容器目标，且目标不在两卡直连网段内。目标选用 RFC1918 或 IPv6 ULA 单播地址。存在第三条活动默认出口、目标的其他更具体路由或源地址同时属于两卡时，观察器拒绝推断切换成功。
- 按 [Windows 实验环境](../../docs/windows-docker.md)、[容器要求](../../docs/server-containers.md)和[内核基线](../../docs/kernel-environment.md)准备已核验的私有容器、镜像和可达路径。记录 VM、内核、镜像、网络、构建和清理归属。保持控制连接和无关流量隔离，不在宿主公共接口发布测试服务。

## 合成对端

将 `origin.py` 放入本次自有的已准备 Linux 运行容器，只允许两条实验来源。以下地址均为示例，替换为本次容器地址以及它实际能看到的客户端来源。对端运行时间上限 3600 秒。

```sh
python3 origin.py --bind 10.42.0.10 --allow-source 10.10.1.51/32 --allow-source 10.10.2.13/32 --seconds 900
```

TCP 和 UDP 在 28091 端口收发随机标识及对端看到的源地址与端口。UDP 28092 返回 `*.egress.test` 私有 TXT 记录，核对 DNS 报文、事务 ID 和来源。该用例单列为 `dnsWire`，系统 DNS 和 VPN 劫持仍需单独验证。若另测范围外或显式排除的目标，在第二个受控地址启动同一对端，传入 `--bypass` 检查其未绑接口的 TCP 回包。

优先使用可直达的路由网络。若两卡共享地址转换，可用 `--nat-ip` 指定对端看到的统一地址，并据此配置来源。该模式仍要求源端口保持不变，才能关联转换前的 Core socket 和对端观察。端口被改写时不会给出通过结论。

## 启动被测会话

记录两卡的 GUID、接口索引、IP、网关、默认路由 metric、接口 metric、自动跃点设置、DNS 和已有 VPN 状态。确认目标与物理网段、隧道地址和 VPN DNS 不冲突。每个后端单独运行，开始时 A 优先，三轮期间只启动一次。使用实际构建的 Vole 源码路径 `$Core`，保留提交、架构、特性、产物摘要与本次配置。

### Wintun

由被测宿主启动实际 Wintun，提供与可执行文件同目录、同架构的官方 `wintun.dll`。主场景启用 `tun.enable`、`tun.auto-route` 和 `tun.auto-detect-interface`，使用 DIRECT。可将 `tun.route-address` 限定为被测私网 IPv4 的 `/32`，同时设置顶层 `ipv6: false`。实际的 TUN IPv4 来自当前 Fake-IP 地址池，示例使用默认的 `198.18.0.1`。物理网卡上不能用一条专门的主机路由把目标固定到某个出口。

### 签名 UWP

在 benchmark 根目录、带 Windows SDK 打包工具的 x64 Visual Studio 开发环境使用 [build.ps1](../windows_uwp/build.ps1)。`$Core` 指向干净的 Vole 检出目录，`$Lab` 为本次隔离工作目录，`$Version` 为未使用的四段包版本，`$Thumbprint` 引用现有测试签名身份。先确认没有正在运行的 VPN 宿主。省略 `-Install` 时只构建和签名。

```powershell
.\fixtures\windows_uwp\build.ps1 -Source "vole=$Core" -LabRoot $Lab -Version $Version -Thumbprint $Thumbprint -Egress -Install
```

独立包 `Vole.Egress.Dev` 使用 `ffi,windows-uwp`，不启用 `interop-test` 或固定出口字段。保留 `packages` 目录下 MSIX 旁的构建收据。安装后通过应用执行别名调用 [Egress.cpp](Egress.cpp)。`vole-egress.exe start <privateIPv4>` 只接受一个 RFC1918 地址。下例的 `10.42.0.10` 必须替换为此前核实的同一自有容器地址。

```powershell
$ProfileName = 'Vole Egress Test'
$SessionHost = Join-Path (Get-AppxPackage -Name Vole.Egress.Dev).InstallLocation 'vole-windows-session-host.exe'
vole-egress.exe start 10.42.0.10
vole-egress.exe status
```

普通包以 IPv4 DIRECT、MTU 1400 和两个开关均开启的配置启动。宿主开启 `allowLocalNetwork`、关闭 `alwaysOn`，使用空 `excludedCidrs`。核对目标 `/32` 与 VPN DNS `198.18.0.1/32`，TUN 地址为 `198.18.0.2`。系统 DNS 的实际解析须另测。该入口不接受自定义 YAML，无法单独覆盖双栈、禁止 LAN、显式排除、固定绑定与 Always On。

## 测量与切换

在被测 Windows 内运行观察器。以下两条命令分别用于相应后端的第一轮，按实际接口索引、TUN 地址、目标和可执行文件路径替换参数。Wintun 使用运行 Core 的 `$WintunExe`，UWP 使用包内的 Session Host，观察器核对签名包归属。输出必须是新文件，父目录须已存在。

```powershell
uv run --locked python -m container_benchmark.windows_egress --backend wintun --topology physical --ethernet 51 --wifi 13 --scenario priority --source "vole=$Core" --core-exe $WintunExe --target 10.42.0.10 --tun-ip 198.18.0.1 --output "$Lab\wintun-physical-priority-1.json"
uv run --locked python -m container_benchmark.windows_egress --backend uwp --topology physical --ethernet 51 --wifi 13 --scenario priority --source "vole=$Core" --core-exe $SessionHost --profile-name $ProfileName --target 10.42.0.10 --tun-ip 198.18.0.2 --output "$Lab\uwp-physical-priority-1.json"
```

1. **双卡在线，三轮优先级切换。** 一次 `priority` 调用只覆盖一轮。先等 `prefer-a` 完成。观察器提示 `waitingFor: prefer-b` 时，由外部在隔离测试机调整系统优先级，使 B 的路由与接口合计 metric 严格低于 A。看到该阶段 `completed` 并收到下一次 `prefer-a` 提示后，恢复 A 严格优先。两卡全程保持在线、有地址和默认网关。每段均需新连接和有效回包。保持同次 VPN 启动，另用 `-2.json`、`-3.json` 重复两轮，核对轮间身份连续。
2. **手动断开和恢复有线。** 仅在进入 `failover` 并收到明确拔线提示后，才在 `b-only` 阶段拔下 A。等 B 回包且阶段完成，收到明确插线提示后才插回 A 并恢复 A 优先。Wi-Fi 全程保持在线。不手动重启 Core 或重新连接 VPN。工具输出的等待状态本身不授权拔插。
3. **后续场景。** 快速切换需要单独的事件时间线，当前逐段等待模式不覆盖瞬时变化。单卡启动需在启动前确认只有目标卡在线，分别测 A 和 B。单次 `single` 只确认当时的路径。暂停所有双断操作。
4. **收尾。** 使用原宿主停止 Wintun，UWP 执行 `vole-egress.exe stop` 并用 `vole-egress.exe status` 复核。等待本次进程、会话和对端退出，恢复原有接口优先级、自动跃点及链路状态，核对路由、DNS 和 Profile。失败和超时也要收尾。原始 JSON 包含接口、地址和进程标识，留在私有工作目录，只保留脱敏结论和必要收据。

每阶段默认限时 60 秒，`--phase-timeout` 可设为 1–600 秒。需要人工配合时预留操作时间。每轮结束检查各阶段和最终 `status`，分别保留失败及未执行记录。

| 场景 | 外部操作 | 检查点 |
| --- | --- | --- |
| `single` | 保持现有网络 | 仅验证当前路径，不证明切换 |
| `priority` | 两卡均在线，合计 metric 依次让 A、B、A 严格优先 | 新连接依次走 A、B、A。同会话保持 A 上的旧 TCP 可收发。加 `--fixed` 仅用于显式绑定 A 的对照 |
| `failover` | A 优先，断开 A 且保持 B，再恢复 A 优先 | 旧 A 的 TCP 不再处于已建立状态，新连接经 B 后回到 A |
| `recovery` | 暂停 | 包含两卡同时断开的阶段，不用于本轮单卡故障恢复 |

## 证据范围

Vole 的无发包检查可以从真实 IP Helper 快照读取两张网卡，并读回 TCP、UDP 的源地址及 `IP_UNICAST_IF`。仅在进程内模拟 metric 变化、网卡撤销或恢复时，证据只覆盖本地选择和绑定。即使在真实 TUN 开启期间完成绑定，也要单独核验实际系统优先级变化和远端回包。

观察器核对 Windows 选路、TUN 接口地址、未绑接口的探测 socket、Core 进程身份、测量前后新增的 TCP 和 UDP 端点、每条流的随机标识及实际回包。两个出口以不同 GUID、接口索引和可独立归属的源地址区分，可以共享网关。Wintun 要求进程和创建时间不变。UWP 允许同一签名包产生新的会话，逐段保留进程身份。若旧 TCP 标为 `SESSION_REPLACED`，须另核对重建原因，不能记作同会话排空。观测时间包含系统查询开销，不能据此承诺中断时延上限。

`PASS` 仅表示指定拓扑和场景中的实测路径与回包符合预期。证明自动恢复时，另需宿主提供同次启动意图、无人工重连、恢复原因、旧会话退出、新队列和清理证据。关联每阶段的进程身份与回包时间。仅有本观察器报告时，`automaticRecovery` 和 `dnsHijack` 保留 `NOT RUN`。
