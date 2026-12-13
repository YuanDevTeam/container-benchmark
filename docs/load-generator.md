# 共享负载发生器

[Rust 发生器](../fixtures/native_load_generator)统一实现 HTTP、TLS、H2、UDP、DNS、节拍、准入、排空和收据。原生客户端使用 `vole-load-generator`，Android 测试 App 通过 JNI 调用同一库。有限前检、普通矩阵和 macOS 弱网共享业务定义。Vole 记录完整改写和唯一有效交付，Linux Mihomo 只按实际收发计量。 [负载与测量](mac-full-pressure.md#负载与指标)

平台适配器负责接口绑定、时钟、启动退出、资源观测及真实路径证据。每次执行记录共享源码、依赖、目标架构和实际构建产物的摘要。

| 平台 | 发生器与路径 |
| --- | --- |
| OpenWrt 25 | [独立 LAN 命名空间](openwrt-25.md#网络路径与前检)中的发生器通过 veth 访问 Core 自建 TUN。原站控制与业务分开路由 |
| Linux | 容器命名空间中的原生发生器经真实 raw-IP TUN 发送。Core、发生器和容量对照分别记录 PID 与实际业务量 |
| macOS | 原生发生器绑定[签名测试宿主](../fixtures/macos_ne)的真实 utun，控制和外层连接保持原出口 |
| Android | [测试 App](../fixtures/android_matrix) 内的发生器使用测试 UID 与 VPN Network，独立 `:vpn` 进程持有 VpnService TUN |
| Windows UWP | 原生发生器套接字绑定[测试包](../fixtures/windows_uwp)的 WinRT VPN 接口，并核对实际路由 |

## Windows

Windows 构建产物为 `vole-load-generator.exe`。每窗冻结构建目录中的原始二进制和 SHA-256，Windows 经校验后从 `%LOCALAPPDATA%\VoleBenchmarkPrivate\vole-load-generator.exe` 启动。防火墙按完整程序路径匹配。固定路径便于复用这一个程序的规则，首次使用新路径可能提示入站权限。 [Windows 防火墙规则](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules#application-rules)

Windows 有限前检在发生器进程内申请 1 毫秒定时粒度，收据以 `finiteTimerPeriodMS` 记录，运行时退出后归还。对 12 项串行 HTTP 功能检查逐项计时。从发出该项到观测到处理完成，每项最多 2 秒。UDP 探针在放行后另有 2 秒收尾。HTTP 总耗时超过 750 毫秒产生延迟告警。正文、来源、改写、原始 URL、路由、DNS、UDP 和资源清理沿用各自的验收条件。`preparation.diagnosticAdmission.timing` 保存各项起止及耗时、总耗时和告警。正式窗使用独立节拍器。

## Android

Android 用测试 App 的 UID 和 Android VPN `Network` 标识选路。业务套接字验证实际进入 VPN，控制与外层隧道单独归属。普通 `adb shell` 与测试 App 使用不同 UID。矩阵将同一窗口的启动、取消、退出、逐流收据和真机接口证据绑定到实测构建。 [历史 Android 真机矩阵](../README.md#android-真机全量矩阵2026-12-08) · [App 级 VPN 路由](https://developer.android.com/develop/connectivity/vpn) · [Android NDK 套接字网络绑定](https://developer.android.com/ndk/reference/group/networking#android_setsocknetwork)
