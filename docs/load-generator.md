# 共享负载发生器

统一的程序名为 `vole-load-generator`。Windows 构建产物为 `vole-load-generator.exe`。每窗冻结构建目录中的原始二进制和 SHA-256，Windows 经校验后从 `%LOCALAPPDATA%\VoleBenchmarkPrivate\vole-load-generator.exe` 启动。防火墙按完整程序路径匹配。固定路径便于复用这一个程序的规则，首次使用新路径可能提示入站权限。 [Windows 防火墙规则](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules#application-rules)

Windows 有限前检在发生器进程内申请 1 毫秒定时粒度，收据以 `finiteTimerPeriodMS` 记录，运行时退出后归还。新版对 12 项串行 HTTP 功能检查逐项计时。从发出该项到观测到处理完成，每项最多 2 秒；UDP 探针在放行后另有 2 秒收尾。HTTP 总耗时超过 750 毫秒产生延迟告警。正文、来源、改写、原始 URL、路由、DNS、UDP 和资源清理沿用各自的验收条件。`preparation.diagnosticAdmission.timing` 保存各项起止及耗时、总耗时和告警。正式窗使用独立节拍器。

四个平台可共用 Rust 负载逻辑，包括 HTTP／TLS／H2 请求、UDP、DNS、发送节奏和测量收据。平台负责选择实际 VPN 路由、套接字绑定、运行媒介和会话退出证据。 [共享负载源码](../fixtures/mac_http/src) · [本机发生器源码](../fixtures/native_load_generator)

| 平台 | 使用方式 | 当前边界 |
| --- | --- | --- |
| Windows | 本机命令行发生器，经真实 UWP WinRT VPN 运行 | Windows 套接字明确绑定测试 VPN 接口，收件时校验实际路由 |
| macOS | 本机命令行发生器，经签名 Network Extension 和 utun 运行 | 使用 macOS 接口绑定、时钟及宿主进程适配 |
| Linux | 本机命令行发生器，经隔离命名空间的真实 raw-IP TUN 运行 | 压测和 Mihomo 容量参考保持各自的验收口径 |
| Android | 测试 App 从 APK 加载 Rust 发生器，业务流量经过独立 `:vpn` 进程的真实 TUN | 一加 13 双有线连接 Apple Container，175 个组合的纯 JS 和混合窗均已通过。 [350 窗结果](../README.md#android-真机全量矩阵2026-12-08) |

Android 用测试 App 的 UID 和 Android VPN `Network` 标识选路。业务套接字验证实际进入 VPN，控制与外层隧道单独归属。普通 `adb shell` 与测试 App 使用不同 UID。代理矩阵接入须把同一窗口的启动、取消、退出、逐流收据和真机接口证据绑定到实测构建。 [Android 真机全量矩阵](../README.md#android-真机全量矩阵2026-12-08) · [App 级 VPN 路由](https://developer.android.com/develop/connectivity/vpn) · [Android NDK 套接字网络绑定](https://developer.android.com/ndk/reference/group/networking#android_setsocknetwork)
