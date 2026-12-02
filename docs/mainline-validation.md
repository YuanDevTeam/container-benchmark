# 历史构建与有限验证

以下结论以各自源码与已执行范围为准。Linux 1 Gbps 压力结果另见 [历史压力结果](protocol-results.md)。

## Linux

| Core | 验证范围 | 结论 |
| --- | --- | --- |
| `3fdee46` | ARM64 Release FFI | 动态库、静态库、头文件与 `VoleInvoke`／`VoleFree` 导出通过检查。配套 CLI 来自等价生产源码 `36a0b6f`。 |
| `62a82b5` | 真实 TUN 上的 QUIC socket | 原生 IPv4／IPv6、packet 路径和 GSO／ECN 故障注入通过。对端 RX GRO 仅部分可控。 |
| `62a82b5` | DIRECT DoQ、强制 H3 DNS | 并发查询、3 秒单次上游期限、恢复和 Stop 通过。5 秒总预算到期与 prefer-H3 竞速未覆盖。 |
| `62a82b5` | TUIC 动态 ABI 两代实例 | 同一已加载库中验证 TCP／UDP 双向交付、ABI 分配释放、Stop、借用 TUN 和旧 ID 拒绝。完整 FD 基线多出同一对 Tokio／Mio 进程级信号 socket。 |
| `9b48b49` | 真实 TUN 的 CA 轮换与 H2 配置代次 | 旧连接保留旧策略，新连接采用新 CA。无效材料被拒绝，Stop 后原站无新请求。 |
| `0f73f47` | Linux resolve1／NSS 集成 | 真实 TUN 上查询成功，Stop 后路由、DNS 与 NSS 复原。 |
| `102b4ab` | TrustTunnel H3、MASQUE PMTU | TrustTunnel TCP／UDP-health 功能通过。MASQUE 的 UDP 预算下降由独立诊断构建和对端丢包注入触发。 |

## 平台构建

`1e12828` 和 `9f3fd33` 曾完成 Linux ARM64 CLI／FFI、macOS CLI、Apple 六目标 FFI 及 Android 双 ABI。有限的 macOS ARM64 C ABI 检查覆盖版本、配置校验和缓冲释放。后续源码、签名发布、Windows 原生构建及真机执行以各自记录为准。

[历史产物指纹与验证明细](https://github.com/YuanDevTeam/container-benchmark/blob/c5fc537cb377d9f60aca8791eef668c7f12105ec/docs/mainline-validation.md) · [当前验收策略](validation-strategy.md)
