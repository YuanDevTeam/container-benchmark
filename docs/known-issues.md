# 已知问题与验证边界

## Mieru

Mihomo listener 的跨会话 NAT 错回，以及 UDP 载体的正常 Close 与在途数据缺口，有独立证据。自然 EOF、期限前停滞和首个数据缺口的起因仍未确定。 [选端例外](server-selection.md#已确认-mieru-listener-缺陷的例外)

历史 UDP-pattern 混合窗使用 Core `36a0b6f` 与官方 Mieru 服务端，在 Linux 真实 TUN 上以 1 Gbps 运行 60 秒，64 流、每个 UDP 源轮换 64 个目标、DNS 1000 QPS。Vole／Mihomo 实测吞吐为 428.687／359.363 Mbps，UDP 丢包为 61.6488%／58.3138%。Vole 的 TCP 完整性、DNS 和 Stop 通过。原严格性能判定保留 FAIL。当时的相对 10% 丢包规则给出 64.1452% 上限，因而该阶段判为 PASS。

## TUIC v5

在历史 Mihomo v1.19.32 listener 上，确认过一次 16 位 Packet ID 被过早复用，导致不同数据报的分片被错误拼接。流信用耗尽、NAT 回传提前结束，以及 Mihomo 客户端与 Itsusinn 的分片兼容问题，都限定于实际版本和拓扑。原完整性与容量判定按原窗保存。 [当前服务端选择](server-selection.md)

## SMux 与 H3

已观察到 SMux UDP 接收 socket 溢出和 RAW/TLS 消费背压。Core、Mihomo 或 Xray 的具体归因仍未确定。

## 验证范围

- 历史 Linux 1 Gbps 数据按原 Core、对端和输入解释。 [历史压力结果](protocol-results.md)
- 512 连接体验窗峰值 RSS 为 45.50 MiB，超过当时 43 MiB 上限，保留原 FAIL。 [体验结果](experience-baseline.md)
- 功能互通、有限 ABI 窗、平台编译、真机、定速压力和扩展内存分别以实际执行记录为准。 [有限验证范围](mainline-validation.md) · [当前验收策略](validation-strategy.md)
