# 历史 Linux 1 Gbps 压力结果

Linux ARM64 普通 Release CLI 在真实 TUN 上，以 1 Gbps 运行 60 秒并加载完整 CN GeoData。通过记录覆盖 **465 个主窗口**（455 个协议窗口、10 个 HTTP 处理窗口）和 **5 个额外保护与控制窗口**。各窗保留当时的 Core、对端、负载和内存政策。TCP 完整交付、内容与来源、DNS、负载持续时间和正常退出均按原窗验收。

主窗中 452 窗按 950 Mbps／1% 默认参考通过，13 窗按严格 Mihomo 参考通过，其中 1 窗也达到默认参考。额外窗口中两窗使用当时的相对 10% 规则。CPU 100% 为一个逻辑核，RSS 覆盖启动到 Stop／reap，UDP 丢包按实际发送包数加权。

## 实际代码来源

| Core | 对应生产变更 | 主窗口数 |
| --- | --- | ---: |
| `3fdee46` | 基线，普通 CLI 来自等价生产源码 `36a0b6f` | 70 |
| `e774a51` | H3 packet-up 48 KiB | 23 |
| `2ce2b90` | H1 packet-up 48 KiB | 365 |
| `6c3e3c2` | H2 请求 future 装箱 | 7 |

不同代际结果按各自测量身份解释。Mihomo 对照使用实测 `v1.19.33`。

## 额外保护与控制

| 组合 | 流量 | 对端 | Core | 吞吐 Mbps | CPU % | RSS MiB | UDP 丢包 % | 验收依据 |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `vless-tcp-tls-smux` | tcp | Mihomo | `6c3e3c2` | 936.038 | 61.966 | 38.430 | N/A | 相对 10% |
| `vless-xray-xhttp-h3-h2mux` | mixed | Xray | `2ce2b90` | 951.559 | 193.906 | 36.602 | 9.486360 | Mihomo 严格参考 |
| `vless-xray-xhttp-h3-h2mux` | udp | Xray | `e774a51` | 595.449 | 179.135 | 39.605 | 40.204311 | Mihomo 严格参考 |
| `vless-xray-xhttp-h3-smux` | udp | Xray | `6c3e3c2` | 689.758 | 187.451 | 38.883 | 30.751279 | 相对 10% |
| `vless-xray-xhttp-h3-yamux` | udp | Xray | `2ce2b90` | 754.421 | 171.872 | 38.977 | 24.321550 | Mihomo 严格参考 |

完整的 470 窗逐项指标和 18 组 Mihomo 配对结果保存在 Git 历史，可以执行 `git show c5fc537:docs/protocol-results.md` 查看。 [原始结果表](https://github.com/YuanDevTeam/container-benchmark/blob/c5fc537cb377d9f60aca8791eef668c7f12105ec/docs/protocol-results.md) · [已知问题](known-issues.md)
