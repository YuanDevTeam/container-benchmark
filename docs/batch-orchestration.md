# 批量压力测试编排

Linux `stress --campaign` 默认以 1 Gbps 运行 60 秒，使用真实 TUN、Controller、完整官方 CN GeoData 和 [共享队列配置](../README.md#互通与传输压力入口)。综合 MITM＋JS 的轮次另见 [综合压测](mac-full-pressure.md#计划与断点)。

## 分组与检查点

- 同一客户端代理协议连续归组，每组最多 10 个组合。组内和组间串行，DIRECT 单独归组，H3 SMux 排在普通窗口和参考之后。
- 先做本组真实 TUN 前检，再执行正式窗口。启用 `--reference-on-failure` 时，对异常或未达标的正式窗口按原输入追加 Mihomo。前检、复检和参考独立记录。
- 每窗启动独立 Core、TUN 和客户端命名空间。窗口前后核验对端进程、端口和 cgroup OOM。计数增长、重置或不可读时标记 ERROR 并停止后续窗口。
- 每 5 组或尾组保存检查点，记录已完成、未通过和待测的精确窗口。存在未通过项时标记 `OPTIMIZATION_REQUIRED`，本批完成后集中定位。

## 精确选择与恢复

```sh
uv run --locked container-benchmark stress \
  --source vole=/absolute/path/to/Vole \
  --vole-binary /absolute/path/to/linux/vole \
  --campaign --reference-on-failure --rates 1000 --seconds 60 \
  --transports tcp udp mixed --window-selection /absolute/path/to/windows.json
```

`--window-selection` 接受组合名到流量模式列表的非空 JSON 映射，如 `{"tuic-uot-v2":["udp","mixed"]}`。`--tls13-window-selection` 同格式，限 Vision 的 TLS 1.3 应用 TCP。两者取并集，`--protocols` 可省略，显式给定时须与并集一致。用 `--list` 离线核对选择，速率通过 `--rates` 指定。

- 标准 60 秒、完整 CN DAT 的 campaign 使用 `conclusions/pressure-passes.json`。已有有效通过的窗口跳过，新通过窗立即保存。自定义时长、MetaDB、额外 RULE-SET、非 campaign 和 `--smoke-only` 路径独立运行。
- 公共层变动须明确选择受影响的精确窗口，使用原输入与 `--retest-passed` 复测。中断后从检查点的精确剩余集合续跑，保留历史 FAIL／ERROR 与原运行身份。
- 默认或参考性能达到后结束该项性能优化，完整性和其他独立指标继续判定。相对 10% 阶段只使用 `conclusions/optimization-rounds.json` 中匹配窗口的有效资格。 [验收策略](validation-strategy.md)

## 服务端与运行隔离

按 [服务端选择](server-selection.md) 下载、配置并启动对端。Vole 和 Mihomo 对照共用服务端；`peer_selection` 记录实际协议端和辅助层。每会话冻结依赖、规则、镜像与产物摘要。构建器在负载启动前结束。

Mieru UDP 载体窗、TUIC quic-relay 窗及其后一窗使用新一代对端及 TLS cover。开始下一代前确认上一窗客户端正常停止，窗口两端核验同代健康。MASQUE/IP 停止前核验活动流及清理，Mihomo 的 H3/IP 参考会话按其独立释放规则回收。WireGuard 最后停止以恢复转发状态。

保存结论及剩余窗口后，停止和回收本次拥有的资源。清理失败时保留原异常和未回收记录。 [隔离规则](../AGENTS.md#test-authorization-and-isolation)
