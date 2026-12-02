# 容器服务端

后续压测的原站、DNS 和协议对端运行在 benchmark 管理的容器中。每次会话冻结[共享依赖镜像](prepared-image.md)、[容器内核](kernel-environment.md)和与来宾架构匹配的服务端产物。按组合选择[协议服务端](server-selection.md)。

Linux 综合入口 `linux_compound` 用 `--image REF` 启动服务端和 Linux 真实 TUN 客户端。macOS 综合和弱网入口 `macos_ne_direct` 用 `--apple-container-image REF` 启动服务端，客户端通过本机 NE 与真实 utun。两个入口均为 CN 和 OTHER 分别启动原站，CN 原站同时提供测试 DNS，PROXY 窗另启协议对端。 [MITM＋JS 综合压测](mac-full-pressure.md)

每窗核验原站观察到的实际业务来源，记录镜像、内核、二进制、地址和结果回执。启动、路由、端口及清理只管理本次登记的容器和测试流量。结算后停止并等待本窗进程退出，保留必要的文字结论与通过证明。

## 既有 VM 入口

旧 `interop` 和 `stress/compare` 的服务端适配器仍读取 `BENCHMARK_SERVER_VM`。仅在复现原 VM 结果时使用现有配置，传给 `python -m container_benchmark.server_vm CONFIG --check` 可离线检查格式。macOS 的 `--vm-config` 同样用于复现已有 VM 窗口。历史结论按原后端和输入解释。
