# 容器服务端

后续压测的原站、DNS 和协议对端运行在 benchmark 管理的容器中。每次会话冻结[共享依赖镜像](prepared-image.md)、[容器内核](kernel-environment.md)和与来宾架构匹配的服务端产物。按组合选择[协议服务端](server-selection.md)。

Linux 综合入口 `linux_compound` 用 `--image REF` 启动服务端和 Linux 真实 TUN 客户端。macOS 综合和弱网入口 `macos_ne_direct` 用 `--apple-container-image REF` 启动服务端，客户端访问本机 NE 与真实 utun。Windows 综合入口 `windows_uwp_compound` 用 `--docker-origin-image sha256:...` 启动 Docker Desktop 服务端，客户端访问本机签名 UWP VPN。各入口均为 CN 和 OTHER 提供独立的原站地址，CN 原站地址同时承载测试 DNS，PROXY 窗另启协议对端。 [MITM＋JS 综合压测](mac-full-pressure.md) · [Windows Docker 入口](windows-docker.md)

每窗核验原站观察到的实际业务来源，记录镜像、内核、二进制、地址和结果回执。启动、路由、端口及清理只管理本次登记的容器和测试流量。结算后停止并等待本窗进程退出，保留必要的文字结论与通过证明。

Android 双有线测试使用单个 UDP 代理入口时，可在 Mac 的有线 DHCP 地址上分别绑定代理端口和 CN 原站的 DNS 端口，将数据报原样转发给本窗的容器。代理为每个客户端源端口分配独立 socket。DNS 可以在一个上游 socket 上转发不同事务 ID。不同客户端地址或端口使用相同 ID 时，转发器使用另一条 socket，保留每次查询和响应的原始字节。转发器接受已登记的手机 IP。若需要 Mihomo 对照，再临时授权同一容器网络中的 Linux 客户端。两端使用相同的监听地址、协议服务和原站。回执记录实际绑定、转发计数和退出状态。

Android Realm 对端在有线地址上开放独立的 STUN 和业务 UDP 端口。两个入口按客户端源地址和端口共享同一后端 socket，使 STUN 报告的地址可接收代理服务端发起的业务打洞。返回手机时按来宾实际发包端口选回对应入口。HTTPS 控制端口仍由容器发布。

## 既有 VM 入口

旧 `interop` 和 `stress/compare` 的服务端适配器仍读取 `BENCHMARK_SERVER_VM`。仅在复现原 VM 结果时使用现有配置，传给 `python -m container_benchmark.server_vm CONFIG --check` 可离线检查格式。macOS 的 `--vm-config` 同样用于复现已有 VM 窗口。历史结论按原后端和输入解释。
