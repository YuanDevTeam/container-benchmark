# 容器服务端

压测与互通的原站、DNS 和协议对端均运行在 benchmark 管理的容器中。每次会话冻结[共享依赖镜像](prepared-image.md)、[容器内核](kernel-environment.md)和与来宾架构匹配的服务端产物。按组合选择[协议服务端](server-selection.md)。

普通矩阵为 CN 和 OTHER 提供两个独立原站，CN 原站同时承载测试 DNS，PROXY 窗另启协议对端。DIRECT 窗核对客户端出口，PROXY 窗核对协议对端出口，DNS 始终检查实际直连来源。仅在需要容量对照时保留本窗原站与对端，切换到 Linux Mihomo 客户端。

- Linux、macOS、Android 和 [OpenWrt 25](openwrt-25.md) 可使用 Apple Container 的自有 NAT 网络。Linux 和 OpenWrt 的 Vole CLI 均在客户端容器内自建 TUN，发生器在独立 LAN 命名空间中运行。OpenWrt 客户端使用独立路由器镜像。
- Windows UWP 使用本地 Docker Desktop Linux 引擎。IPvlan 业务网与管理链路由 [Windows 适配器](windows-docker.md)管理。
- 独立互通的客户端与服务端在同一自有容器网络中运行。控制文件由本次会话的工作目录传递，接收端按实际客户端容器地址核对来源。

每窗核验原站观察到的实际业务来源，记录镜像、内核、二进制、地址和结果回执。启动、路由、端口及清理只管理本次登记的容器和测试流量。结算后停止并等待本窗进程退出，保留必要的文字结论与通过证明。

Android 双有线测试使用单个 UDP 代理入口时，可在 Mac 的有线 DHCP 地址上分别绑定代理端口和 CN 原站的 DNS 端口，将数据报原样转发给本窗的容器。代理为每个客户端源端口分配独立 socket。DNS 可以在一个上游 socket 上转发不同事务 ID。不同客户端地址或端口使用相同 ID 时，转发器使用另一条 socket，保留每次查询和响应的原始字节。转发器接受已登记的手机 IP。若需要 Mihomo 对照，再临时授权同一容器网络中的 Linux 客户端。两端使用相同的监听地址、协议服务和原站。回执记录实际绑定、转发计数和退出状态。

Android Realm 对端在有线地址上开放独立的 STUN 和业务 UDP 端口。两个入口按客户端源地址和端口共享同一后端 socket，使 STUN 报告的地址可接收代理服务端发起的业务打洞。返回手机时按来宾实际发包端口选回对应入口。HTTPS 控制端口仍由容器发布。
