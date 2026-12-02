# VM 服务端

Interop、Linux 压测和 Mac 综合压测在同一专用 Linux VM 内启动协议对端、原站和 DNS。每个角色使用独立的 mount、PID 和 UTS 命名空间，由独立的 systemd 单元管理进程。客户端、参考客户端、发生器和 builder 继续使用各入口已有的后端。

## 网络和输入

推荐用独立子网的 Host Only 网卡承载 SSH 和 SCP，再用一张有线桥接网卡承载测试业务。两张卡均使用 DHCP。VM 从业务网卡获取默认路由和 DNS，管理网卡只保留管理子网的连接。编排通过 SSH 一次读取两张卡的实际 IPv4 租约及前缀，并在角色启动和代理发布时核对租约。

代理对端使用独立的网络命名空间，`private4` 提供一段 VM 内未使用的 /30，前两个可用地址分别用于 VM 和代理。编排只向 `clients4` 中列出的客户端发布代理业务端口。容器客户端经过 NAT 时填写 VM 所见的源地址。原站从真实连接中核验代理的内部源地址。

服务端夹具、配置和产物通过 SCP 暂存在 VM 本地。SSH 启停各角色并取回回执。需要在运行中交换启动信号或结算信息的夹具通过控制接口交换数据。业务流量使用桥接网卡。

macOS 真实 utun 的窗口按角色暂存工作目录。协议对端接收其对端目录，两个原站各自接收原站程序、分支配置、TLS 服务端材料和进程配置，CN 原站另接收 DNS 配置。各角色记录工作目录上传范围和实际归档字节数，结算时仍取回该角色产生的结果。

配置保存在忽略的 `.work` 下。将 `ssh` 指向能随 DHCP 租约解析的管理别名或主机名。`data.ipv4` 按顺序填写 CN 原站、OTHER 原站和代理入口，从当前业务网段的预留池取值。原站继续使用相同的端口组。每个角色在绑定前探测地址冲突，只在角色存续期间持有自己的 `/32`。换 VM 时使用实际网卡名、对应 LAN 的预留地址及客户端来源地址。

```json
{
  "ssh": "bench-vm",
  "management": {"interface": "enp0s2"},
  "data": {
    "interface": "enp0s1",
    "ipv4": ["192.168.50.81", "192.168.50.82", "192.168.50.83"]
  },
  "proxy": {
    "private4": "10.254.252.0/30",
    "clients4": ["192.168.50.42"]
  }
}
```

异机 Windows VMware Workstation 也可用一张有线桥接网卡，同时承载 SSH 和测试业务。配置省略 `management`，其余仍填写 `data.interface`、三个业务别名和 `proxy`。编排通过 SSH 读取该网卡当前的 DHCP 租约及来宾架构，临时持有三个专用的 `/32`，并用原租约做管理。代理出口仍用 VM 私网。macOS NE 保护管理地址的物理路由，单网卡前检及正式窗的原站控制请求复用一条 SSH 连接。

```json
{
  "ssh": "bench-vm",
  "data": {
    "interface": "ens33",
    "ipv4": ["192.168.50.81", "192.168.50.82", "192.168.50.83"]
  },
  "proxy": {"private4": "10.254.252.0/30", "clients4": ["192.168.50.42"]}
}
```

macOS NE 入口可接受架构对应的现成原站程序和官方对端目录。也可为两个参数分别提供包含 `linux-arm64` 和 `linux-amd64` 子目录的根目录。`--origin` 根目录下放置 `<平台>/mac-full-origin`，`--peer-artifacts` 根目录下放置 `<平台>/<对端文件>`。执行前按 SSH 发现的来宾架构选择并校验 ELF，Mac 上的 NE 和发生器保持本机架构。

旧的双 LAN 网卡租约配置仍可读取。`direct.bind` 的两个接口依次承载 CN 和 OTHER 原站，`proxy.interface` 复用其中一个租约。

```json
{
  "ssh": "bench-vm",
  "direct": {
    "bind": [
      {"interface": "enp0s1"},
      {"interface": "enp0s2"}
    ]
  },
  "proxy": {
    "interface": "enp0s2",
    "private4": "10.254.252.0/30",
    "clients4": ["192.168.50.42"]
  }
}
```

可用 `uv run --locked python -m container_benchmark.server_vm path/to/vm.json` 查看本次发现的地址，附加 `--check` 只验证配置格式。

互通入口以及依赖独立原站网络命名空间、IPv6 或直接可达代理本地地址的用例使用地址池模式。例如原站 TSO 调整和服务器在 UDP ASSOCIATE 中返回具体中继地址的 SOCKS5。地址池供这些临时命名空间使用。为原站保留至少两个空闲 IPv4，并为对端保留独立的 IPv4。两池独立，IPv6 槽位按相同顺序填写。

```json
{
  "ssh": "ubuntu@192.168.50.20",
  "direct": {
    "interface": "enp0s1",
    "ipv4": ["192.168.50.81/24", "192.168.50.82/24"],
    "gateway4": "192.168.50.1"
  },
  "proxy": {
    "interface": "enp0s2",
    "ipv4": ["192.168.50.83/24"],
    "gateway4": "192.168.50.1"
  }
}
```

用 `BENCHMARK_SERVER_VM` 指向配置文件，再运行原有 benchmark 命令。SSH 使用已信任的主机密钥。管理身份使用已有 sudo 权限，终端模式下可在首次启动时输入 VM 的 sudo 密码。编排会准备角色的本地目录和挂载点。

## 前检和记录

- VM 使用发行版自带的 Linux 7.3 内核，启动前核验实际内核、MPTCP、默认 BBR、签名强制校验和已注册的 TCP Brutal。容器继续遵循[容器内核要求](kernel-environment.md)。`--peer-kernel` 无法切换正在运行的 VM 内核。
- 安装原生 Linux 夹具所需的 Python、iproute2、iputils-arping、nftables、ethtool 和 OpenSSL。协议服务端继续使用匹配 VM 架构的官方产物。压力对端前检核验 2 MiB UDP 默认接收缓冲及实际 socket 读数。该内核设置在同一 VM 中共享，调整后应记录原站的实际环境。
- 双原站压测先从实际客户端路径探测 VM 所见的 DIRECT 源，代理业务使用 VM 对端的独立来源地址。需要同链路故障或额外子流的拓扑夹具依赖相应的实际路径。MPTCP 二子流用例在 VM 对端位于容器链路之外时记录为 `NOT_APPLICABLE`。
- 记录 VM 的启动身份、内核、角色命名空间、实际地址和已冻结的服务端产物。结束时停止并核对本轮 systemd 单元，移除本轮网络命名空间，拉回结算文件后删除 VM 暂存目录。停止或回执传输失败时保留本轮工作记录。
