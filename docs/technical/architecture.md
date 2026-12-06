# KONE 技术原理与核心流量链路

KONE 的核心链路是：**客户端 → 内核路由 → TUN → sing-tun → KONE 流处理器 → 出站 → 目标服务**。响应沿对应会话反向返回。先由内核路由决定哪些报文进入 KONE，再由 KONE 规则决定这些流量如何转发；进入 TUN 不等于使用代理。客户端既可以是本机应用，也可以是 LAN 设备。

管理服务与数据面引擎有独立生命周期：无参数启动先运行管理服务，桌面用户通过托盘打开管理页面，明确启用后才创建 TUN 和捕获路由。Windows/macOS/Linux 普通权限管理服务通过独立授权的网络助手运行数据面，配置和凭据通过受保护的本机 IPC 传输。

## 1. 各层负责什么

| 层次 / 组件 | 职责 |
| --- | --- |
| 管理服务与前端 | 持久配置、授权、生命周期、诊断与观察 API；前端是根目录 `web/` 构建的离线静态资源，不参与报文转发 |
| KONE 主机内核 | 按路由把报文送往 TUN；处理 system/mixed 的客户端侧 TCP 状态；把回注报文送回本机应用或 LAN |
| TUN 设备 | 用户态读取发往虚拟接口的 IP 报文；写入的 IP 报文作为接收流量回注内核。Linux TUN、macOS utun、Windows Wintun 是平台实现 |
| sing-tun 协议栈 | 处理报文、透明 TCP 会话映射和 UDP 会话，调用 KONE 流处理器，恢复响应地址 |
| KONE DNS 服务 / Fake-IP 映射表 | UDP/TCP 查询、私有域名分流、真实响应缓存与有界历史；按规则返回 Fake-IP、真实响应或 REFUSED，三平台可选 IPv6 地址族 |
| KONE 流处理器 | 从 Fake-IP 恢复域名，读取配置快照，选择出站及 UDP 策略，管理连接生命周期 |
| 出站执行器 | 内置 direct/reject；HTTP/HTTPS CONNECT 支持 TCP，SOCKS5 和受支持的 Shadowsocks AEAD 方法支持 TCP/UDP |
| 上游代理服务器 / 目标服务 | 代理服务器执行代理协议并连接目标；目标服务处理客户端应用请求 |

DNS 服务、sing-tun 协议栈、流处理器和出站执行器属于同一数据面引擎；使用网络助手时，它们在助手进程中。时序图生命线表示职责，不一定表示独立进程。管理页面读取引擎的真实快照；助手失联会显示数据不可用，不用空数据冒充正常运行。

同一安装包通过 `core.stack` 选择三种运行模式：`system`（默认）使用系统 TCP 和 sing-tun UDP；`gvisor` 使用 gVisor netstack 处理 TCP/UDP；`mixed` 使用系统 TCP 和 gVisor UDP。这里只使用 gVisor 的 Go 网络栈，不运行容器或沙箱。更换协议栈不会增加代理协议能力或自动启用 IPv6，需要暂停后重新启用代理。

完整 `gvisor` 模式通过有界 channel endpoint 将 IP 报文交给 netstack，仅在协议栈初始化完成后开始投递报文，TUN 读写仍经过 KONE 的故障监督；断设备会进入同一停止/恢复链路。该桥接增加报文复制和固定容量队列，不代表比其他模式更快。system/mixed 的既有透明 TCP 路径和网关捕获能力保留。当前固定依赖仍是较早的三栈实现，不包含 sing-box 1.15 引入的新自有 TCP/IP 栈，见 [依赖与模式边界](sing-tun.md)。

旧的自建报文分发器、NAT、TCP/UDP relay 和 `pkg/tcpip` 已删除。生产入口只沿 [stack.go](../../pkg/kone/stack.go) → [flow.go](../../pkg/kone/flow.go) → [outbounds.go](../../pkg/kone/outbounds.go) 阅读；Fake-IP 地址池和 CIDR 匹配使用 `net/netip`。

## 2. example.com 如何经 Fake-IP 往返

### DNS：建立域名关联（分层版本）

假设规则选择代理 `office`。客户端查询 `example.com` 的 A 记录，KONE 返回示意 Fake-IP `10.192.40.8`。普通 IP 报文没有可靠的域名信息，后续依靠该映射恢复域名。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant D as KONE DNS 服务
    participant M as Fake-IP 映射表
    participant U as 上游 DNS 服务器
    C->>D: 查询 example.com A
    D->>D: 读取配置快照，判断规则
    D->>U: 获取真实地址及关联 CNAME，检查保护与规则
    U-->>D: 有限、仍有效的地址证据
    alt 需要保留域名身份
        D->>M: 获取或分配域名对应的 Fake-IP
        M-->>D: 10.192.40.8
        D-->>C: 返回 Fake-IP
    else 默认直连或拒绝
        D-->>C: 按规则返回真实响应、Fake-IP 或 REFUSED
    end
```

`[dns]` 可省略：启动前读取系统解析环境，热更新不重新发现已被 KONE 改写的 DNS。显式 `dns.servers` 可覆盖自动发现，`[[dns.rules]]` 可将私有后缀限定到指定解析器及接口；命中后不会因失败向公共解析器回退。DNS 客户端和服务端支持 UDP/TCP，上游 UDP 响应截断时重试 TCP。

DNS 服务监听与引导系统使用该服务是两件事。Linux 通过自有 resolved link 引导默认解析，macOS 通过自有临时解析服务引导；先预检，监听就绪后才启用，停机前恢复。macOS 临时服务的会话或所有权失效会触发统一停止，防止引导失效后继续显示正常；Windows 使用自有 NRPT 根规则；Linux 同时支持 resolved stub 与带所有权恢复的 resolver 文件方式。Host 接管系统 DNS，Gate 仅提供监听。不会解密应用自己的 DoH/DoT。LAN 客户端仍需按部署指南配置网关和 DNS。平台与内网边界见 [系统 DNS 引导](dns.md#系统-dns-引导) 和 [验收记录](../development/development.md#5-验收按风险定位)。

Fake-IP 映射与配置快照独立：热更新保留虚拟地址，新流量按最新规则选择出站；活动会话固定其映射，避免地址过早改指其他域名。TUN 地址及其后继地址留给设备/协议栈，不参与分配；未知或退役的 Fake-IP 会失败；持久化版本不会因 DNS 缓存过期释放地址归属，不能凭地址猜测域名。协议/端口规则在 DNS 阶段只建立捕获入口，到业务流到达时再作最终决定。

### TCP：恢复域名、连接出站、恢复响应地址

以 LAN 客户端 `192.168.10.20:53000` 访问 `10.192.40.8:443` 为例。system/mixed 由系统 TCP 栈处理握手、确认、重传和流重组，sing-tun 保存原始地址/端口并改写到内部监听端口；gvisor 则由用户态 netstack 完成这些 TCP 操作，无需内核 TCP 监听。两条路径都将客户端侧 `net.Conn` 和原始元数据交给 KONE。**这个 net.Conn 还没有连接目标服务。**

```mermaid
sequenceDiagram
    participant C as 客户端
    participant K as KONE 主机内核
    participant T as TUN 设备
    participant S as sing-tun 协议栈
    participant F as KONE 流处理器
    participant P as 上游代理服务器
    participant R as example.com
    C->>K: TCP 访问 10.192.40.8:443
    K->>T: 路由捕获 IP 报文
    T->>S: Read 取得 IP 报文
    alt system 或 mixed
        S->>T: Write 改写到内部 TCP 监听端口
        T->>K: 回注报文，系统 TCP 栈处理连接
        K-->>S: 接受客户端侧 TCP 连接
    else gvisor
        S->>S: 用户态 netstack 处理客户端 TCP 连接
    end
    S->>F: 回调 net.Conn 和原始源/目标地址
    F->>F: Fake-IP 反查 example.com，按快照选 office
    F->>P: CONNECT 获准真实 IP:443，保留原应用字节
    P->>R: 建立目标 TCP 连接
    F->>P: 复制客户端应用字节
    P->>R: 转发应用字节
    R-->>P: 返回响应字节
    P-->>F: 返回响应字节
    alt system 或 mixed
        F->>K: 写入客户端侧 net.Conn
        K->>T: 生成内部 TCP 响应报文
        T->>S: Read 内部响应报文
        S->>T: Write 恢复 Fake-IP 源地址及客户端目标地址
    else gvisor
        F->>S: 写入客户端侧 net.Conn
        S->>T: netstack 生成 Fake-IP 到客户端的 TCP 响应
    end
    T->>K: 回注恢复后的 IP 报文
    K-->>C: 本机交付或路由回 LAN 客户端
```

正确返回依靠 **Fake-IP 映射表**关联域名和虚拟 IP，以及选中协议栈维护的 TCP 会话状态。system/mixed 的透明 TCP 会话表还会关联原始与内部改写的地址/端口，gvisor 则直接由 netstack 维护原始会话。KONE 在客户端侧连接与出站连接之间双向复制应用字节，并保留 TCP 半关闭。

代理路径通常有三段 TCP：客户端到 KONE、KONE 到代理、代理到目标，各自维护 TCP 状态。HTTPS CONNECT 额外加密代理传输；KONE 无需解密应用自己的 TLS。选择 `direct` 时直接连接真实目标，省去代理段，响应恢复过程相同；选择 `reject` 时不建立出站连接。

代码：[DNS](../../pkg/kone/dns.go)、[映射表](../../pkg/kone/dns_table.go)、[地址池](../../pkg/kone/dns_ip_pool.go)、[流处理器](../../pkg/kone/flow.go)、[TCP 双向复制](../../pkg/kone/copy.go)。

## 3. UDP：先判断规则，再检查出站能力

**先匹配规则，再检查选中出站的 UDP 能力；不支持时默认拒绝。** sing-tun/gVisor 接收 UDP，出站执行器负责实际传输，二者不能互相代替。

| 规则选择 | 当前行为 |
| --- | --- |
| 内置 `direct` | 必要时按请求地址族解析真实地址，创建直连 UDP socket |
| 内置 `reject` | 拒绝，不解析目标、不创建出站 socket，也不执行回退 |
| SOCKS5 / Shadowsocks | 使用原生 UDP 关联或加密数据报；保留远端域名解析，不借直连替代 |
| HTTP/HTTPS，无 `udp-fallback` 或为空 | 拒绝 UDP，记录出站名称与不支持的原因 |
| 不支持 UDP 的代理，`udp-fallback = "direct"` | 用户明确允许直连，解析真实地址后通过真实出口发送 UDP |
| 不支持 UDP 的代理，`udp-fallback = "reject"` | 明确拒绝 UDP |

可选回退配置属于对应代理，而不是全局隐式行为：

```toml
[[outbounds]]
name = "office"
url = "http://127.0.0.1:8080"
# 默认拒绝 UDP；明确需要直连回退时才设置下面一行。
udp-fallback = "direct"
```

回退目标只允许内置 `direct` 或 `reject`。原生 UDP 能力优先；关联、认证、网络或传输失败不会再降级直连。SOCKS5 使用 TCP 控制连接和 UDP 中继，Shadowsocks 使用其加密数据报格式；外层传输仍走明确的真实出口。

例如客户端把发往 `udpstream.com` 的数据报发送到 Fake-IP：

```mermaid
sequenceDiagram
    participant C as 客户端
    participant S as sing-tun 协议栈
    participant F as KONE 流处理器
    participant O as 出站执行器
    participant R as udpstream.com
    C->>S: 经内核与 TUN 发送 Fake-IP UDP 数据报
    S->>F: UDP 会话回调和原始地址
    F->>F: 按一个配置快照反查域名并匹配规则
    F->>O: 检查选中出站的 UDP 能力与显式回退
    alt reject 或代理不支持且未允许回退
        O-->>F: 拒绝原因
        F-->>S: 关闭会话，不向目标发送
    else direct 或显式 direct 回退
        O-->>F: 允许 direct
        F->>F: 按请求地址族解析真实 IP
        F->>O: 创建直连 UDP socket
        O->>R: 发送数据报
        R-->>O: 响应数据报
        O-->>F: 读取响应
        F-->>S: 按原会话写回响应
        S-->>C: 恢复 Fake-IP 源地址，经 TUN 和内核返回
    else 出站支持原生 UDP
        O->>O: 建立 SOCKS5 关联或 Shadowsocks 数据报会话
        O->>R: 经代理传输域名和数据报
        R-->>O: 经代理返回响应
        O-->>F: 解封装业务数据报
        F-->>S: 按原会话写回响应
        S-->>C: 恢复 Fake-IP 源地址，经 TUN 和内核返回
    end
```

拒绝 UDP 不会把它转换成 TCP，应用是否改用 TCP 由自身协议决定。一次 UDP 会话保留创建时的快照；热更新只改变新会话。会话在取消、I/O 错误或空闲超时后关闭，退出等待读写任务结束。

## 4. 网关、生命周期与统计边界

Linux/Raspberry Pi 网关保留两种捕获方式：Fake-IP 子网/显式 CIDR 路由，或 `core.auto-route = true` 的两条 IPv4 `/1` 路由。后者保留原默认路由，更具体的系统路由仍优先；进入 TUN 后再按规则选择代理、直连或拒绝。管理员负责 LAN forwarding、DHCP、NAT/防火墙和回程路由，见[网关指南](../user/usage.md#6-linux--raspberry-pi-网关)。

`core.outbound-interface` 把代理传输、直连 TCP/UDP 和默认上游 DNS 绑定到真实出口，避免再次被全局路由捕获；专用 DNS 可绑定所属接口。回环代理和本地 DNS stub 保留回环路径。Linux/macOS/Windows 显式设置 `core.ipv6-network` 后支持 Fake-AAAA、CIDR6、TCP/UDP 和独立的 IPv6 捕获路由；首次管理配置按主机 IPv6 检测填写网段，文件模式默认关闭，见 [IPv6 边界](../user/configuration.md#4-tun出口与-ipv6)。未启用时，IPv6 业务可能绕过 KONE。

数据面 `Run(ctx)` 统一拥有设备、协议栈、DNS 监听和路由；持久管理监听由控制层独立管理。数据面失败逆序回滚，取消或信号退出关闭活动流量、恢复自有网络设置、关闭设备并等待任务结束。不会删除他人设备/路由；强杀和断电无法执行清理。配置快照原子发布，规则（含 IPv4/IPv6 CIDR）、代理 URL 与 UDP 回退可以热更新；core、DNS、管理/日志设置变化要求重启。CIDR 路由事务失败会回滚，无法完整回滚则停止引擎。详见[运行可靠性](runtime.md)。

TCP 和 UDP 都在流处理器中增量记账，长连接无需结束即可观察，零字节失败也有事件。上下行按客户端视角统计业务载荷，不把 IP/TCP 头、代理封装和主动诊断混进业务总量。明细有数量/时间上限，独立累计计数不随明细淘汰而丢失；进程归属异步查询，无法验证的 PID、远端来源或已退出进程显示未知。

Web 总览和连接列表读取 `/flows`，总览按 `active-proxy` 过滤实际走命名代理的已建立连接，并使用独立的累计出口计数与代理活跃数。累计摘要不依赖保留流/路径；命名分类有界，溢出明示为其他，direct 单独保留。`/state` 在特权分离时读取助手中的实际计数；取数失败不返回零值冒充空闲。列表/状态查询跳过图形构造，暂停归档继续提供累计出口，重新启用建立新统计会话。路径图接口与累计路径存储已删除；观察器只保留连接明细、独立出口累计与最近完整一秒的速率。清理明细不等于重置累计或停止网络。DNS 查询数、连接数、UDP 会话数和字节数是不同指标。

CI 在三种协议栈下使用独立 LAN、网关、上游命名空间，验证全局捕获、Fake-IP/literal TCP、直连 UDP、默认拒绝、显式回退、热更新和路由恢复；另有真实 Windows Wintun、macOS UTUN 验收和三平台 race。Raspberry Pi 长期吞吐、真实桌面授权窗口、网络切换与多 VPN 共存仍需部署验收。

## 5. 管理、版本与恢复

管理服务负责保存配置，数据面引擎负责应用配置。保存成功不代表已应用；应用成功也不代表某个目标已经可达。界面同时显示保存版本、运行版本和最近确认版本，写入携带基线版本并核对磁盘内容，避免覆盖另一页面或外部编辑。

域名、CIDR、出站和协议选择器可在线更新；系统路由就绪后原子发布策略，既有连接继续使用旧决定并持有其路由。在已观察的域名、CNAME 和地址中按最早显式规则选择策略，后面的默认规则不能覆盖更早的直连规则。临时域名规则带明确失效时间，失效后新连接按后续规则匹配；不会强拆旧连接或复用其 Fake-IP。涉及全局路由开关、DNS 或核心设置的变化仍要求重启。GeoIP 数据先验证文件格式和预期 SHA256，保留所选来源/许可说明，再显式切换并保留上一版；规则快照固定数据版本，支持离线内置库及可选双栈 MMDB，见 [GeoIP 数据源](../user/configuration.md#6-geoip-数据)。

网络助手和普通权限管理服务核验本机通道访问控制与进程身份，并按平台核验可执行文件：Windows 使用随机命名管道，macOS/Linux 使用私有目录内的 Unix 套接字。Linux 通过 `pkexec --disable-internal-agent` 请求当前桌面认证代理；助手检查父进程 PID/UID 和 `/proc/<pid>/exe` 的文件身份，普通权限管理端检查助手为 root 且双通道 PID 相同（普通用户不一定可读 root 的 procfs 身份）。目录/套接字分别为 0700/0600，网络配置与凭据只经 IPC 传递，助手不运行 Web 管理、不打开用户 profile。实际 TUN 名称/索引在网络配置前持久记录，记录失败就回滚；助手失联也走引擎清理路径。系统授权等待不会无限占住管理生命周期锁，超时后迟来的助手不能绕过已关闭的通道启动代理。

恢复记录只保存运行标识和最小资源身份，不保存代理凭据。正常退出先恢复系统 DNS，再关闭服务和恢复路由。异常结束后先检查遗留，不能仅凭熟悉的接口名称删除资源；无法证明所有权或恢复成功时明确阻断。检测到接口、路由或解析环境变化时停用代理，重新预检后再启用。

本机回环与真实接口单地址由规则层保护。全局策略的私网/直连子网是普通 direct 默认规则，用户可覆盖或删除；初始化标记防止重启重新生成。KONE 自身的代理/DNS socket 使用真实物理接口或启动前原生路由，避免递归接管，不据此豁免端点 IP 的其他业务。原生路由索引按最长前缀选择接口，分层版本先域名池再 IP 池，池内按用户顺序首次命中；旧版维持全局顺序。

## 6. 诊断证明什么

独立诊断与出站后台检查都属于有界控制流量，不重放应用请求。管理服务每分钟串行检查已启用且未关闭检查的出站，目标/目标 TLS 可配置；手动诊断保留并发容量。修改目标或删除出站取消旧检查，关闭管理服务终止任务；关闭页面和暂停业务代理不停止管理层检查。检查不参与业务统计，不自动调整路由。

诊断任务发布每个出口的等待、运行与最终结果，目标和配置版本固定；UI 按摘要行展开证据，不必等待整组完成。运行中的诊断固定引擎的 DNS 和出站快照；待应用配置不能冒充运行版本。记录的阶段区分目标解析、代理连接/认证/协商、上游代理 TLS 与目标 TLS。

TCP 成功不等于应用成功。Shadowsocks AEAD 本身没有目标连接确认，连上代理传输只能显示待确认；目标 TLS 校验成功才构成该目标 TLS 可达的证据。代理连接的对端 IP 是代理服务器，不能当作真实目标 IP。只有直连失败且代理有目标可达证据时才建议调整规则，仍需用户确认。

独立 UDP 诊断要求明确指定 DNS 服务器，只有匹配本次事务和问题的 UDP/DNS 响应才是往返证据，响应码和截断标志另行展示，不重试 TCP。HTTP/HTTPS 不支持 UDP 时直接报告能力不足，不采用业务回退策略，也不据此建议修改业务规则；它不证明 QUIC 或任意应用可用。目标、地址族、超时和请求限额见 [诊断说明](../user/troubleshooting.md)。

### 连接健康与临时选择

`connectionHealth` 属于网络引擎，包括 CLI 与特权助手；DNS 处理与业务失败仅投递有界元数据，不等待探测或持久化。2 个工作者处理当前路径与候选出口，共享预算同时限制突发 6 次与任意滚动一分钟 30 次实际连接尝试；协议适配器确认目标，443 域名探测保留 TLS 服务名，不读取业务载荷。私有解析范围的主动复核仅由用户发起，公共 DNS 回退不能跨越私有范围。

业务单端口失败先写入 observed 证据，完整检查的所有当前路径已测端口均失败后才进入 attention；任一当前路径端口成功则以 reachable 归档，保留失败子项。候选出口成功、未知与预算不足不算当前路径结果。真实业务回复可完成同样归档，不为成功流量额外调度探测。

`pkg/connectionhealth` 统一维护记录、状态转换、保留、查询和存储，`pkg/kone` 负责探测、上下文与路由，control/desktop 仅负责 HTTP、镜像和 IPC。异常账本与短期证据独立：摘要按目标/解析范围持久，逐代次校验，每目标最多 32 条结果、20 条转移，未处理异常最多 64 个，其他历史最多 7 天和 2,000 个目标，淘汰可见且不表示恢复；过期证据不能关闭异常，晚到结果不能撤销人工确认。网络进程使用独占的 `connection-health-ledger.json`，管理服务维护暂停镜像并分页读取；损坏与持久化错误不伪装为空记录。

临时选择绑定配置/网络代次、真实 IP、协议/端口和有效期，只作用于四池中的 FINAL。DNS 为已验证目标保留 Fake-IP 身份，实际拨号固定到已验证地址；系统保护和手工域名/IP 规则仍优先。更改规则或网络后旧选择失效，不迁移已有连接。公网 DNS 失败可经候选代理的 HTTPS DNS 取得地址，再重新判断规则。

Web 与助手通过 `HealthData` / `HealthAction` 传递结构化状态，管理入口为 `/connection-health`。重测与处理不改永久规则；固定规则经过证据复核、配置版本检查和运行应用反馈，并清除对应临时选择。一期 `/smart` 及协调器已删除，只保留统一健康接口。需求与边界见 [PRD](../requirements/prd.md#57-连接健康与-smart-智能分流)。

## 7. 名词定义

| 名词 | 本文含义 |
| --- | --- |
| 客户端 / LAN 客户端 | 发起应用请求的一端；LAN 客户端位于 KONE 网关后面 |
| KONE 主机 / 网关 | 运行 KONE 的机器；网关负责接收 LAN 转发流量 |
| 内核路由 / 捕获路由 | 内核选择下一跳的规则；捕获路由使指定地址族的报文进入 TUN |
| TUN 设备 / 回注 | 内核与用户态交换 IP 报文的虚拟接口；向设备写入表示把报文交回内核接收路径 |
| sing-tun 协议栈 | 把 IP 报文转换为透明 TCP 连接或 UDP 会话回调的组件 |
| 系统 TCP 栈 | 操作系统维护握手、序列号、确认、重传等 TCP 状态的实现 |
| gVisor netstack | gvisor 模式用于 TCP/UDP、mixed 模式用于 UDP 的 Go 网络栈，独立于代理协议 |
| Fake-IP / Fake-AAAA / 映射表 | 关联域名的虚拟 IPv4 / IPv6 地址及其映射，不等于真实目标地址 |
| 透明 TCP 会话表 | sing-tun 保存的原始与内部地址/端口关系，与域名映射分离 |
| 客户端侧连接 / 出站连接 | 客户端到 KONE 的连接 / KONE 创建的到目标或代理的连接 |
| 配置快照 | 一次原子发布的配置、规则、出站执行器与 GeoIP 数据；请求或会话保留其读取的策略代次 |
| GeoIP 数据集 / MMDB | 地址到国家代码的映射 / 可承载 IPv4 和 IPv6 查询的数据库文件格式；不证明目标可达 |
| 管理服务 / 数据面引擎 / 网络助手 | 持续在线的配置与操作入口 / 拥有 TUN 和业务转发的引擎 / Windows、macOS、Linux 中以独立授权运行引擎的进程 |
| 保存版本 / 运行版本 / 策略代次 | 持久用户配置修订 / 当前引擎应用的修订 / 规则或数据发布用于内部缓存失效的代次，三者不可混用 |
| 观察会话 / 采样窗口 / 冻结快照 | 一次引擎运行的统计范围 / 速率的明确时间区间 / 停止后保留的最终证据，不冒充实时流量 |
| 出站 / 代理出站 | 具名转发策略 / 以 name、url 及可选 udp-fallback 配置的代理 |
| direct / reject | 内置直连 / 内置拒绝目标，无需声明且名称保留 |
| UDP 会话 / UDP 回退出站 | 协议栈跟踪的 UDP 数据报关联 / 代理不支持 UDP 时由用户明确指定的替代策略 |
| KONE DNS 服务 / 上游 DNS 服务器 | 面向客户端提供 Fake-IP 策略的服务 / 真实解析使用的系统或显式 DNS 服务器 |
| 系统 DNS 引导 / 解析范围 | 让系统默认查询 KONE 的平台设置 / 某个域名或接口应使用的解析器；两者都不等于业务捕获路由 |
| 真实出口接口 / 上游代理服务器 / 目标服务 | 承载 KONE 出站的物理接口 / 执行代理协议的远端 / 实际应用服务 |

### 顶栏状态与连接归并

观察器的每秒桶独立记录代理载荷，`TrafficTotals.proxy_upload_rate/proxy_download_rate/proxy_active` 随 `/state` 经实际捕获源与 helper RPC 返回；直连及直连回退不计入代理速率。浮窗打开后才读取 summary-only `/flows` 与 `/dns/status`，后者只返回 DNS 状态，不向浏览器传输查询记录。`fake_ip_domains` 按两个活动地址族的归属键去重，持久所有者与 TTL 响应记录分开，退役池独立列出。

连接视图使用 `status=ended` 与 `proxy_only=true` 等服务端条件；出口按有效路径匹配，未建立时用尝试/期望路径。停机 helper 对 graphless 查询在保留快照上筛选、按稳定 ID 分页，并保留全局累计；图形查询继续拒绝无法复现的过滤条件。新 DNS 路由与合并 Traffic 兼容旧 URL，不改变代理生命周期。
