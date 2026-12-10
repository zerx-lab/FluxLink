# 02 · NAT 穿透与打洞架构设计

本层对应 `fluxlink-proto`、`fluxlink-sock`、`fluxlink-path` 与 `fluxlink-rv`。目标：在零外部 STUN/公共中继依赖前提下，最大化中国大陆与全球的直连建立率，同时保持协议无反射滥用面。

---

## 1. 两层分工架构与双模连接抽象

打洞逻辑与 QUIC 协议栈解耦为两层（参考 Tailscale MagicSock 与 iroh 1.0 实践，底层正式定型为 **`noq >= 1.7.0`**）：

```mermaid
flowchart LR
  subgraph L2["上层: noq >= 1.7.0 QUIC 引擎 (RFC 10069 多路径 + RFC 9221 DATAGRAM + QNT + QAD)"]
    CONN["PeerConn 统一抽象: Bi/Uni Stream + Unreliable DATAGRAM + PathEvent"]
    P0["Path 0: 虚拟中继路径（建连 + 加密信令；P2SP 用完 close，组网/设备直连转 Backup 热备）"]
    P1["Path 1..k: 直连候选路径（经 MappedAddr 虚拟地址注册 + PATH_CHALLENGE 正式验证）"]
    CONN --- P0
    CONN --- P1
  end
  subgraph L1["下层: MagicSock (fluxlink-sock) + PathEngine (fluxlink-path)"]
    MUX["虚拟 AsyncUdpSocket: MappedAddr 路由表 + RFC 9443 分流 + RAII 串行多 TTL + Path 0 GSO 拆包"]
    S0["主 UDP 双 socket（独立 IPv4 + IPv6 socket，按 OS 绑卡/源地址锁定）"]
    SB["临时生日攻击 / 交叉打洞 / QoS 迁移 socket 池（按需创建，胜出保留，其余立即释放）"]
    PR["RFC 9443 原始通道（0x0A/0x0B 认证微探测 = 20B；0x0C 逐跳认证中继 = +17B；0x0D 认证画像包 = 20B）"]
    TC["受控 TCP 兜底（TCP 映射/反拨 -> 独立临时句柄同时打开）；HTTPS/WS 443 经宿主 RelayTransport 或可选 ws-relay feature"]
    MUX --- S0
    MUX --- SB
    MUX --- PR
    MUX --- TC
  end
  L2 --> L1
```

### 1.1 `MagicSock` 虚拟 `MappedAddr` 映射层与 RFC 9443 零歧义分流铁律

#### A. 为什么必须引入 `MappedAddr` 虚拟地址表（解决 `noq::FourTuple` 与 `noq#738` 约束）
经 `noq 1.7.0` 源码核实存在三个底层事实：
1. `noq::FourTuple` 仅包含 `(remote: SocketAddr, local_ip: Option<IpAddr>)`，**没有 `local_port` 或 OS socket 区分符**。当生日攻击胜出 socket `SB[i]` 或 QoS 逃逸新建的本地 UDP 端口访问同一 `remote_addr` 时，无法仅凭 `FourTuple` 让 `noq` 区分不同底层 OS socket（而 `Endpoint::rebind_abstract` 会中断整台主机的其他连接）；
2. `noq::Endpoint` 在初始化时仅凭 `socket.local_addr().is_ipv6()` 设置单一 `ipv6` 标志；若为 IPv4 则拒绝一切 IPv6 远端，若为 IPv6 则把 IPv4 远端转为 IPv4-mapped IPv6；
3. 在 `noq` 中混用 `local_ip: None` 与 `local_ip: Some(ip)` 会触发已知上游缺陷 **`n0-computer/noq#738`**（导致 `early_discard_packet` 静默丢弃 `PATH_RESPONSE` 令路径验证卡死）。

**工程解法（对齐 iroh `UdpMappedAddr` 模式）**：
- `MagicSock::local_addr()` 始终向 `noq::Endpoint` 上报合成 IPv6 地址（如 `[::1]:port`），使 `endpoint.ipv6 == true`；
- `MagicSock` 内部维护双向映射表 `MappedAddr <-> RealRoute`，为每一条独立物理路径分配唯一的内部不可路由 IPv6 合成地址（保留段 `fd00:7f10::/32`）：
  - `RealRoute::Relay { target, session_id }`（Path 0 虚拟中继路径）
  - `RealRoute::MainV4 { remote }`（主 IPv4 socket 直连）
  - `RealRoute::MainV6 { local_v6, remote }`（主 IPv6 socket 锁定源地址直连）
  - `RealRoute::PooledSock { sock_id, remote }`（生日攻击胜出 socket 或单连接 QoS 换口迁移 socket）
- 传给 `noq::Connection::open_path_ensure` 的 `FourTuple` **始终为 `FourTuple::from_remote(mapped_addr)`（即 `local_ip: None`）**，100% 规避 `noq#738`；物理发包时由 `MagicSock` 查表路由到指定 OS socket 并直接通过 `noq-udp::Transmit.src_ip` 应用真实源 IP。

#### B. 为什么必须分两层 + RFC 9443 零歧义分流铁律
不能全部用 QUIC `PATH_CHALLENGE` 直接打洞（RFC 9000 要求 1200B 填充，1024 次生日攻击将突发 >1.2 MB 垃圾流量，且 QUIC 无法按包设低 TTL 或挂接百级临时 socket）：
1. **双端强制关闭 QUIC Bit Greasing**：`noq` 的 `EndpointConfig::grease_quic_bit` 默认开启（RFC 9287），会在发出的 Short Header **和** Long Header 上随机翻转 Fixed Bit（`noq-proto/src/connection/packet_builder.rs:139`）。遵循 **RFC 9443 §1 & §3**，**客户端 `fluxlink-path` 与服务端 `fluxlink-rv` / `Peer Relay` 两端必须同时显式设置 `EndpointConfig::grease_quic_bit(false)`**，确保双方互发的所有合法 QUIC 包首字节固定位于 `[64..=127]`（Short）与 `[192..=255]`（Long）。
2. **私有帧首字节占用 RFC 9443 未分配区间 `[0x04..=0x0F]`**：完全避开 STUN `[0..3]`、ZRTP `[16..19]`、DTLS `[20..63]`、QUIC `[64..127]`/`[192..255]`、RTP `[128..191]`：
   - `0x0A`：`ProbeReq`（`1B type + 1B flags + 6B session_tag + 4B seq_nonce + 8B truncated_mac = 20B`）；
   - `0x0B`：`ProbeResp`（`20B`，回显 `seq_nonce` 并附响应方 MAC）；
   - `0x0C`：`RelayData`（`1B type + 4B session_id + 4B seq + 8B keyed_blake3_tag + 内层已加密 QUIC 负载`，外层恒定 **17B**）；
   - `0x0D`：`NatProbe`（`20B`，含 64-bit 随机 challenge；仅由已完成 Retry 验证的 `RV1` 控制面 RPC 触发备用端口/备用 IP 单次回包至 `ctrl_conn.remote_address()`，按 IP 限速，杜绝反射）。
3. **≤20B 防无状态重置 & 严格 E2E MAC 密钥**：`ProbeReq`/`ProbeResp` 恒为 **20 字节**（< RFC 9000 §10.3 Stateless Reset 最小 21 字节）；其 8 字节 MAC 密钥**必须且只能来自端到端认证密钥**（经 Path 0 端到端 TLS 1.3 `noq::Connection::export_keying_material` 导出；若未来支持无 Path 0 的直打探测则使用双方密钥 E2E X25519 派生），**严禁由明文 `SignedTicket` 派生**，防止中继或日志泄露伪造探测响应。
4. **下层锁路 + 上层正验**：下层微探测锁定唯一胜出的物理路径后，在 `MagicSock` 分配对应 `MappedAddr`，立即经 `open_path_ensure(FourTuple::from_remote(mapped_addr), PathStatus::Available)` 注册为正式 QUIC 路径，由上层完成标准加密 `PATH_CHALLENGE`/`PATH_RESPONSE` 校验与切换。

### 1.2 为什么中继数据面必须用“17B 认证轻帧 UDP + 宿主/可选 HTTPS WebSocket 443”，绝不做 QUIC-over-QUIC

在 `Path 0`（经 `fluxlink-rv` 或 `Peer Relay` 完成端到端 QUIC 握手与兜底转发）的设计上，必须同时规避四个工程陷阱：
- **陷阱 1（可靠流套可靠流）**：外层若用 QUIC Stream 承运内层 QUIC，会造成双重拥塞控制与队头阻塞；
- **陷阱 2（1280B MTU 卡死 1200B Initial 包）**：IPv6 最小链路 MTU 为 1280B（UDP payload 上限 1232B），而 RFC 9000 强制 QUIC Initial 包 ≥1200B。外层若走 QUIC DATAGRAM（MASQUE），40–60B 外层封装会导致 `max_datagram_size < 1200B` 直接卡死握手；
- **陷阱 3（无外层认证的配额耗尽 DoS 与 NAT 端口重绑定断流）**：若 `0x0C` 不带每跳认证标签，同网段/同 CGNAT 攻击者伪造源 IP 发 54 个垃圾包即可耗尽 64 KiB P2SP 配额；且若死绑初始 `src_addr`，移动 5G 端口重绑定即静默断流；
- **陷阱 4（Path 0 GSO 错包与 DPLPMTUD 黑洞）**：`noq` 默认开启 GSO 与 DPLPMTUD（最高探测至 1472B），若 `MagicSock` 对合并的 GSO `Transmit` 只加一次 `0x0C` 帧头会导致后续分段全被丢弃，若放任内层 DPLPMTUD 超出 1200B 则叠加 17B 外层头后在 1280B IPv6 / NAT64（+20B）/ PPPoE（1492B）链路上触发黑洞。

**FluxLink 双通道认证无膨胀中继方案（由共享库 `fluxlink-relay` 实现）**：
1. **控制面（UDP 443 + 备用端口，标准 QUIC，`grease_quic_bit(false)`）**：客户端与中继维护一条轻量 QUIC 控制连接，完成 Retry 地址验证、3 倍抗放大、QAD `OBSERVED_ADDRESS` 观测、离线验票、配额续期，通过 `SessionAttach` RPC 双向激活会话（为 A、B 各自独立分配 32-bit `session_id_a`/`session_id_b`），并通过各自控制连接的 `export_keying_material` 导出独立的每跳 BLAKE3 MAC 密钥。
2. **UDP 中继数据面（同端口复用，首字节 `0x0C`，外层 17B）**：会话激活后，内层端到端加密 QUIC 包封装为 `[0x0C][session_id: 4B][seq: 4B][tag: 8B][inner_quic_packet]`：
   - **MTU 与 GSO 铁律**：`1200 + 17 = 1217B <= 1232B`，**100% 不分片穿过 IPv6 最小 MTU 与 NAT64/PPPoE**；`MagicSock` 在发送 Path 0 数据时，强制将 `noq` 的 GSO `Transmit` 按 `effective_segment_size()` 逐包拆分并独立加 17B 头，且将 Path 0 内层 UDP 负载上限锁定 `<= 1200B`（不对中继虚拟路径启用大于 1200B 的 DPLPMTUD）；
   - **逐跳认证、防重放与重绑定自愈**：中继在转发与扣除 `relay_quota_bytes` **之前**，必须校验 8B keyed BLAKE3 `tag` 与 `seq` 滑动防重放窗口，彻底杜绝伪造包刷爆配额的 DoS；合法认证包若来自新源地址（客户端 5G/家宽 NAT 端口重绑定），自动将改绑后的地址同步为该跳合法源地址（亦同步跟踪控制连接 `remote_address()`）；
   - 内层本身已是端到端 TLS 1.3 加密的 QUIC 包，免除双层对称加解密负载。
3. **标准 HTTPS + WebSocket 443 兜底中继（RFC 6455，兼容企业 `HTTP CONNECT` / `SOCKS5` 代理）**：
   - 服务端 `fluxlink-rv` 原生监听 TCP 443，提供标准 TLS 1.3 + `HTTP/1.1 Upgrade: websocket`（二进制帧承运内层加密 QUIC 包），穿透强管控企业防火墙与 DPI；
   - **客户端严格遵守零公网 HTTP 不变式**：核心 `fluxlink-sock`/`fluxlink-path` 默认**不内置**任何公网 HTTP/WebSocket 客户端；客户端经由宿主注入的 `RelayTransport` trait 接入（如 FluxDown `agent` 在 L2 `DeviceLink` 场景走统一出口 `egress.rs` 提供 WebSocket 流，P2SP 构建零公网 HTTP 依赖），同时提供可选 Cargo feature **`ws-relay`** 供独立 SDK / 组网宿主一键开启内置 HTTP `CONNECT`/SOCKS5 + WebSocket 拨号。
---

## 2. 端到端连接建立、路径升级与热切时序

```mermaid
sequenceDiagram
  participant A as A（发起方）
  participant C as 社区/宿主控制面（如 FluxLink 社区平台 / FluxCloud）
  participant R as 会合/中继节点 (fluxlink-rv)
  participant B as B（响应方）

  Note over B,R: B 与归属 RV 保持单条 QUIC 控制连接<br/>每 25s 保活（< 家用路由 60–90s 映射寿命）
  A->>C: 业务发现/匹配（由宿主经自身 HTTPS 出口完成）
  C-->>A: 对端公钥、初始候选 + 审计能力票据（含 app_id、policy_epoch、audit_trace_id、app_claims、RelayTarget、配额）

  alt 任一方已知公网/映射/静态端点直达（无中继直拨）
    A->>B: 并行直拨 QUIC（TLS 1.3 RPK 进入受限隔离槽，Stream 0 Frame 0 呈交 SignedTicket 鉴权放行）
  end

  A->>R: 经 QUIC 控制面提交能力票据（若为 Peer Relay，先经 B 归属 RV 发 PeerRelayInvite 引导 B 接入）
  R->>B: 离线验票并过 RevocationStore 后，经 B 控制面下发 SessionAttach { session_id_b, signed_ticket, peer_hint }
  Note over B,R: B 离线验票并经 PolicyGuard 校验 app_claims/policy_epoch，预注册 A 公钥钉扎，激活 session_id_b
  Note over A,R: A 与 B 各自在 MagicSock 注册 MappedAddr(Relay) 作为 Path 0，并从控制连接导出各自每跳 0x0C MAC 密钥
  A<-->B: 经 R 的 17B 认证 0x0C 轻帧 UDP（或 HTTPS/WS 443）完成端到端 QUIC + TLS 1.3 RPK 握手
  Note over A,B: 以下候选、策略与探测 MAC 密钥（export_keying_material）均在端到端加密连接内生成，R 不可见不可篡改

  A<-->B: 增量通告候选（LAN/Hairpin/IPv6/NAT64/PortMap/Reflexive/Static）+ NAT 画像
  par Stage 1: 低开销候选对错峰 20–50ms 并行竞速（覆盖阶梯 1a/1b/2/3/4/5/6）
    A->>B: 拓扑感知 RAII 串行低 TTL 预热 -> 20ms 认证微探测（0x0A/0x0B，20B，收到即回）
    B->>A: 拓扑感知 RAII 串行低 TTL 预热 -> 20ms 认证微探测（0x0A/0x0B，20B，收到即回）
  end
  Note over A,B: 首个命中在 MagicSock 分配 MappedAddr 并 open_path_ensure + PATH_CHALLENGE 接管；更优路径随后可抢占升级<br/>若 Stage 1 全败，按 NAT 组合进入 Stage 2（端口预测/块内生日攻击/ADM-APDM 交叉打洞/三级 TCP）
  alt Ephemeral 模式（如 P2SP 加速）
    A<-->B: 切换数据至 Path 1，立即 Path::close() 关闭中继 Path 0（失败且配额耗尽则断连换候选）
  else Persistent 模式（如跨网设备直连 / 未来组网）
    A<-->B: 将中继 Path 0 设为 PathStatus::Backup（零日常流量）<br/>直连闪断/切网时瞬间回落 Backup 不断上层会话，同时后台重新打洞并在线续期票据
  end
```
---

## 3. 候选收集与主动 NAT 画像

### 3.1 候选收集（并行、增量通告）

1. **Host 候选与 IPv6 源地址治理（经宿主 `NetworkPolicy` 过滤）**：
   - 使用纯安全跨平台 crate **`netdev 0.48+`**（`MIT`，替代不暴露 IPv6 状态标志的 `if-addrs`/`network-interface`）枚举活跃物理网卡的私有 IPv4 与全球单播 IPv6（排除 link-local、回环、ULA `fc00::/7`）。
   - **RFC 8981 临时隐私地址治理**：基于 `netdev` 提供的 IPv6 地址标志过滤 `deprecated` / `tentative` / `duplicated` 地址；向 RV 观测与向对端打洞时在 `MagicSock` `MappedAddr -> RealRoute::MainV6 { local_v6, remote }` 中显式锁定同一 `local_v6` 并通过 `noq-udp::Transmit.src_ip` 发送，确保发往 RV 与发往对端的源 IP 100% 一致且不触发 `noq#738`。
   - **跨平台免 root 网卡绑定矩阵（`socket2 = { version = "0.6", features = ["all"] }`）**：
     - **Linux / Android**：优先使用内核 ≥5.7 免特权的 `bind_device_by_index_v4` / `bind_device_by_index_v6`（`SO_BINDTOIFINDEX`）；`set_mark`（`SO_MARK`）需 `CAP_NET_ADMIN`，仅限未来特权 TUN/Mesh 守护进程使用；
     - **macOS / Apple**：使用 `bind_device_by_index_v4`（`IP_BOUND_IF`）+ `bind_device_by_index_v6`（`IPV6_BOUND_IF`）；
     - **Windows**：`socket2 0.6` 无 `IP_UNICAST_IF` 封装，默认通过 `Socket::bind(local_ip:0)` 绑定目标物理网卡 IP 实现选路（未来组网需要强制绕过自家 TUN 时再经审计封装 `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）。
2. **Server-Reflexive 候选**：与至少 **2 个不同公网 IP** 的会合节点（每节点 2 端口）建连，通过 `noq` 原生 QAD `OBSERVED_ADDRESS` 获取观测地址；**与数据面共用同一主 UDP socket**（独立 IPv4 + IPv6 双主 socket），确保观测端口即实际通信端口。
3. **Port-Mapped 候选（可注入 `PortMapper` trait，可选 `portmap` feature）**：
   - **正式定型：`igd-next 0.18+`（`features = ["aio_tokio", "ipv6"]`，`MIT`）+ `crab_nat 0.8+`（`MIT`）**，放弃 `librqbit-upnp`（写死 TCP + 拉 `reqwest`）且不单独依赖 `portmapper 0.20`（源码核实其未开 `ipv6` feature 且对 IPv6 网关返回 `Err(NotIpv4)`）。由此完整覆盖 UPnP IGD（UDP+TCP）、**IGD:2 `WANIPv6FirewallControl` IPv6 防火墙开孔**、NAT-PMP 与 PCP。
   - **防 SSDP CallStranger 公网 SSRF 硬守卫**：向任何 SSDP 发现的 `LOCATION` 或 SOAP `controlURL` 发包前，强制校验：① 主机必须是字面量 IP（禁止域名解析）；② 必须落在本机物理网卡的 RFC 1918 私有或链路本地子网内；③ 必须与 SSDP 响应包的 UDP 源 IP 一致，否则立即拒绝，确保 100% 绝不触碰公网出口。
   - 申请到的映射端口**必须由会合节点回测确认可达**才标为 `Reachable`，避免双层 NAT 下路由器返回假阳性映射。
4. **NAT64 / 464XLAT 合成候选（RFC 7050，面向 IPv6-only 移动/校园网）**：检测到本机仅具 IPv6 出口时，通过宿主/系统解析 `ipv4only.arpa` 探测运营商 NAT64 前缀（如 `64:ff9b::/96`），自动为对端纯 IPv4 候选合成 IPv6 候选参与直连探测；若不存在可用 NAT64 则经双栈 `fluxlink-rv` / Peer Relay 桥接。
5. **静态端点候选（Static Endpoints，面向公有云 VPC / K8s / NLB）**：允许节点显式宣告固定公网 `IP:port`（跳过自动发现），同时服务于直连节点与云端自托管 Peer Relay（进入能力票据前须经控制面主动签名挑战验证归属权）。

### 3.2 主动 NAT 画像（按网络指纹缓存，切网重测）

ProbeLab 实测有 42.5% 节点因观测不足无法判定映射轴；因此必须在入网/切网时主动跑一次 ~300ms 轻量探测：

| 画像字段 | 探测方式（全部免 root、零 `unsafe`） | 工程用途 |
|---|---|---|
| `mapping_behavior` | 同 socket 发往 RV1:P1、RV1:P2、RV2:P1 | 区分 `EIM`（稳定）/ `ADM`（地址相关）/ `APDM`（地址+端口相关） |
| `filtering_behavior` | 经已 Retry 验签的 `RV1` 控制连接发 RPC，触发 RV1:P2 / RV2:P1 向 `ctrl_conn.remote_address()` 回固定 20B `0x0D`（含 64-bit challenge） | 区分 `EIF`（不限）/ `ADF`（限 IP）/ `APDF`（限 IP+端口），零未鉴权反射 |
| `port_alloc` | **双轴采样**：① 单 socket 探 ≥3 个不同 `(RV_ip, RV_port)` 测真实 APDM 目的步长；② 新开 4–6 个临时 socket 探 RV1:P1 测端口块；若出现有界非顺序聚类（最近邻间距 <2048）再补发 12–16 探针精确聚类 | 区分 `Preserve` / `Sequential(delta)` / `BlockRandom(Vec<RangeInclusive<u16>>)`（支持电信 5G 双离散端口块）/ `FullRandom` |
| `port_drift_rate` | 间隔 50ms 采样 2–3 次 `Sequential` 端口推进量 | 估算同 NAT 并发连接导致的端口推进速度 $\Delta P / \Delta t$，驱动单向非对称预测窗口 |
| `hairpin_supported` | 向自身已观测公网 `IP:Port` 发 1 个含 **128-bit 本地随机 nonce** 的 20B 自检包 | 实测 NAT 是否支持 Hairpin 回环（防旁路伪造），精准分流共享公网 IP 场景 |
| `mapping_ttl_s` | 后台静默回测（可选，默认保守取 60s） | 决定保活周期（默认 25s） |
| `ipv6_state` & `nat64_prefix` | RV IPv6 回测 + RFC 7050 `ipv4only.arpa` | `None` / `InboundOpen` / `StatefulFirewall` / `Nat66` 及 NAT64 合成前缀 |
| `udp_ok` & `cgnat_or_double_nat` & `proxy_env` & `gw_rtt` | RV UDP 建连 + 出口/接口 `100.64.0.0/10` 检测 + 宿主代理配置 + 可选本地网关 RTT | 识别 UDP 封禁/企业代理、驱动拓扑感知 TTL 预热阶梯、无特权时自动降级 `RTT_to_NAT` |

---

## 4. 全 NAT 组合策略矩阵（14 级）与数学依据

记号：
- **可达**：公网无拦截 / 经验证的端口映射 / 静态端点 / IPv6 入站放行。
- **稳定（EIM）**：映射端口不随目的地址变化（NAT1/NAT2/NAT3）。
- **端口保留型对称（PreserveSym）**：映射虽为地址/端口相关，但在端口无冲突时优先保留本机绑定端口（`port_alloc == Preserve`）。
- **顺序对称（EasySym）**：映射随目的地变化，但按固定步长（±1/±2 等）单向递增或递减。
- **随机对称（HardSym）**：映射随目的地随机分配（全空间 $S=65535$ 或 CGNAT 端口块 $S \approx 256\text{–}2048$）。

| # | 双方组合 | 采用策略 | 理论成功率 | 依据 / 备注 |
|---|---|---|---|---|
| 1a | 同局域网（同子网可达） | 交换私网 Host 地址直连 | ~100% | 零 NAT 穿越，最高路径优先级 |
| 1b | 同公网 IP 但不同子网（如企业 VLAN / 同小区 CGNAT） | 若 `hairpin_supported == true`，互打公网观测地址回环直连；否则**立刻跳过私网等待**，直接走 IPv6 / Peer Relay / RV | Hairpin 支持时 ~100% | 避免在共享 CGNAT 出口下白等私网探测超时 |
| 2 | 任一方可达 / 静态端点 × 任意 | 直拨；若响应方不可达则由可达方反向拨号 | ~100% | IMC'26 证实反向连接极有效 |
| 3 | IPv6 防火墙 × IPv6 防火墙 | 优先尝试 IGD:2 `WANIPv6FirewallControl` 开孔，同步执行源地址锁定的双方同时打开（IPv6-only 辅以 NAT64 合成） | ~100% | 无地址翻译，大陆最大单项杠杆 |
| 4 | 稳定 × 稳定 | RTT 对齐同时打开 + 串行多 TTL 阶梯预热 + 20ms 触发检查 | 实测 83%，理论 ~100% | ProbeLab 82.9%；预热与精确同步消除余下失配 |
| 5 | 稳定(EIF/ADF) × 任意对称 | **免搜索直打**：对称方先向稳定方发包，稳定方回发至观测到的实际源端口 | ~100% | 稳定方过滤不限端口，对称方新分配端口直接生效 |
| 6 | 稳定(EIM) / PreserveSym × 端口保留型对称（PreserveSym） | **零搜索确定性直打**：双方提前约定 2–4 个随机高位本地端口并同时绑定互发，直接命中保留端口 | 高（无端口冲突时 ~100%） | 覆盖大量华为/中兴光猫、OpenWrt 与企业防火墙；注：`EasySym/HardSym × PreserveSym` 落入阶梯 7/8/9（由 `PreserveSym` 作可预测侧） |
| 7 | 稳定(APDF) / PreserveSym × 顺序对称（EasySym） | 顺序方采样新基准 $P_0$ 与漂移率 $\Delta P/\Delta t$，按步长方向**单向非对称偏置**窗口扫描（不再对称 `±25` 浪费一半探针） | 高 | 比固定双向扫描包量减半、抗并发漂移更强 |
| 8 | 稳定(APDF) / PreserveSym × 块内随机对称 | **块内生日攻击**：对称方开 $k$ socket，稳定方仅在聚类端口块集合 $\bigcup S_i$ 内随机探测 $n$ 端口 | $S=1024, k=64, n=64 \Rightarrow 98.2\%$ | 探测包降至全空间 1/64，支持多离散端口块 |
| 9 | 稳定(APDF) / PreserveSym × 全空间随机对称 | **全空间生日攻击**：对称方开 $k=256$ socket，稳定方探 $n=256\text{–}1024$ 端口 | 64%–98% | Tailscale 数学模型；仅在候选不足时按预算触发 |
| 10 | 顺序对称 × 顺序对称 | 双方各自采样基准与 $\Delta P/\Delta t$，单向偏置窗口双向预测 | 中等 | 优于固定步长无漂移补偿方案 |
| 11 | **顺序对称 × 块内随机对称** | **ADM/APDM 分层交叉打洞**：<br/>• 至少一方为 **ADM** 时：顺序方单向窗口覆盖 $w=24$，块内随机方开 $k=64$ socket 双向互打；<br/>• 双方均为 **APDM** 时：受限于真实包量 $N_B = k \cdot W$，仅在预算内执行轻量探测（如 $k=16, m=16, W=24 \Rightarrow 384$ 包）或直接切换 Peer Relay / 下一候选 | ADM 时 ~70%–78%；双 APDM 轻量预算下 ~20% | 严格区分 ADM 与 APDM 避免包量超限；至少一方为 ADM 时可正面超越 EasyTier |
| 12 | 随机对称 × 随机对称 | **放弃直打**（`Ephemeral` 换下一候选；`Persistent` 优先切同城/同网 **Peer Relay**，其次中心 RV） | 直连 0.01%（放弃） | 避免耗尽 CGNAT 端口配额，靠 Peer Relay 保证高吞吐 |
| 13 | UDP 封禁 / 企业强制代理 / QoS 逃逸失败 | **三级 TCP/代理兜底**：① TCP UPnP/PCP 映射 + 反向拨号 → ② 独立临时句柄受控 TCP 同时打开（按 OS 策略门控，Windows 禁用通用监听 `SO_REUSEADDR`）→ ③ **HTTPS + WebSocket 443**（经宿主 `RelayTransport` 或可选 `ws-relay` 支持 `HTTP CONNECT`/`SOCKS5` 企业代理） | 全网兜底 ~100% 连通 | 明确标注 `TransportMode::TcpFallback`；企业强代理/DPI 100% 可通（注：运行时 UDP QoS 换口/切 IPv6 逃逸为 §5 独立守护机制） |

### 4.1 关键数学公式

1. **群体连通率**（P2SP 核心指标）：当 tracker 返回 $n$ 个候选做种者，单对直连成功率为 $p$ 时，至少建立 1 条直连的概率为
   $$P_{\text{swarm}} = 1 - (1 - p)^n$$
   即使在恶劣网络 $p = 0.5$，取 $n = 5$ 时 $P_{\text{swarm}} = 96.9\%$；取 $n = 8$ 时达 $99.6\%$。

2. **单侧生日攻击碰撞概率**（稳定方固定端口，对称方在大小为 $S$ 的端口空间随机分配）：
   $$P_{\text{hit}} = 1 - \frac{\binom{S - k}{n}}{\binom{S}{n}} \approx 1 - e^{-kn/S}$$
   - 全端口空间 $S = 65535$：$k = 256, n = 1024 \Rightarrow P \approx 98.2\%$。
   - CGNAT 端口块 $S = 1024$：$k = 64, n = 64 \Rightarrow P \approx 98.2\%$（包量仅为全空间的 **1/64**）。

3. **交叉打洞碰撞概率（区分 ADM 与 APDM）**：
   - 当至少一方为 **ADM**（外网端口不随目的端口变化）时：顺序方预测窗口命中真实端口的概率为 $p_{\text{seq}}$，同时向块内随机方的端口块 $S$ 随机发 $m$ 端口，随机方在块 $S$ 内开 $k$ socket 即可稳定复用同一映射端口，$P \approx p_{\text{seq}} \cdot (1 - e^{-k \cdot m / S})$（$S=1024, k=64, m=24, p_{\text{seq}}\approx 0.9 \Rightarrow 70\%\text{–}78\%$）。
   - 当双方均为 **APDM**（每换一个目的端口即生成新映射）时：随机方每个 socket 必须遍历顺序方的整个预测窗口 $W$（总包数 $N_B = k \cdot W$），受 `≤100 pkt/s` 风控硬限约束，仅在轻量预算（如 $k=16, m=16, W=24 \Rightarrow 384$ 包）内尝试（$P \approx 1 - e^{-256/1024} \approx 22\%$），超预算即直接放弃转 Peer Relay / 换候选。

4. **单向漂移偏置窗口**（递增型 `delta > 0`，递减型对称取反）：
   $$W_{\text{inc}} = \Big[P_0 + \delta - 2,\; P_0 + \delta + \big\lceil \text{drift\_rate} \cdot \text{RTT}_{L \leftrightarrow I} \big\rceil + W_0\Big]$$
   仅向实际推进方向扩张窗口，消除传统对称扫描约 50% 的无效探针。

5. **NAT-to-NAT 同步等待时间与免特权安全降级**：
   $$T_{\text{wait}} = \frac{1}{2}\Big(\text{RTT}_{L \leftrightarrow I} + \text{RTT}_{L \leftrightarrow \text{NAT}_L} - \text{RTT}_{I \leftrightarrow \text{NAT}_I}\Big)$$
   **免 root 工程落地**：普通非特权进程无法开 Raw ICMP Socket 或跨平台读 `MSG_ERRQUEUE`。当 `PortMapper` 已知本地网关 IP 时用普通探测估测第一跳 RTT；处于多层 CGNAT 无法测准 $\text{RTT}_{\text{NAT}}$ 时，公式自动安全退化为标准半程等待 $\frac{1}{2}\text{RTT}_{L \leftrightarrow I}$，由 `20ms` 高频触发检查窗口吸收 ±15ms 以内的接入时延不对称。

---

## 5. 两阶段并行状态机、免 root 预热与运行时 QoS 逃逸

- **Stage 1：轻量候选对错峰并行竞速（Trickle ICE / Happy Eyeballs，覆盖阶梯 1a / 1b / 2 / 3 / 4 / 5 / 6）**：
  - 端到端连接建立后，将所有**低开销候选对**按优先级排序（`LAN Host > Hairpin(若支持) > IPv6 > Port-Mapped / Static > IPv4 EIM×EIM > EIF/ADF×任意对称(阶梯 5) > EIM/PreserveSym×PreserveSym(阶梯 6)`），以 **`20–50ms` 错峰间隔并行发射**探测；
  - 任意候选对首个收到 `0x0B` 回包即立刻在 `MagicSock` 注册对应 `MappedAddr` 并经 `noq::Connection::open_path_ensure(FourTuple::from_remote(mapped_addr), PathStatus::Available)` 完成加密 `PATH_CHALLENGE` 接管业务；若更优路径（如 LAN 或低延迟 IPv6）在随后几百毫秒内验证通过，自动抢占升为主路径。
- **Stage 2：高代价策略受控升级（仅在 Stage 1 超时无命中时触发）**：
  - 根据双方 NAT 画像直接选定最匹配的单一高阶策略（单向偏置端口预测 / 块内生日攻击 / ADM-APDM 分层交叉打洞 / 全空间生日攻击 / 三级 TCP 兜底），避免盲目串行浪费时间；
  - 最多 2 轮变策略重试（含在票据 `ALLOW_ROLE_REVERSAL` 置位时的角色交替，或从 UDP 升级至三级 TCP/代理兜底）；全部失败则标记候选对冷却：`Ephemeral` 换候选，`Persistent` 保持 `Path 0` 中继或切换 **Peer Relay**。
- **拓扑感知免 root 串行低 TTL 预热（零 `unsafe`、RAII 安全恢复、防误伤同城近跳）**：
  - 规避无 Raw ICMP 权限与同城 4–6 跳误触对端防火墙的双重陷阱，按网络拓扑分级发射：
    - LAN / Hairpin / Open 候选：**完全跳过**预热；
    - **IPv6**（家宽直连光猫无 CGNAT）：仅发 **`hop_limit = 2`**（1 包 = 20B）；
    - **IPv4**：默认仅发 **`TTL = 2`**；仅当画像检测到 CGNAT（`100.64.0.0/10`）或双层 NAT 时追加 **`TTL = 4`**；仅当实测对端 RTT ≥ 25ms（排除 4–6 跳同城近邻）时才追加 **`TTL = 6`**。
  - **RAII 守卫与低锁开销**：初始化主 socket 时通过 `ttl_v4()`/`unicast_hops_v6()` 缓存 OS 默认 TTL（Windows=128、Linux/macOS=64）；预热在非阻塞短临界区内通过 RAII Guard 设置低 TTL → 同步发出微包 → **`Drop` 时无条件恢复缓存默认 TTL**（绝不跨 `.await` 持锁，异常/`WouldBlock` 下零 TTL 泄漏）。
- **高频探测 + 触发检查（Triggered Check）**：周期探测间隔 `20ms`；收到对端 `0x0A` 探测包立刻回发 `0x0B` 确认不等下一周期（实测可将建连从 250ms 压至 88ms）。
- **运行时 UDP QoS 限速 / 断流逃逸守护（独立于阶梯 13）**：
  - 持续采样 `noq::PathStats`（丢包率、拥塞事件、有效吞吐与空闲断流）；若发现 UDP 虽然建连成功却出现持续高丢包（如 >15%）或被运营商五元组 QoS 锁死极低速率：
    1. 优先尝试**切 IPv6 路径**，或新建临时本地 UDP socket 并在 `MagicSock` 分配**新的 `MappedAddr(PooledSock)`** 经 `open_path_ensure` 触发单连接 **QUIC Connection Migration**（逃离五元组流控且不干扰同主机其他连接）；
    2. 若新路径仍异常，再降级至阶梯 13 三级 TCP/代理兜底。
- **切网热恢复与在线续期（长会话支持）**：监听网络接口变化，触发 `noq::Endpoint::handle_network_change` + 增量重采候选；`Persistent` 模式下直连闪断自动回落 `PathStatus::Backup` 中继不断上层会话，控制流在票据到期前主动在线续期。
- **防风控硬预算**：每台设备限制并发进行的生日攻击/交叉打洞最多 1 个、单次探测速率 ≤100 pkt/s、端口扫描随机洗牌防连续段特征、每小时触发次数硬上限；检测到疑似扫描阻断时自动跳过第 8/9/11 级。
- **映射保活**：在线响应方与归属会合节点的单条 QUIC 控制连接每 `25s` 发送一次保活（< 家用路由 60–90s 老化时间），纯网络交互、零磁盘 I/O。

---

## 6. 会合节点（`fluxlink-rv`）、一等 `Peer Relay` 与边缘网关边界

- **统一中继模型（共享库 `fluxlink-relay`）**：
  - 将 `0x0C` 17B 认证转发循环、`ticket_id` 有界 TTL 防重放账本、`SessionAttach` 状态机、速率限制器、**`RevocationStore` 热撤销阻断器**与**结构化中继 `AuditSink`** 抽离为独立零 DB 库 crate **`fluxlink-relay`**；
  - 独立无状态二进制 `fluxlink-rv` 与 `fluxlink-path`（可选 `peer-relay` feature）直接复用同一套实现，零代码分叉。
  - **一等 `Peer Relay` 引导与防 SSRF**：任意公网可达节点或位于云 NLB 后的节点（支持 `--static-endpoints` 声明静态入口）开启 `peer-relay` 后，控制面须先对其每个 `static_endpoint` 执行**主动签名挑战回测**（且默认拒绝私网/回环/链路本地/云元数据段 `169.254.169.254` 等，私有组网显式白名单除外）才允许签入票据；建连时由发起方或控制面通过响应方 B 常驻的归属 RV 控制连接（或控制面 WS）下发 `PeerRelayInvite`，引导 B 接入目标 Peer Relay 完成 `SessionAttach`。
- **协议与端口**：
  - 主监听 UDP（如 443 + 备用高位端口以配合 NAT 过滤探测）：**服务端必须显式 `EndpointConfig::grease_quic_bit(false)`**；同端口经 RFC 9443 首字节分流——QUIC 控制面（地址观测 QAD、离线验票、`SessionAttach` 与配额续期）+ 17B 认证 `0x0C` UDP 数据转发面 + 认证 `0x0D` 过滤探测回包；
  - 兜底监听 TCP 443（**标准 HTTPS + `Upgrade: websocket` RFC 6455 二进制帧**）：原生兼容企业强制 `HTTP CONNECT` / `SOCKS5` 代理与 TLS/HTTP DPI 防火墙；客户端通过宿主 `RelayTransport` 或可选 `ws-relay` feature 接入；
  - *(可选边缘扩展，不进入核心传输库)* 若未来非下载器场景需支持浏览器端直连，可在边缘 `fluxlink-rv` / 网关节点增设 WebTransport / WebSocket 适配层桥接至内部节点，保持核心 `fluxlink-path` 纯净轻量。
- **拓扑与 DNS**：
  - 中国大陆至少部署 **2 个不同公网 IP**（不同云/BGP 线路，双栈 IPv4+IPv6）；海外部署至少 1–2 个节点（亚太/欧美）；
  - 域名采用**仅 DNS 解析记录（A/AAAA）直连**，不经过阿里云 ESA 或 Cloudflare HTTP 代理。
- **离线验票、防重放与防滥用**：
  - 启动时加载控制面票据签发公钥（支持多 `key_id` 平滑轮换），并订阅/热加载带 `sequence` 防回滚的 **`PolicyEnvelope`（撤销与策略名单）**；支持按 `content_id`、`peer_pk`、`ticket_id`、`app_id`、`key_id` 或全局急停秒级拦截新 `SessionAttach` 并**即时注销在途 `session_id`**；
  - 票据通过 `relay_target` 强绑定**单一中继目标**（单个 `rv_id` 或单个 `relay_pk`），杜绝跨中继并发多花；
  - 中继节点内存维护以 `ticket_id` 为键的有界 TTL 消费账本（TTL=票据短有效期 120–300s），同票据重连累计扣除 `relay_quota_bytes`；
  - `0x0C` UDP 数据面在转发与计费前强制校验每跳 8B BLAKE3 `tag` + `seq` 滑动防重放窗口，认证通过后才更新源地址（兼容 NAT 重绑定）并扣费，超额立刻注销 `session_id`；强制 QUIC Retry、3 倍抗放大、按 IP/票据限速与未认证包静默丢弃，杜绝反射与配额耗尽 DoS；
  - **全量中继可观测输出**：对每次建连、拒绝原因（验票失败/策略撤销/MAC 伪造/配额耗尽）、会话耗时、NAT 组合与消耗中继字节，均携带 `audit_trace_id` + `ticket_id` + `app_id` 输出至可插拔 `AuditSink`（`fluxlink-rv` 默认支持结构化 JSON / OpenTelemetry 导出，汇入社区治理面审计台账，详见 [`docs/07`](07-community-governance-and-protocol-extensibility.md)）。
