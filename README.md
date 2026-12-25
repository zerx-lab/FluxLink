# FluxLink

面向中国大陆与全球复杂网络环境的高成功率 P2P NAT 穿透、高速直连传输与内容校验核心库（Rust，**Apache-2.0** 开源许可）。

本项目以**独立仓库、零业务依赖的 crate 集合**形态存在，核心传输层同时面向可靠多路复用流（Stream）与不可靠低延迟数据报（RFC 9221 DATAGRAM），旨在支撑**面向多宿主、多下载协议的开放 P2P 加速社区**，并原生保留向上扩展跨网设备直连、私有制品分发与虚拟组网（Mesh VPN）的架构空间：

1. **多协议 P2P 加速社区（跨 HTTP / FTP / BT / ED2K 等）**：底层传输与流式校验仅识别内容主键 `content_id = (blake3_root_hash, total_bytes)`，天然协议无关且支持**跨协议互助**（例如 BT/FTP 下载完成的文件可直接加速 HTTP 下载，反之亦然）。各宿主客户端（FluxDown 为首个旗舰宿主，未来开放社区节点 `fluxlink-node` 与第三方客户端接入）经统一多协议 `ResourceKey` 目录接入社区网络。
2. **授权与分级审计**。P2SP 票据绑定内容、映射和双方身份。直连无需中继额度；中继另绑定目标、账本代次和配额。控制面记录授权，端点签名回执与中继计量分别核对。缺失和争议单独记录，独立内容验证是发布前提。
3. **跨网设备直连（如 FluxDown `native/link` L2）**：补齐局域网直连（mDNS + HTTP/TCP，明确不做穿透）的跨网发现、打洞与长连接热切中继兜底能力（坐标：`FluxDown/.omp/knowledge/ops.md:154`）。
4. **会合与限额中继服务（`fluxlink-rv`）**。目标部署不依赖业务数据库。每个激活实例独占易失的会话与配额账本，重启后必须重新激活并签票。
5. **预留扩展（非 v1 核心）**：私有大模型/制品分发、跨公网目录同步、基于 QUIC DATAGRAM 的三层虚拟组网（`fluxlink-tun` / `fluxlink-mesh`）及远程桌面/联机隧道。
---

## 核心设计判断

- **不采用现成重型 P2P 栈作为核心依赖**：Sia（付费存储合约）与 Willow（数据同步模型）不含所需穿透层；Pear/Hyperswarm 缺乏成熟的 Rust 打洞实现；libp2p 依赖重且公网设施在大陆不可依赖，实测基线约 70%；EasyTier（`easytier-core`，LGPL-3.0）是带路由与共享密钥模型的三层组网内核而非独立穿透库，其同网互信模型放入陌生人群体会成为 UDP 反射面，且许可证与本仓 Apache-2.0 不兼容。
- **站在标准化 QUIC 能力上（`noq >= 1.7.0`），自研只做标准未覆盖的三块**：
  1. 面向中国大陆与全球复杂网络的穿透增强：主动 NAT 画像（含 Hairpin 随机 nonce 自测、多离散端口块聚类与端口漂移率）、Trickle ICE / Happy Eyeballs 错峰并行竞速、拓扑感知免 root 串行多 TTL 预热、`PreserveSym` 零搜索直打、单向偏置端口预测、CGNAT 端口块内生日攻击与 ADM/APDM 分层交叉打洞、IGD:2 IPv6 防火墙开孔、RFC 7050 NAT64 感知、运行时 UDP QoS 逃逸与宿主注入的企业代理通道；
  2. 双模、可热切的通用传输连接：通过 `MagicSock` 虚拟 `MappedAddr` 映射表统一管理多 OS socket 与 `noq` 路径，暴露 Stream + RFC 9221 DATAGRAM、一等 `Peer Relay`（与 `fluxlink-rv` 共用 `fluxlink-relay` 库）以及短会话（`Ephemeral`）与长会话（`Persistent` `Backup` 热切 + 在线续期）两类策略；
  3. **多协议社区目录和治理**。社区控制面维护 `ResourceKey ↔ content_id` 目录、审核记录、匹配与签票。核心库通过 `PolicyGuard`、`RevocationStore` 与 `ObservabilitySink` 执行宿主策略并记录可观测事实。
- **群体连通率按实测统计**。仅当候选独立同分布时，至少连上一人的概率才是 $1-(1-p)^n$。共享出口、控制面和实现会带来共同故障。按网络类型和任务统计实际分母、可用来源数与首个有效数据时间。
- **吞吐按有效贡献估算**。16 个 Peer 各贡献 2 MB/s 时，理想总量为 32 MB/s。达到 125 MB/s 至少需 63 个这样的来源，还未扣除协议开销。千兆是传输实验目标。产品指标看相对纯回源的加速比、节省字节和资源成本。

---

## 总体架构

```mermaid
flowchart TB
  subgraph APP["多宿主生态（FluxDown 旗舰宿主 / 社区节点 fluxlink-node / 第三方 SDK / 未来组网）"]
    ADP["协议适配与多源调度: HTTP/FTP OriginFetcher / BT(rqbit) 外部加速源 / ED2K / 路由表与 TUN"]
    HOST["宿主适配层: NetworkPolicy / SessionAuthorizer / PolicyGuard / ObservabilitySink / HTTPS 出口"]
  end

  subgraph LIB["FluxLink 独立仓库（Apache-2.0，协议无关，零业务耦合）"]
    XFER["fluxlink-xfer（可选）: bao-tree 16 KiB 流式校验、区间复用与治理断流(ERR_CONTENT_REVOKED)"]
    PATH["fluxlink-path: 候选收集 / 主动画像 / PortMapper / Trickle 竞速 / noq 1.7+<br/>PolicyGuard + ObservabilitySink；输出双模 PeerConn（Stream + DATAGRAM + Backup 热切）"]
    SOCK["fluxlink-sock: MagicSock（虚拟 MappedAddr 映射表 / RFC 9443 分流 / RAII 串行多 TTL / 生日池 / 受控 TCP）"]
    RELAY["fluxlink-relay: 共享中继内核（17B 认证 0x0C / 防重放账本 / RevocationStore / AuditSink）"]
    PROTO["fluxlink-proto: 线协议、审计增强票据(app_id/policy_epoch/audit_trace_id)、ResourceKey & 治理观测纯类型"]
    XFER --> PATH --> SOCK --> PROTO
    RELAY --> PROTO
  end

  subgraph INFRA["社区控制与治理面 / 会合基础设施"]
    CTRL["FluxLink 社区控制与治理面（早期可与 FluxCloud 共部署，按独立边界设计）:<br/>多协议内容资产目录 / 审核与合规处置 / 节点与宿主台账 / Tracker 签票 / 全链路审计可观测"]
    RV["fluxlink-rv 部署目标<br/>实例独占账本、控制通道与计量转发"]
  end

  ADP --> XFER
  ADP -. "组网 / 串流 / 隧道直用 PeerConn" .-> PATH
  HOST -- "注入 NetworkPolicy / PolicyGuard / ObservabilitySink / RelayTransport" --> PATH
  HOST -- "标准社区控制与审计协议（HTTPS）" --> CTRL
  SOCK -- "QUIC 控制 + 17B 0x0C UDP（兜底经宿主 RelayTransport 走 HTTPS/WS 443）" --> RV
  RELAY --> RV
  CTRL -. "验签公钥 + PolicyEnvelope 实时撤销流；RV 回传中继审计流" .-> RV
  SOCK == "端到端加密直连（不经服务器）" ==> PEER["对端 FluxLink"]
```

---

## Workspace 与职责边界

下表描述目标架构。当前可用范围见文末状态说明。

| Crate | 定位 | 核心内容 | 依赖约束 |
|---|---|---|---|
| `fluxlink-proto` | 线协议、审计票据与治理 Schema | RFC 9443 私有帧（`0x04..=0x0F`）、NAT 画像、候选集合、审计增强型通用票据（`app_id` / `policy_epoch` / `audit_trace_id` / 对中继不透明的 `app_claims` / `RelayTarget`）、`ResourceKey` / `PolicyEnvelope` / `ObservabilityEvent` / `TransferReceipt` 纯类型 | 纯类型，零 I/O，零 `unsafe` |
| `fluxlink-sock` | 底层套接字抽象 | `MagicSock`（实现 `noq::AsyncUdpSocket`、虚拟 `MappedAddr` 映射表规避 `noq#738` 并支持多 OS socket、IPv4/IPv6 双主 socket、生日攻击池、RAII 串行多 TTL 预热、RFC 9443 零歧义分流）、受控 TCP 兜底句柄、宿主 `NetworkPolicy` 跨平台绑卡/过滤 | 零 `unsafe`（`socket2` `"all"` / `noq-udp` / `netdev` 安全接口）；**默认零公网 HTTP/WS 客户端** |
| `fluxlink-relay` | 共享中继引擎库 | 17B 认证 `0x0C` 轻帧转发状态机（防伪造配额 DoS + NAT 重绑定热更新）、`ticket_id` 有界 TTL 防重放账本、速率限制器、`SessionAttach` 编排、`RevocationStore` 热撤销阻断与结构化中继 `AuditSink` | 无业务 DB 依赖，零 `unsafe`；由 `fluxlink-rv` 使用，官方中继与成员中继共用同一实现 |
| `fluxlink-path` | 通用穿透与连接引擎 | 候选收集（`netdev` RFC 8981 过滤 / RFC 7050 NAT64 / Static Endpoints / 多观测点 QAD / 可注入 `PortMapper`）、主动 NAT 画像、Trickle ICE 错峰并行竞速 + 14 级穿透策略、运行时 UDP QoS 逃逸、自定义 `Controller` 动态限速与 LEDBAT++ 让路、`PolicyGuard` 实时策略守卫、`ObservabilitySink` 全生命周期事件输出、`noq >= 1.7.0`；输出双模 `PeerConn` | 协议无关，不含具体控制面域名；中继策略可配（`Ephemeral` vs `Persistent`）；代理中继由宿主注入 |
| `fluxlink-xfer` | 校验传输层（可选） | `bao-tree` 0.17+ BLAKE3 16 KiB 分组校验、区间租约自动回收、内容及映射分别撤销（`ERR_CONTENT_REVOKED` / `ERR_MAPPING_REVOKED`）、授权拒绝（`ERR_POLICY_DENIED`）、本地数据变化时中止（`ERR_LOCAL_DATA_CHANGED`） | 协议无关，可被多协议下载器、社区节点和模型分发宿主复用 |
| `fluxlink-rv` | 会合与限额中继服务 | 共享中继核心，可信激活、签名策略同步、独立控制通道与结构化审计 | 不连接业务数据库，按实例隔离账本 |
| `fluxlink-lab` | 仿真与基准 | Linux network namespace 全 NAT 矩阵仿真（含 Hairpin/NAT64/多端口块/UDP QoS/1280B MTU）、弱网与缓冲膨胀仿真。企业代理出口仿真、本机吞吐与路径接管基准。与 EasyTier/iroh 的对照基准尚未实现 | 仅开发与 CI 使用 |
| *(未来扩展)* `fluxlink-tun` / `fluxlink-mesh` | 组网扩展层（非 v1） | 跨平台 TUN 设备、IP 包走 `PeerConn` DATAGRAM 封装、Peer Relay 编排、路由与 IPAM | 独立可选 crate，不反向侵入核心传输层；浏览器互通亦不侵入核心层，仅在边缘节点桥接 |

### 宿主边界与许可红线（必须保持）

- **许可证与供应链**：本仓统一采用 **Apache-2.0**；第三方依赖仅允许宽松许可（Apache-2.0 / MIT / BSD / ISC / Zlib / CC0），严禁引入 GPL/LGPL/AGPL 依赖或照搬其代码。
- **留在 FluxLink 内核**：协议无关的通用能力——“给定对端公钥、候选地址、审计能力票据、网络与治理策略、会话模式，返回支持 Stream + DATAGRAM 的已认证 `PeerConn`（并持续输出结构化 `ObservabilityEvent`、服从 `PolicyGuard` 热撤销）”，以及可选的 BLAKE3 流式区间传输与标准社区控制协议纯类型 Schema。
- **留在多协议宿主应用（FluxDown 为首个旗舰宿主，开放第三方客户端接入）**：原协议下载与元数据解析（HTTP Range / FTP `REST` / BT `rqbit` 外部源注入 / ED2K）、本地做种索引、用户显式同意开关、上传限速/日配额/比例上限、协议隐私门禁（鉴权 URL / 非匿名 FTP / PT `private=1` 硬禁止）、挂接社区 `PolicyGuard` 与审计回执上报、网卡/代理跳过策略、iOS 商店包编译期剔除。
- **留在 FluxLink 社区控制与治理面（早期可与 FluxCloud 共部署，按独立边界演进）**：内容资产台账与元数据审核、多协议 `ResourceKey ↔ content_id` 目录与 C2SP 透明日志、多宿主 `app_id` 与节点台账、Tracker（按 NAT 与运营商/省份匹配候选）、审计能力票据签发、全链路可观测审计检索与实时 `PolicyEnvelope` 撤销/下架处置。
- **由宿主注入的端口**：`SessionAuthorizer` & `PolicyGuard`（票据验签公钥、业务 claims 与实时撤销策略校验）、`ObservabilitySink`（全生命周期连接/传输/校验归因事件输出，接入社区的宿主必须按协议上报治理面）、`NetworkPolicy`（网卡过滤/绑卡/代理跳过）、`PortMapper`（可选覆盖）、`RelayTransport`（可选经宿主统一出口提供 HTTPS/WebSocket 流）。**默认构建下 FluxLink 内核自身不含硬编码公网 HTTP/WS 客户端、不私自落盘或绕过宿主出口**（可选 `portmap` 的局域网 UPnP IGD 强制执行子网与源 IP 校验防止公网 SSRF），既满足社区全量可管可查，又不破坏宿主（如 FluxDown）的统一出口与空闲静默不变式。
---

## 文档索引

| 文档 | 内容 |
|---|---|
| [`docs/01-research-and-benchmarks.md`](docs/01-research-and-benchmarks.md) | 候选技术评估（Sia / Pear / Willow / libp2p / iroh / BT / WebRTC）、与 EasyTier 源码级逐项对比、已核实的 `noq >= 1.7.0`/`bao-tree`/`igd-next`+`crab_nat`/`netdev`/`tlog_tiles` 生态与 IETF 标准基线、大陆网络实情 |
| [`docs/02-nat-traversal-and-punch.md`](docs/02-nat-traversal-and-punch.md) | 双层穿透与 `MagicSock` 虚拟 `MappedAddr` 映射、RFC 9443 零歧义分流、17B 认证 `0x0C` 轻帧 UDP 中继、`SessionAttach` 与直拨隔离准入、候选收集（`netdev`/NAT64/静态端点）、14 级穿透矩阵、拓扑感知免 root 多 TTL 预热与 `fluxlink-rv`/Peer Relay |
| [`docs/03-transport-and-performance.md`](docs/03-transport-and-performance.md) | 吞吐瓶颈分析、`noq >= 1.7.0` 数据面卸载（含 Windows URO 显式门控与 `fast-apple-datapath`）、自定义 `Controller` 动态限速与 LEDBAT++ 背景让路、0-RTT 安全约束、DATAGRAM 承载、运行时 UDP QoS 逃逸与 `bao-tree` 发送端自检 |
| [`docs/04-security-integrity-and-privacy.md`](docs/04-security-integrity-and-privacy.md) | BLAKE3 流式校验、多协议 `ResourceKey` 分层信任模型、TLS 1.3 RPK 与 `pq-hybrid`（`noq >= 1.7.0`）、审计增强型通用离线能力票据（`app_id` / `policy_epoch` / `audit_trace_id` / `RelayTarget`）、多协议准入红线（含非匿名 FTP 与 PT `private=1` 禁入）、威胁模型与合规边界 |
| [`docs/05-fluxdown-and-fluxcloud-integration.md`](docs/05-fluxdown-and-fluxcloud-integration.md) | FluxDown（首个旗舰宿主）与 FluxCloud（社区控制面早期共部署载体）现有代码精确坐标、完整依赖审计、单文件多协议（HTTP/FTP）与 BT（`rqbit` 外部源）接入位、`PolicyGuard`/`ObservabilitySink` 挂载与硬不变式核对 |
| [`docs/06-roadmap-and-decisions.md`](docs/06-roadmap-and-decisions.md) | Phase 0–7 实施计划与量化门禁（含多协议扩展与开放社区生态）、已定案 ADR（D1–D5、D12–D13）与待拍板项（D6–D11）、多协议与跨协议互助收益校准及未来组网演进基线 |
| [`docs/07-community-governance-and-protocol-extensibility.md`](docs/07-community-governance-and-protocol-extensibility.md) | **P2P 社区四层边界、多协议 `ResourceKey` 扩展模型、跨协议互助规范、五大可管可查资产台账、三道内容可控技术闭环、核心库治理/审计原语** |
| [`docs/08-relay-coordinated-traversal.md`](docs/08-relay-coordinated-traversal.md) | **经中继协调的困难 NAT 打洞：宿主接口、协议、安全约束与资源上限** |
| [`docs/09-verified-multi-source-download.md`](docs/09-verified-multi-source-download.md) | **可校验的多来源下载与代取（自己的设备互相代取已实现，其余为设计稿）：校验依据、代取协议、调度、FluxCloud 改动与实施顺序** |
| [`docs/10-protocol-specification.md`](docs/10-protocol-specification.md) | **协议规范：票据授权、自己的设备之间的通用通道、编号登记、消息字节格式、未知值处理、上限、版本与变更流程、未决问题** |
| [`docs/11-host-integration.md`](docs/11-host-integration.md) | **宿主接入规范：接入步骤、带编号的要求与强制方、代取的网址规则与资源哈希、控制面接口、验收清单、违规后果** |
| [`docs/12-acceleration-eligibility.md`](docs/12-acceleration-eligibility.md) | **加速资格：贡献或会员的规则、怎样确认共享是真的、协议与 FluxCloud 的分工、启用步骤** |
| [`conformance/`](conformance/README.md) | 一致性向量：其他软件用来核对编码、解码与拒绝行为的字节样例 |

---

## 状态说明

工作区包含七个 crate。`fluxlink_path::native::NativeEndpoint` 在宿主提供的 UDP socket 上建立双向 Ed25519 RPK 认证的 QUIC 连接，协商应用协议 `fluxlink/2`。宿主通过 `SessionGuards` 注入网络许可、验票与治理策略。协议负责打洞和提供经过认证、加密的通道，上面传什么由宿主决定：同一账号的设备之间的 `DEVICE_LINK` 会话可以使用通用的双向流和有容量上限的 DATAGRAM。内容会话与代取会话是受审计的特例：`P2SP` 会话只经 `NativeSession::content` 交换票据绑定的内容，`ASSIST` 会话只经 `NativeSession::assist` 代取票据写明的资源。双方已有同一张中继票时，可各自调用 `fluxlink_path::relay_control::join`，由中继转发端到端加密的 QUIC 数据。

`fluxlink_xfer::FileSeed` 从宿主打开的文件核验可信根并建立索引。上传端用 `Exchange::serve` 服务一个区间。下载端用 `DownloadTask::begin_range` 取得租约，经 `Exchange::fetch` 收取响应，在宿主串行写入端调用 `PeerResponse::commit` 验证证明并提交。全部区间完成后调用 `publish` 做终验和同目录原子发布。真实回环用例见 `crates/fluxlink-lab/tests/direct_ranges.rs` 和 `crates/fluxlink-lab/tests/rv_transport.rs`。

**自己的设备互相代取。** 同一账号的其他设备各自访问原始来源，把取得的数据经直接连接交给请求方。`fluxlink_xfer::assist` 负责传输，`planner` 决定向谁要哪一段，`lanes` 决定对来源开几路连接。设备、连接和上传的数量跟随实测带宽，没有固定的小上限。库不解析网址，也不发 HTTP 请求，这些由宿主实现，要求见 [11 第 3.12 节](docs/11-host-integration.md)。社区成员之间的代取还没有规范，端点一律拒绝。

### 会话连续性、穿透与兜底

- **路径切换**：UDP 中继会话自动尝试直连，成功后在同一 QUIC 连接内切换。`Persistent` 保留备用中继，直连失效时切回。`NativeSession::network_changed` 处理换网，`NativeSession::renew` 原地续票。
- **困难 NAT**：`collect_nat_profile` 采集画像，`TraversalPlan` 与 `NativeSession::traverse` 做端口预测和多 socket 打洞。双侧全端口随机时通常留在中继，宿主可按计划给出的预计命中率跳过尝试。为 RV 中继会话设置 `PeerConnConfig::traversal` 后，库自动完成测量、协调和打洞，默认关闭。
- **UDP 不可用**：`relay_control::join_hosted` 经宿主提供的隧道使用中继。feature `ws-relay` 提供 TLS 与 WebSocket 承载，默认关闭。
- **拥塞控制**：默认为 CUBIC。`CongestionControl::Bbr` 在随机丢包的链路上保持速率，适合用户正在等待的传输。`CongestionControl::Yielding` 按排队延迟让出带宽，并支持热调限速，适合后台上传。

尚无公网、各运营商和 Windows 硬件的实测数据。设计细节见 [02](docs/02-nat-traversal-and-punch.md) 与 [03](docs/03-transport-and-performance.md)。

### 受控直连和边下边传

1. **控制面**：宿主把独立审核结果交给 `fluxlink_proto::governance::Directory`。`Rules::denied_classes` 按内容封禁所有镜像，`denied_sources` 只冻结对应来源。发布完整的已签策略并分发至双方和服务节点；公告、发现和签票分别经过 `admit`、`select` 和 `issue`。`Route::Direct` 不申请中继。用户没有同意、证据不足或文件类型未知时，保留原协议下载。
2. **会合和直连**：`CommunityGuard` 验证独立钉扎的策略和票据，双方用同一张票。在各自的 `NativeEndpoint` 上调用 `rendezvous` 获取对方的观测地址，再调用 `punch` 竞速受信候选。会合只交换地址。已有授权候选时可直接调用 `punch`。不通时可换其他节点或保留回源；使用中继必须另获授权。
3. **协作**：为每个任务用 `CommunityGuard::watch` 固定映射。根和大小经独立认证后，可用 `import_outboard` 装入宿主提供的 Bao 证明索引。根只有社区证据时，先与来源核对大小，再以 `RootTrust::Community` 建立任务。`DownloadTask::partial_seed` 只开放已经验真并同步到暂存文件的区间。通过 `Exchange::announce` 通告进度，`Swarm::follow` 接收提示，`Exchange::serve` 响应对方的拉取。`Swarm::next` 同时调度原始源和对端，宿主在写入线程调用 `Pending::commit`，最后由 `DownloadTask::publish` 终验。完整示例见 `crates/fluxlink-lab/tests/cooperative.rs`。
4. **撤销**：两端 `CommunityGuard::apply` 同步安装新策略，撤销的任务不能通过解禁原地恢复。受影响的对端会话关闭，晚到响应不得提交。`Exchange::finish` 将本端计量交给 `ObservabilitySink`，宿主使用端点密钥签名并上报。此接口不代替业务侧的身份认证、持久台账、策略推送和管理界面。

### 启用受控 UDP 会合与中继

`fluxlink-rv` 默认仅诊断。`--serve` 需要显式监听地址和控制员的 Ed25519 公钥（64 位十六进制）。先用 `--check-config` 校验配置，它不读取私钥、不绑定端口。启动时通过受保护的标准输入传入独立的 32 字节原始随机种子并关闭输入。禁止将私钥放在命令行、日志或仓库中。

```sh
fluxlink-rv --serve "$CONTROLLER_PUBLIC_KEY_HEX" --udp-listen 127.0.0.1:8443 --check-config
fluxlink-rv --serve "$CONTROLLER_PUBLIC_KEY_HEX" --udp-listen 127.0.0.1:8443 < "$RV_SEED_FILE"
```

1. 可信控制员用 `fluxlink_rv::Controller::connect` 钉扎 RV 公钥，调用 `activate` 提交节点名、序号和策略代次下限、独立的签票与治理公钥、有效的签名全量快照。每次服务启动只接受一次成功激活。
2. `--serve` 在同一 UDP 监听地址区分会合和转发。`0x02` 只接受有开孔预算的 `Direct` 票，校验激活密钥、双方身份和当前策略，不占中继账本。`0x01` 申请数据中继，签票方必须把 `activate` 返回的 `instance` 原样写入 `relay_instance`，同时绑定对应的 `rv_id`，不能自行生成代次。`register` 允许追加轮换的签票公钥。用签名策略撤销旧 key ID，不能覆盖已有 ID。
3. 在最长 60 秒的策略租约到期前调用 `apply` 推送续期或增量。用 `status` 核对代次和序号。缺口或过期将停止转发，恢复需要新鲜全量快照。
4. 部署方须持续读取标准错误并限制审计记录的访问和留存。会话审计队列满或写入失败会停止服务。未获准入的拒绝记录每秒最多写 16 条，超出部分以 `refusals_suppressed` 计数，不会停服。按 Ctrl+C 或在 Unix 上发送 SIGTERM 可正常停服。停止后最多等待 2 秒排空输出；超时以失败状态退出，未写出的记录可能丢失。
5. `--nat-probe-listen <ADDR>` 启用 NAT 画像应答，须与主监听同 IP、不同端口。`--nat-probe-ip-listen <ADDR>` 再增加一个同地址族的独立 IP，过滤行为判定需要它。这些地址不能位于 NAT 之后。
6. `--ws-listen <ADDR>` 启用 WebSocket 中继，配合 `--ws-cert` 与 `--ws-key` 使用 TLS 1.3。未配置证书时只允许监听回环地址，供本机反向代理使用；此时所有客户端共用代理的来源 IP 及其 64 条隧道的上限，须由代理限制单个客户端。更换证书需要重启服务。

会合与 UDP 中继共用一个 UDP 地址，画像和 WebSocket 监听另行启用。内嵌宿主也可独立运行 `RendezvousServer`，不启动中继。代理发现与鉴权、公网控制面和外部宿主接入仍须按[路线图](docs/06-roadmap-and-decisions.md)实现或验收。回环结果不能推断运营商网络性能。FluxDown 社区数据流例外 D7 仍待确认。

v2 不兼容原有票据和撤销信封。部署时隔离旧版本，重新签发带实例代次和授权绑定的票据，先加载有效签名快照，再开放会话。详细规则见[安全契约](docs/04-security-integrity-and-privacy.md)与[治理契约](docs/07-community-governance-and-protocol-extensibility.md)。
