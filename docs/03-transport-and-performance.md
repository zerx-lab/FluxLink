# 03 · 高速传输、拥塞控制与多源调度设计

本层对应 `fluxlink-path` 的传输契约、`fluxlink-sock` 的出口预算、`fluxlink-xfer` 的大文件流式校验，以及多协议宿主的下载调度。库内提供双向认证 QUIC 直连、原生 UDP 中继、宿主控制通道接口、路径状态机、出站预算和多源提交边界。文中的宿主调度算法、TCP/代理适配、真实网络接管耗时与吞吐数据属于接入或验收目标。

---

## 1. 先认清真实吞吐瓶颈

P2SP 传输速度由两个层面共同决定，且**前者权重远大于后者**：

1. **群体侧（主要瓶颈）**：做种者单连接贡献受主机共享上行预算、同时服务的其他任务、互联网链路与协议开销共同限制。按每个对端实际贡献 1、2、4 MB/s 估计，默认 8–16 个活跃对端的理想聚合分别为 8–16、16–32、32–64 MB/s。仅依靠 P2P 达到 125 MB/s 至少分别需要 125、63、32 个同等贡献的对端，实际还取决于可达性和调度效率。30–50 Mbps 的家庭上行若取 30% 上限，整台主机的做种额度约为 1.125–1.875 MB/s，仍需扣减开销并与其他做种任务共享。千兆可作为引擎能力测试，产品收益按源站基准加速比、首个有效对端耗时、源站流量节省、额外资源成本以及热门与长尾分布衡量。
2. **单链路侧（高速源 / 千兆汇聚瓶颈）**：根据 WWW'24 论文《[QUIC is not Quick Enough over Fast Internet](https://arxiv.org/abs/2310.09423)》，带宽超过 500 Mbps 后 QUIC 开始落后于 TCP+TLS，1 Gbps 时吞吐下降 **45.2%**。根因全部在接收端：
   - 未启用 UDP GRO，内核收包次数（`netif_receive_skb`）远高于 TCP；
   - 用户态高频生成 ACK（实验中下载 1 GB 文件仅生成 ACK 就消耗 2.97s CPU）。
   - 此外，家宽不对称链路下，若按默认每 2 个 1200B 包回 1 个 ~60B ACK，1 Gbps 下行仅上行 ACK 就占约 **20–25 Mbps**，可直接打满下载方自己的上行并反过来拖垮下行。

---

## 2. 单连接高速数据面

### 2.1 QUIC 引擎定型（`noq >= 1.7.0`）

经源码与文档核实，**正式定型为 `noq >= 1.7.0`**（`MIT OR Apache-2.0`，Edition 2024，iroh 1.0 生产引擎；固定 `>= 1.7.0` 以包含 PR `#943` 对 `#892` 后量子双 Initial 握手挂死的修复）：
- `Endpoint::new_with_abstract_socket` / `rebind_abstract` / `handle_network_change` 原生就绪；
- RFC 10069 多路径（`open_path_ensure`、`PathStatus::{Available, Backup}`、`FourTuple`、`PathEvents`）原生就绪（通过 `MagicSock` 虚拟 `MappedAddr` 规避 `noq#738` 并支持多 OS socket）；
- RFC 9221 不可靠数据报（`send_datagram` / `send_many_datagrams` / `read_datagram` / `read_many_datagrams`）原生就绪，为未来三层组网 TUN 封装与实时串流提供零队头阻塞数据面；
- QNT、QAD、`AckFrequencyConfig`、`ControllerFactory`（逐包 `ControllerMetrics.pacing_rate`）、QLog、`Bbr3`、`export_keying_material` 与 `ring-ml-kem` 均已内置。

### 2.2 系统级 UDP 批量卸载与路径参数

依托 `noq-udp`（与 `noq` 同仓维护）：

| 平台 | 发送卸载 | 接收合并 | ECN | 说明 |
|---|---|---|---|---|
| Linux / NAS | `UDP_SEGMENT` (GSO) | `UDP_GRO`（最高 64 段） | `IP_RECVTOS` / `IPV6_RECVTCLASS` | 运行期自动探测，旧内核 `EINVAL` 自动降级 |
| Windows | USO（UDP Send Offload） | URO / `stride` 接收合并（**显式 opt-in**） | `IP_RECVECN` / `IPV6_RECVECN` | **源码核实**：因 `quinn#2041`（部分网卡驱动截断合并包），`noq-udp` 默认关闭 Windows URO；须经 `UdpSocketState::set_gro(true)` 显式启用，配合 Phase 5 网卡兼容性门禁，检出畸形截断包时自动回退 `set_gro(false)` |
| macOS（非商店版） | `sendmsg_x`（`fast-apple-datapath`） | `recvmsg_x`（`fast-apple-datapath`） | `IP_RECVTOS` | **注意**：feature 准确名为 `noq-udp/fast-apple-datapath`（调用 Apple 私有接口）；默认关闭，iOS 商店包编译期剔除，仅非商店 macOS 经显式 feature 评估开启 |

其他必开与关键参数：
- **双端禁用 QUIC Bit Greasing**：`EndpointConfig::grease_quic_bit(false)`（RFC 9443 同端口解复用硬前提，客户端与中继服务端两端均须设置）。
- **路径 MTU 发现（DPLPMTUD，RFC 8899）与 Path 0 限界**。直连动态取传输层报告的有效上限。UDP 中继每个内层 QUIC 包上限 1200 B，GSO 分段分别增加 17 B 的 `0x0C` 封装。1217 B 可放入无额外头部的 IPv6 最小 MTU UDP 负载预算 1232 B，其他隧道、扩展头与更低路径 MTU 须按实际有效上限处理。`PeerConn` 对中继路径的应用 DATAGRAM 上限取当前协商值与 1152 B 的较小值，预留至少 48 B 的 QUIC 包与帧开销。
- **ACK 频率控制**：配置 `TransportConfig::ack_frequency_config(Some(...))`（`noq` 实装 `draft-ietf-quic-ack-frequency-04`），设定 `ack_eliciting_threshold` 为 10–20 包、配合合理的 `max_ack_delay` 与 `reordering_threshold = packet_threshold - 1`，将 1 Gbps 下行对应的上行 ACK 压缩至 2–4 Mbps。
- **大流控窗口**：按目标 BDP 动态放大 `receive_window`（如单连接 16–32 MiB）与 `stream_receive_window`（单流 4–8 MiB），避免高延迟跨区链路被流控卡死。
- **DATAGRAM 缓冲**：按业务场景配置 `datagram_receive_buffer_size` / `datagram_send_buffer_size`（纯文件传输可关闭节省内存；组网/串流场景开启并控制队列上限防延迟积压）。
- **加密套件按 CPU 自适应**：探测 AES-NI / ARMv8 Crypto 指令集；有硬件加速优先 `TLS13_AES_128_GCM_SHA256`（单核数 GB/s），无硬件加速的弱 ARM NAS/边缘设备优先 `TLS13_CHACHA20_POLY1305_SHA256`。

### 2.3 拥塞控制、上行防缓冲膨胀与 0-RTT 安全恢复

- **下载方 / 跨网链路**：`noq::congestion` 内置 `Cubic`、`NewReno` 与实验性 `Bbr3`（可自定义 `pacing_gains`/`cwnd_gains`）。Phase 0 在仿真与真实国内跨网（1%–3% 丢包）场景下实测对照 `Bbr3` 与 `Cubic` 的吞吐、公平性与尾部延迟后再定默认项。
- **主机级上行预算已实现**。宿主创建一个共享 `UplinkBudget`，在最终出口以完整发送批次扣减，同一份额度覆盖所有连接与路径。`BudgetedUdpSocket` 可包装 `noq` 的 UDP 出口，因而将业务包、QUIC ACK、重传和同出口的控制包一并计入。GSO 按每个段计入 IP/UDP 头与配置的额外封装，批准总字节满足 `突发额度 + 速率 × 时间`。突发额度须容纳一个配置的最大 UDP 包及其封装。适配器按剩余的批次容量限制 GSO 段数。TCP、代理与由宿主直接发送的其他流量需在各自出口接入同一预算并计入各自封装与开销，避免在多个封装层重复计费。该预算按实际发送竞争，空闲连接不占配额。每个对端的公平调度和日配额的持久计量由宿主负责。
- **拥塞控制调优目标**。`noq 1.7.0` 的 `max_outgoing_bytes_per_second` 是静态的单连接上限。未来可通过 `ControllerMetrics.pacing_rate` 下发逐连接的速率建议、结合 RTT 排队延迟抑制缓冲膨胀。需要测试长期拥塞抬高最小 RTT 基线的影响，以及公平性和接管后的尾部延迟。主机出口预算独立执行硬速率约束。
- **应用请求等完整认证**。`configure_client_tls` 与 `configure_server_tls` 禁用 QUIC 0-RTT 应用数据。宿主在端到端身份确认后验票，首个业务请求和后续区间需处于有效租约内。RFC 9959 Careful Resume 仍是演进目标。

### 2.4 承载边界、备用路径与重连恢复

- **控制通道独立启动**。`NetworkPolicy::allow_native_udp` 禁止原生 UDP 时，候选收集与直连、UDP 中继路由均拒绝。`open_hosted_relay_control` 经票据、策略及宿主可用性检查后调用注入的 `RelayTransport`。宿主按组织出口政策建立非 UDP 控制通道，在同一认证会话内校验中继身份、启动实例、协议版本与 `SessionAttach`。HTTPS 放行、代理鉴权、WebSocket 升级、空闲超时及数据通道可用性需要分别验证。实际代理拨号与线路协议由适配器提供。
- **同一 QUIC 连接内可保留流身份**。宿主消费 `noq` 已验证路径和失败事件，驱动 `PeerConn` 的状态。`Ephemeral` 在直连接管时释放中继。`Persistent` 可保留经确认的备用中继，默认每 15 秒要求一次具体数据路径的维护确认，响应超时为 5 秒。控制连接存活不能代替数据路径确认。只有近期通过认证、仍有有效中继资源且宿主成功更新 QUIC 路径的备用中继可以接管。测量主路径故障发现耗时、备用维护开销、接管 P50/P95/P99、可靠流停顿时间与 DATAGRAM 丢失比例。
- **跨协议须重新建连**。从 QUIC 切到 TCP 或反向切换时，`ReconnectRequired` 立即退役旧代次。宿主取消旧流，验证新连接版本、身份与业务授权，再在 `Reconnected` 后恢复。传输流 ID、字节偏移、ACK 和半关闭状态都只属于旧连接。文件下载从已验证且已提交的区间继续，对未完成区间重新申请。其他业务需定义自己的幂等请求或恢复凭证，无法安全重试的请求交付明确失败。TCP 可靠流共享连接级队头阻塞。
- **DATAGRAM 容量随路径与 MTU 变化**。宿主用传输层最新容量更新 `PeerConn`，接收 `DatagramLimitChanged` 或路径切换事件后重新读取 `max_datagram_size`。发送入口拒绝超出有效上限的包。TCP 返回不支持。RFC 9221 不保证顺序、可靠交付或分片，TUN 与实时业务在上层决定降低 MTU、协议级分片或丢弃。

### 2.5 版本与授权租约

- `fluxlink/2` 是 v2 的 QUIC TLS ALPN。宿主检查 `ProtocolVersion::from_quic`。TCP 与代理控制适配器在认证的握手中协商数值版本并拒绝不匹配连接，`ProtocolVersion` 校验双方共同支持的安全版本。本版本仅实现 v2，v1 或未知版本无法作为回退。同一票据使用 v2 规范编码验签，未知票据能力位拒绝，DATAGRAM 等可选能力按实际传输协商结果启用。混合部署时应先启用 v2 票据签发和对应实例，再将 v2 客户端路由到支持 v2 的节点。
- 端到端传输身份、业务访问和中继资源各有独立生命周期。有效业务票据期限至多 300 秒，`expires_at` 时刻起禁止新的业务操作。`NativeSession` 绑定单张票据，每次读写检查授权，阻塞时也会检查并取消失效操作。换票须重新建连，未提交区间须重新请求。独立的授权状态机允许在 `ALLOW_REFRESH` 租约到期前换为同应用、同端点、同内容、同映射和同业务声明的新票据，不会自动续期原生连接或中继额度。

## 3. 校验传输协议与多源调度

### 3.1 为什么不用纠删码 / 网络编码（RaptorQ / RLNC）

理论上无速率编码（如 RaptorQ）可免去多源分片调度，但存在致命工程缺陷：**来自不可信陌生对端的修复符号在集齐足够符号完成解码前无法逐包验真**。单个恶意对端混入一个污染符号就会导致整块解码失败，排查定位成本高（同态哈希计算开销过大）。因此 v1 采用**确定性区间 + BLAKE3 Merkle 树逐组校验**。

### 3.2 区间协议（`fluxlink-xfer`）

`FileSeed::open` 先检查宿主指定的根和文件长度。索引内存硬上限为 16 MiB，宿主可用 `open_with_memory_limit` 降低上限，也可用 `open_with_outboard` 显式提供独立空白文件。内核不会自行选取缓存路径。`stream::serve_range` 和 `fetch_range` 只接受 scope 1 和准确的内容映射，每个请求最多 256 组，收发各限时 30 秒。进程内最多 16 个并行上传和 32 个下载，未提交响应仍占用下载名额。`PeerResponse::commit` 在宿主串行写入端重新检查接收该响应的原连接并校验证明。连接关闭后，即使复用同一张票也要重新请求未提交区间。对端重置只作远端报告，不能作为处罚证据。

每个区间请求对应一条独立 QUIC 双向流（避免单流队头阻塞），采用流水线预取（每连接保持 2–4 个在途区间请求），**全过程与来源下载协议（HTTP / FTP / BT / ED2K）完全解耦**：

- **请求帧**：`content_id (40B: blake3_root_hash [32B] + total_bytes [u64])`、`start_group (u64)`、`group_count (u32)`、保留的 `omit_proof`。当前实现要求 `omit_proof=false` 并携带证明。
- **响应帧**：按 `bao-tree` 16 KiB 分组粒度交替输出最小 Merkle 证明节点与原始数据块。
- **治理与异常应用错误码（`RESET_STREAM` 语义严格分离）**：
  - `ERR_LOCAL_DATA_CHANGED`：发送端 `encode_ranges_validated` 检出本地文件被改/静默坏道，优雅中止流并下架自身做种；下载方仅重调度该区间，**不误拉黑做种者**；
  - `ERR_CONTENT_REVOKED`：任一端 `PolicyGuard` 确认的内容热撤销立即切断流并摘除受影响的做种与下载。中止对应下载快照，回源使用独立的原协议任务与临时文件。
  - `ERR_MAPPING_REVOKED`（`0x464C0004`）仅终止指定映射的下载快照。宿主核实签名策略后，对空闲任务也调用 `revoke_mapping`，持久化旧快照失效状态。解禁后重新建任务并递增 epoch，旧租约不得继续提交。同内容的其他合法映射仍可用。
  - `ERR_POLICY_DENIED`：票据 `policy_epoch` 过期、节点/宿主被限制或越权访问，立即拒绝并向 `ObservabilitySink` 发射结构化治理事件。
  - `ERR_UNAVAILABLE`（`0x464C0005`）：暂无该区间或上传名额不足。放弃该提示，改用其他来源，不对节点作完整性处罚。
- **自适应区间粒度**：按该对端实测 EWMA 速率动态调整单次请求大小（目标 1–2 秒内完成一个区间：慢速对端 256 KiB–512 KiB，高速对端 2–4 MiB），既降低往返占比，又避免慢节点长尾拖累。

#### 边下载边互助

`PartialSeed` 只接受 `AuthenticatedRoot` 任务。宿主可以分发无长度前缀的前序 Bao 索引，下载端通过 `import_outboard` 绑定独立认证的根和长度；索引中的节点仍要在实际读取时回锚。暂存文件长度、预分配的零区间、写入后未经同步的数据和失败响应均不算进度。上传时重新核对原任务、会话、映射和文件，并验证整个请求后再发送。任务结束、文件变化、撤销或发布后停止旧共享。

`availability::announce` 在进度变化后发送独立的 DATAGRAM 窗口。使用该模式时，该连接的 DATAGRAM 由可用性协议独占。窗口绑定内容、映射和递增序号，最多 64 段，不超过当前 MTU。超出时按序号轮换页面，不把不同页面合并成完整位图。提示不构成证明。`Swarm::follow` 在调度时接收窗口，也可由宿主用独立接收循环调用 `offer`，同一会话只使用一个读取者。过期提示不再分派。

`Swarm` 针对一个快照同时调度一个原始源和最多 16 个对端，每个来源最多一个在途请求。宿主按稳定顺序分配 `slot` 和 `participants`，各端优先回源不同区间，缺员时自动补齐。对端优先选择本端分区以外的可用区间，并按实测有效速率调整请求上限。末段对冲仅竞争同一完整区间，首个通过校验和同步的提交取得归属并取消另一个请求。`Contribution` 区分回源、直连和中继，不计入证明、恢复进度和重复字节。`Exchange` 回执另计已完成本地校验并交给 QUIC 的上传；发送成功不等于对方已经提交。

`next_peer` 仅从已获准的对端拉取，不需要回源接口，并取消之前尚未完成的回源请求。没有可用区间和活动监听时返回 `NoSource`，不能当作下载完成。有活动监听时由宿主限制等待时间。恢复回源只需再次调用 `next`，已验证进度不丢失。

### 3.3 多协议统一调度与外部源接入模式

为避免调度逻辑绑死 HTTP 协议，宿主侧按协议形态分为两类接入模式（详见 [`docs/07 §2`](07-community-governance-and-protocol-extensibility.md)）：

- **单文件字节流协议（HTTP / FTP / FTPS）**：将原协议源站抽象为通用 `OriginFetcher`（分别实现 HTTP `Range` 与 FTP `REST`），与 CDN 钉扎节点、代理路径、多网卡及 `PeerProvider`（`fluxlink-xfer`）统一接入同一套区间调度器（如 FluxDown `NodePool` + `segment_coordinator`）。
- **分片自治协议（BT / ED2K）**：保留原生协议引擎（如 `zerx-lab/rqbit`）对 Piece 位图、公网 Swarm 与自身分片哈希的控制权，将 `fluxlink-xfer` 作为**外部高速字节源（External Piece Source / 虚拟 WebSeed）**按单文件 `content_id` 注入（v1 多文件跨边界 Piece 优先走原生协议或相邻文件拼接验真）。

调度核心机制（对等端侧通用）：

1. **按速分配**：按各源 EWMA 吞吐与失败衰减评分（沿用 `node_pool.rs:151` 的确定性评分思想）分配待下载区间；并发活跃对端默认上限 8–16（随本机下行目标自适应，防止单机连接数爆炸触发运营商风控）。
2. **动态尾部窃取（Work Stealing）**：当某高速源（源站或快对端）空闲时，从当前预计完成时间最晚的慢源尾部切分未下载区间接管。
3. **末段对冲请求（Endgame / Hedged Requests）**：剩余未完成字节低于 1%–2% 或剩余估计耗时 <3 秒时，对尾部剩余区间向 2 个最快源发起冗余请求，先通过校验者落盘并立即取消另一条流（`STOP_SENDING`）。
4. **异常源隔离与审计回执**。连续超时或长期低速可降权。区间校验失败时丢弃该响应、隔离本地任务中的对应对端并重新调度。`TransferReceipt` 可记录上传输轨迹和本机观察到的对端身份。单方坏块声明仅用于本地隔离，社区收到的回执按客户端声明留档，永久封禁须有独立证据。

### 3.4 多源快照、整树终验与防静默损坏磁盘流水线

- **固定内容快照**。每个下载任务绑定 `DownloadSnapshot` 的 `content_id`、源站表示版本和 `content_epoch`。HTTP 使用稳定字节表示与强版本验证器，例如固定内容编码并校验强 ETag 与条件区间响应。弱 ETag、时间戳及 FTP `SIZE + MDTM` 不能为不变字节表示背书。宿主发现版本漂移时失效旧快照且停止其调度，丢弃迟到响应，再为新快照开启独立临时文件。撤销也使相关快照停止提交。
- **验真与提交分开**。对端响应附带 Merkle 证明，原协议区间用快照对应的 outboard 校验。只有仍持有本 epoch 区间提交权的响应可以修改任务临时文件。取消或对冲淘汰后丢弃迟到结果。已提交进度在对应写入持久化后才可保存，重启时重新验证磁盘区间，再恢复进度。
- 每个任务最多保留 256 个活跃区间租约。取消、消费或丢弃租约均会归还槽位，重复取消和迟到响应不会二次释放。异步请求取消时应同时释放所持租约。
- **逐区间与整树同时验证**。覆盖全部区间后重新读取临时文件，检查字节长度和整个 BLAKE3 树根，与快照内容主键及所需的独立可信摘要核对。仅终验成功后原子发布目标文件，任何验证失败都禁止发布并废弃对应快照。
- **做种方（防本地文件静默损坏误封 + 减少随机寻道）**：
  - 启用共享时，宿主在阻塞工作线程打开 `FileSeed`。16 KiB 分组的索引约占原文件体积 **0.39%**。内存索引使用前序布局，宿主提供的磁盘索引使用后序布局，两者的线上证明相同。索引建好后，无请求时不轮询磁盘。
  - 发送端用 `bao_tree::io::sync::encode_ranges_validated` 对整个请求区间边读边验，成功后才发出响应。检测到文件变化或本地哈希不符时，停用共享的 `FileSeed`，以 **`ERR_LOCAL_DATA_CHANGED`** 重置该流。宿主须重新核验源文件后再开放共享。下载方只重新调度区间，不因对端报告而处罚节点。
---

## 4. 中国大陆专项调优

### 4.1 运营商与地域感知配对（Tracker 侧）

复用社区控制面（早期可复用 FluxCloud `cdn.rs` 能力）的 GeoIP 地域桶，对候选做种者做两维联合排序：

$$\text{Score}(\text{peer}) = w_{\text{nat}} \cdot S_{\text{nat}}(\text{NAT}_A, \text{NAT}_B) + w_{\text{geo}} \cdot S_{\text{geo}}(\text{ISP}, \text{Province}) + w_{\text{health}} \cdot S_{\text{health}}$$

- **地域层级**：L0 同运营商 + 同省（避开省间结算限速与跨网拥塞）→ L1 同运营商跨省 → L2 同省跨网 → L3 跨网跨省。
- **NAT 优先级**：可达 / 双 IPv6 > 稳定×稳定 > 稳定×对称 > 顺序对称×顺序对称；`随机对称 × 随机对称` 直接过滤不出队。

### 4.2 上行克制（防 PCDN 误伤默认配置）

所有默认值面向普通家宽安全边界（用户可在设置中自行调整，设置页明示运营商风险）：

| 控制项 | 建议默认值 | 目的 |
|---|---|---|
| 做种总开关 | **默认关闭** | 显式同意，不静默消耗用户上行 |
| 上行速率上限 | 全主机共享，取用户上限与实测上行的安全占比（例如 30%）中较低者 | 给交互与其他应用保留带宽 |
| 每日上传流量上限 | 如 20–50 GB/日 | 限制上下行流量比异常 |
| 分享率上限 | 单任务如 1.0–2.0 | 避免冷门/热门单文件无限刷流 |
| 最大并发拉取对端数 | 4–6 | 避免高连接数特征 |
| 移动网络 / 计费网络 / 电池供电 | 自动暂停做种 | 防止偷跑流量与耗电 |
| 代理 / TUN VPN 环境 | FluxDown 经宿主 `NetworkPolicy` 自动跳过 P2P | 防止穿代理打洞失败或泄漏真实出口 IP（组网等其他宿主可按需仅排除自身 TUN） |
