# 03 · 高速传输、拥塞控制与多源调度设计

本层对应 `fluxlink-path` 数据面调优、`fluxlink-xfer`（协议无关的大文件流式校验层）与多协议宿主多源调度层（如 FluxDown 引擎的 HTTP/FTP 统一调度、`rqbit` BT 外部加速源及未来社区客户端）。

---

## 1. 先认清真实吞吐瓶颈

P2SP 传输速度由两个层面共同决定，且**前者权重远大于后者**：

1. **群体侧（主要瓶颈）**：中国大陆家庭宽带上下行严重不对称，主流上行带宽为 30–50 Mbps（单做种者上限仅 4–6 MB/s，且还要扣减用户自留余量）。要跑满 1 Gbps（~125 MB/s）下行，需要同时从 **20–30 个可直连且不跨网拥塞的做种者**拉取。因此：可连数量 × 地域/运营商匹配质量，决定了实际速度的天花板。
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
- **路径 MTU 发现（DPLPMTUD，RFC 8899）与 Path 0 保护**：直连路径通过 `mtu_discovery_config`（默认开启）探测至 1452–1472B；**中继虚拟路径（Path 0，`0x0C` 17B 外层封装）**锁定内层 UDP 负载上限 `<= 1200B` 且 `MagicSock` 拆分 GSO 逐包加头，防止外层包在 IPv6 1280B、NAT64（+20B）与 PPPoE（1492B）链路上触发黑洞。
- **ACK 频率控制**：配置 `TransportConfig::ack_frequency_config(Some(...))`（`noq` 实装 `draft-ietf-quic-ack-frequency-04`），设定 `ack_eliciting_threshold` 为 10–20 包、配合合理的 `max_ack_delay` 与 `reordering_threshold = packet_threshold - 1`，将 1 Gbps 下行对应的上行 ACK 压缩至 2–4 Mbps。
- **大流控窗口**：按目标 BDP 动态放大 `receive_window`（如单连接 16–32 MiB）与 `stream_receive_window`（单流 4–8 MiB），避免高延迟跨区链路被流控卡死。
- **DATAGRAM 缓冲**：按业务场景配置 `datagram_receive_buffer_size` / `datagram_send_buffer_size`（纯文件传输可关闭节省内存；组网/串流场景开启并控制队列上限防延迟积压）。
- **加密套件按 CPU 自适应**：探测 AES-NI / ARMv8 Crypto 指令集；有硬件加速优先 `TLS13_AES_128_GCM_SHA256`（单核数 GB/s），无硬件加速的弱 ARM NAS/边缘设备优先 `TLS13_CHACHA20_POLY1305_SHA256`。

### 2.3 拥塞控制、上行防缓冲膨胀与 0-RTT 安全恢复

- **下载方 / 跨网链路**：`noq::congestion` 内置 `Cubic`、`NewReno` 与实验性 `Bbr3`（可自定义 `pacing_gains`/`cwnd_gains`）。Phase 0 在仿真与真实国内跨网（1%–3% 丢包）场景下实测对照 `Bbr3` 与 `Cubic` 的吞吐、公平性与尾部延迟后再定默认项。
- **做种方上行（防家宽 4–6 秒深缓冲膨胀 — 自定义 `Controller` 包装层）**：
  - 实测显示国内家宽上行存在极深缓冲（超发时零丢包、延迟飙至 4.3–6.5 秒），纯基于丢包的 Cubic 会把整家宽带拖卡。
  - **源码核实纠错**：`noq 1.7.0` 的 `TransportConfig::max_outgoing_bytes_per_second` 在 `Pacer::new` 时拷贝为**私有静态只读字段**，无法在运行期按连接数或 RTT 动态修改。
  - **可执行方案（利用 `noq` 逐包生效的 `ControllerMetrics.pacing_rate`）**：实现轻量 `YieldingController<C: Controller>` + `ControllerFactory`（包装底层 `Cubic` 或 `Bbr3`）：
    1. 宿主通过共享 `Arc<AtomicU64>` 向各活跃连接动态下发实时上行速率配额；
    2. 在 `Controller::on_ack(..., rtt: &RttEstimator)` 内维护滑动窗口基准 `min_rtt`，当排队延迟增量 `latest_rtt - min_rtt` 持续超过阈值（如 50ms）时按 LEDBAT++ / RFC 9840 rLEDBAT 思路线性下调目标速率，延迟回落后缓慢恢复；
    3. 每次 `Pacer::delay()` 读取 `Controller::metrics()` 时返回 `min(inner_rate, host_budget, ledbat_rate)` 作为 `ControllerMetrics.pacing_rate`（同步钳制 `window()`），`max_outgoing_bytes_per_second` 仅保留作可选静态硬上限。
- **快速重连、0-RTT 安全边界与 Careful Resume**：
  - **v1（`Connecting::into_0rtt` 严格安全门控）**：缓存的 TLS 会话票据寿命强制截断至 `<= min(active SignedTicket.expires_at, 300s)` 且严格按 `(peer_pk, app_scope, content_id)` 作用域隔离；服务端必须启用单次 0-RTT 防重放（`BloomTokenLog` / strike register）并在接受早期数据前核查本地撤销名单；**禁止在 `Connection::authenticated().await` 完成前触发重型磁盘寻道、BLAKE3 计算或超过 16 KiB 的区间响应**（防止 0-RTT 重放放大 DoS 与过期/撤销票据绕过）。
  - **Phase 5 演进（RFC 9959 Careful Resume）**：经源码核实，`noq 1.7.0` **尚未内置** RFC 9959（上游追踪 `n0-computer/noq#815`）；后续可基于同一自定义 `ControllerFactory` 注入初始安全估计或随上游版本升级启用。
- **单对端多路径（RFC 10069）**：同一 `PeerConn` 同时持有 IPv4/IPv6 或多网卡路径时，可按 `PathStatus::{Available, Backup}` 实现主备热切或异构并发聚合。

### 2.4 双模承载边界、运行时 UDP QoS 逃逸与 TCP/代理兜底数据面

- **QUIC 主数据面（默认）**：`PeerConn` 同时暴露可靠多路复用流（Stream）与不可靠数据报（DATAGRAM）。大文件传输走独立双向流，未来三层组网 TUN 包与实时音视频走 DATAGRAM，彻底避免 TCP-over-TCP 队头阻塞。
- **运行时 UDP QoS 限速 / 断流逃逸**：实网中常见“UDP 握手能通但长流被运营商 QoS 锁死 1–2 Mbps 或 30s 断流”。`fluxlink-path` 持续监控 `noq::PathStats` 丢包与有效吞吐：检测到异常持续劣化时，① 优先切换 IPv6 路径，或新建临时本地 UDP socket 并在 `MagicSock` 分配新 `MappedAddr` 经 `open_path_ensure` 触发单连接 **QUIC Connection Migration**（逃离基于五元组的流控且不影响其他连接）；② 若仍无改善，自动探测并无缝降级至阶梯 13 三级 TCP/代理兜底。
- **TCP / 企业代理兜底数据面**：当任一端 UDP 被封禁、处于强制 HTTP `CONNECT`/SOCKS5 代理企业网或 UDP QoS 逃逸失败时，经三级 TCP/代理兜底建立直连或 HTTPS WebSocket 443 中继（客户端经宿主注入 `RelayTransport` 或可选 `ws-relay` feature）。TCP 直连上跑 **TLS 1.3（同 Raw Public Key 双向认证）+ 极简长度前缀多路复用帧**（不引入 QUIC-over-TCP 双重可靠阻塞）；HTTPS WebSocket 443 中继以二进制帧透明承运内层加密 QUIC 包。处于 TCP 直连兜底时 `PeerConn` 显式标记 `TransportMode::TcpFallback`：可靠流业务无感复用，DATAGRAM 业务由上层感知并按需降级或走帧隧道适配器。同局域网高速链路（10G/2.5G）同样允许择优走最优栈。

## 3. 校验传输协议与多源调度

### 3.1 为什么不用纠删码 / 网络编码（RaptorQ / RLNC）

理论上无速率编码（如 RaptorQ）可免去多源分片调度，但存在致命工程缺陷：**来自不可信陌生对端的修复符号在集齐足够符号完成解码前无法逐包验真**。单个恶意对端混入一个污染符号就会导致整块解码失败，排查定位成本高（同态哈希计算开销过大）。因此 v1 采用**确定性区间 + BLAKE3 Merkle 树逐组校验**。

### 3.2 区间协议（`fluxlink-xfer`）

每个区间请求对应一条独立 QUIC 双向流（避免单流队头阻塞），采用流水线预取（每连接保持 2–4 个在途区间请求），**全过程与来源下载协议（HTTP / FTP / BT / ED2K）完全解耦**：

- **请求帧**：`content_id (40B: blake3_root_hash [32B] + total_bytes [u64])`、`start_group (u64)`、`group_count (u32)`、`omit_proof (bool，仅当下载方已持有并验真该区间 outboard 时允许置 true，否则强制携带最小 Merkle 证明)`。
- **响应帧**：按 `bao-tree` 16 KiB 分组粒度交替输出最小 Merkle 证明节点与原始数据块。
- **治理与异常应用错误码（`RESET_STREAM` 语义严格分离）**：
  - `ERR_LOCAL_DATA_CHANGED`：发送端 `encode_ranges_validated` 检出本地文件被改/静默坏道，优雅中止流并下架自身做种；下载方仅重调度该区间，**不误拉黑做种者**；
  - `ERR_CONTENT_REVOKED`：任一端 `PolicyGuard` 收到社区热撤销（该 `content_id` 被下架或冻结），立即切断流并摘除本地做种；下载方中止该 `content_id` 的全部 P2P 拉取并回退原协议源站；
  - `ERR_POLICY_DENIED`：票据 `policy_epoch` 过期、节点/宿主被限制或越权访问，立即拒绝并向 `ObservabilitySink` 发射结构化治理事件。
- **自适应区间粒度**：按该对端实测 EWMA 速率动态调整单次请求大小（目标 1–2 秒内完成一个区间：慢速对端 256 KiB–512 KiB，高速对端 2–4 MiB），既降低往返占比，又避免慢节点长尾拖累。

### 3.3 多协议统一调度与外部源接入模式

为避免调度逻辑绑死 HTTP 协议，宿主侧按协议形态分为两类接入模式（详见 [`docs/07 §2`](07-community-governance-and-protocol-extensibility.md)）：

- **单文件字节流协议（HTTP / FTP / FTPS）**：将原协议源站抽象为通用 `OriginFetcher`（分别实现 HTTP `Range` 与 FTP `REST`），与 CDN 钉扎节点、代理路径、多网卡及 `PeerProvider`（`fluxlink-xfer`）统一接入同一套区间调度器（如 FluxDown `NodePool` + `segment_coordinator`）。
- **分片自治协议（BT / ED2K）**：保留原生协议引擎（如 `zerx-lab/rqbit`）对 Piece 位图、公网 Swarm 与自身分片哈希的控制权，将 `fluxlink-xfer` 作为**外部高速字节源（External Piece Source / 虚拟 WebSeed）**按单文件 `content_id` 注入（v1 多文件跨边界 Piece 优先走原生协议或相邻文件拼接验真）。

调度核心机制（对等端侧通用）：

1. **按速分配**：按各源 EWMA 吞吐与失败衰减评分（沿用 `node_pool.rs:151` 的确定性评分思想）分配待下载区间；并发活跃对端默认上限 8–16（随本机下行目标自适应，防止单机连接数爆炸触发运营商风控）。
2. **动态尾部窃取（Work Stealing）**：当某高速源（源站或快对端）空闲时，从当前预计完成时间最晚的慢源尾部切分未下载区间接管。
3. **末段对冲请求（Endgame / Hedged Requests）**：剩余未完成字节低于 1%–2% 或剩余估计耗时 <3 秒时，对尾部剩余区间向 2 个最快源发起冗余请求，先通过校验者落盘并立即取消另一条流（`STOP_SENDING`）。
4. **慢源与异常源淘汰及审计回执**：连续超时、吞吐长期低于中位数阈值、或出现首个校验失败的对端立即断流；校验失败的对端拉黑其公钥与 IP 组，并通过 `ObservabilitySink` 产出带 `audit_trace_id` 与坏块归因 `peer_pk` 的结构化 `TransferReceipt` 上报社区治理面。

### 3.4 零冗余重算与防静默损坏磁盘流水线

- **下载方**：网络接收 → 16 KiB 对齐缓冲 → `bao-tree` BLAKE3 子树校验通过 → 异步 `pwrite` 写入已预分配目标文件的对应偏移（如 FluxDown 复用 `disk_space.rs` / `sparse.rs`）。**未通过校验的数据绝不写入任务文件**，也不推进已完成区间进度。
- **做种方（防本地文件静默损坏误封 + 减少随机寻道）**：
  - 文件下载完成并启用共享时，后台一次性生成轻量 `PreOrderOutboard`（16 KiB 分组约占原文件体积 **0.39%**，1 GB 文件仅 ~4 MB，可存 SQLite 或旁路 `.fxb` 缓存）；对活跃做种任务在内存中缓存 outboard 顶层节点（有界 LRU），避免机械盘 NAS 并发读原文件与 outboard 产生双倍随机寻道。
  - **发送端默认使用 `bao_tree::io::fsm::encode_ranges_validated`**（家宽 30–50 Mbps 上行下 BLAKE3 边读边验 CPU 占比 <1%；高速 1G/10G LAN 可信内网可按策略配置，但公网 P2SP 强制开启）：若本地文件被用户编辑或出现磁盘静默坏道，发送端在发出前即捕获 `EncodeError`，立即通过专用 QUIC `RESET_STREAM` 应用错误码 **`ERR_LOCAL_DATA_CHANGED`** 优雅中止该流并通知宿主下架该文件做种索引——下载方收到 `ERR_LOCAL_DATA_CHANGED` 后仅重新调度该区间，**不会误拉黑无辜做种者的 `peer_pk`**。
  - 索引驻留内存，**无对端拉取请求时零磁盘 I/O**（严格遵守 NAS 硬盘休眠不变式）。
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
| 上行速率上限 | 如 2–4 MB/s（或实测上行的 30%） | 避免长时间跑满上行触发运营商 PCDN 模型 |
| 每日上传流量上限 | 如 20–50 GB/日 | 限制上下行流量比异常 |
| 分享率上限 | 单任务如 1.0–2.0 | 避免冷门/热门单文件无限刷流 |
| 最大并发拉取对端数 | 4–6 | 避免高连接数特征 |
| 移动网络 / 计费网络 / 电池供电 | 自动暂停做种 | 防止偷跑流量与耗电 |
| 代理 / TUN VPN 环境 | FluxDown 经宿主 `NetworkPolicy` 自动跳过 P2P | 防止穿代理打洞失败或泄漏真实出口 IP（组网等其他宿主可按需仅排除自身 TUN） |
