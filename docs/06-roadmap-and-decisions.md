# 06 · 实施路线图、验收标准与待拍板决策

---

## 1. 分期实施路线图

每一阶段都有**可量化的硬退出门禁**；上一阶段未过门禁不进入下一阶段。

### Phase 0 · 仿真实验室、性能基准与实机对照（1–2 周）

**目标**：用实测数据消解剩余网络与性能不确定性，不写业务胶水（`noq >= 1.7.0` 对自定义 `AsyncUdpSocket`、多路径、DATAGRAM、RPK、`ring-ml-kem`、`ControllerFactory` 与 `AckFrequencyConfig` 的能力已通过源码核实，不再存在引擎退回悬念）。

- **交付物**：
  1. `fluxlink-lab`：基于 Linux network namespace + `nftables`/`tc netem` 的自动化 NAT 矩阵环境，至少模拟：Open、IPv6 Stateful Firewall（含 RFC 8981 多临时/`deprecated` 地址）、IPv6-only + NAT64、Full Cone、Restricted Cone、Port-Restricted Cone、Hairpin 开启/关闭的共享公网 IP、PreserveSym、EasySym(+1/+2 含并发漂移)、ADM/APDM BlockRandomSym（含双离散端口块）、HardSym、Double NAT、UDP Blocked、UDP QoS 限速 1 Mbps / 20% 丢包、强制 HTTP `CONNECT` 企业代理、1280B 最小 IPv6 MTU、深缓冲膨胀（4s 队列）与跨网 2% 丢包。
  2. **`noq >= 1.7.0` 专项性能与协议基准**：
     - 验证 `MagicSock` 虚拟 `MappedAddr` 映射表（规避 `noq#738` + 多 OS socket 路由）、双端 `grease_quic_bit(false)` + RFC 9443 `[0x04..=0x0F]` 分流与 RAII 拓扑感知多 TTL 预热零污染运行；
     - 验证 17B 认证 `0x0C` 轻帧 UDP 中继（含 Path 0 GSO 拆包 + 内层 1200B 上限）在 1280B 最小 IPv6 MTU / NAT64 / PPPoE 下 100% 承载 1200B 内层 QUIC Initial 握手包不分片；
     - 在 1 Gbps 环回与弱网（50ms RTT + 1%–3% 丢包）下实测 `noq` 吞吐、CPU、GSO/GRO、`AckFrequencyConfig`、自定义 `YieldingController` 逐包 `pacing_rate` 与 `Bbr3` vs `Cubic` 对照；
     - 实测 RFC 7250 RPK 与可选 `ring-ml-kem`（`X25519MLKEM768` 双 Initial 帧，验证 `#892` 修复）握手延迟与包长开销。
  3. **三家运营商真实网络画像采集原型**：在自有/志愿者设备上（电信/联通/移动家宽 + 5G + 校园/企业网）运行 NAT 画像（含 Hairpin、双轴步长/多端口块聚类、端口漂移率、NAT64）与对照打洞，**同批设备对分别跑 EasyTier、iroh 1.0 与本原型**，记录直连率、建连耗时与 NAT 分布。
- **退出门禁**：
  - 产出 `noq >= 1.7.0` 基准与 `Bbr3` vs `Cubic` 选型报告；
  - 确认 1280B MTU 下 17B 认证轻帧中继零握手失败、GSO 拆包零损坏、RAII 多 TTL 预热对并发 QUIC 零丢包/零 TTL 泄漏；
  - 产出实测对照表（明确单对直连率与 EasyTier / iroh 的差距及原因）与大陆 NAT / 多端口块 / Hairpin 分布样本。

### Phase 1 · 通用穿透核心与会合服务（3–4 周）

**目标**：落地 `fluxlink-proto`、`fluxlink-sock`、`fluxlink-relay`、`fluxlink-path`、`fluxlink-rv`，打通无业务耦合的双模穿透与热切闭环。

- **交付物**：
  - 线协议、RFC 9443 首字节 `[0x04..=0x0F]` 帧编解码、**审计增强型通用能力票据**（`app_id` / `policy_epoch` / `audit_trace_id` / 不透明 `app_claims` / 多 `key_id` 轮换 / 单一 `RelayTarget` / `ALLOW_ROLE_REVERSAL`）与标准社区控制纯类型 Schema（`ResourceKey` / `ContentMetadata` / `PolicyEnvelope` / `ObservabilityEvent` / `TransferReceipt`）；
  - `MagicSock`（虚拟 `MappedAddr` 映射表、IPv4/IPv6 双主 socket + `netdev` RFC 8981 过滤与源锁定、RFC 9443 分流、RAII 拓扑感知低 TTL 预热、20B 严格 E2E MAC 微探测 + `20ms` 触发检查、保活、宿主 `NetworkPolicy` 跨平台免 root 绑卡）；
  - 候选收集（`netdev`、RFC 7050 NAT64、Static Endpoints、多观测点 QAD、可注入 `PortMapper`：`igd-next(aio_tokio, ipv6)` + `crab_nat` + SSDP 防 SSRF 守卫）与双轴主动 NAT 画像（含 Hairpin 128-bit nonce、`0x0D` 认证过滤探测、多离散端口块聚类、`port_drift_rate`）；
  - Stage 1 轻量候选对错峰并行竞速（覆盖阶梯 1a/1b/2/3/4/5/6：LAN、Hairpin 分流、可达/静态端点反拨、IPv6 IGD:2+同时打开、稳定×稳定、不限端口锥形免搜索、`EIM/PreserveSym × PreserveSym` 零搜索直打）；
  - 双准入安全与治理闭环（中继 `SessionAttach` 预钉扎 + 无中继直拨受限隔离槽 Stream 0 Frame 0 验票 + `PolicyGuard` 实时策略/热撤销守卫 + `ObservabilitySink` 全生命周期结构化事件输出）、双模 `PeerConn`（Bi/Uni Stream + RFC 9221 DATAGRAM）与 `Ephemeral` / `Persistent`（`PathStatus::Backup` 热备 + 切网自动接管 + 在线续期）；
  - 共享库 `fluxlink-relay` 与独立二进制 `fluxlink-rv`（双端 `grease_quic_bit(false)` QUIC 控制面 + 17B 认证 `0x0C` UDP 转发防配额 DoS/支持 NAT 重绑定 + 标准 HTTPS WebSocket 443 + `ticket_id` 内存防重放账本 + `RevocationStore` 热撤销 + 结构化中继 `AuditSink`），部署大陆 2 节点 + 海外 1 节点；客户端经 `RelayTransport` trait 接入，并提供可选 `ws-relay` 与 `peer-relay`（含 `PeerRelayInvite` 与 `static_endpoints` 主动签名挑战校验）feature。
- **退出门禁**：
  - `fluxlink-lab` 矩阵阶梯 1a–6 组合 **100%** 穿透成功（含 IPv6 多临时/`deprecated` 地址与 Hairpin 开关分流），且 `Persistent` 模式下人为掐断直连路径可无缝回落 `Backup` 中继不断流/不断 DATAGRAM；
  - 强制 HTTP `CONNECT` 企业代理仿真环境下经 `ws-relay` / HTTPS WebSocket 443 100% 建连；
  - 真实电信/联通/移动设备互通实测通过，P50 建连耗时 <200ms；
  - 安全测试确认：伪造源地址反射放大倍数 ≤1、伪造 `0x0C` 包 100% 被 MAC 拦截零配额扣除、同票据跨节点/重连透支 100% 拦截、SSDP 恶意公网 `LOCATION` 100% 拦截、直拨隔离槽超 2s/无有效票据 100% 断开；
  - 全仓 Apache-2.0 依赖许可审计通过、零 `unsafe`（`#![forbid(unsafe_code)]`）、零 `unwrap`/`expect`、`clippy -D warnings` 全绿。

### Phase 2 · 流式校验传输与引擎接入（3–4 周）

**目标**：落地可选 crate `fluxlink-xfer` 并以 `p2p` feature 接入 FluxDown 引擎，先只连**可达做种者**（公网 / 端口映射 / IPv6 放行）验证数据面与收益。

- **交付物**：
  - `bao-tree 0.17+` BLAKE3 16 KiB 分组流式校验、热 outboard 顶层内存 LRU 缓存与旁路持久化；发送端默认启用 `encode_ranges_validated` + 专用 `RESET_STREAM` 错误码（`ERR_LOCAL_DATA_CHANGED` 优雅中止与 `ERR_CONTENT_REVOKED` / `ERR_POLICY_DENIED` 治理强制断流）；
  - 区间请求流水线协议（40B `content_id` + 严格证明开关）+ 做种者并发/速率/配额限流；
  - FluxDown 引擎 `NodePool` + `segment_coordinator`（抽离通用源站接口为后续 FTP 预留）通过 `PeerProvider` 租用 daemon 单例 `fluxlink-path` 连接，新增尾部窃取、末段对冲与慢源淘汰（主会话实现），daemon 注入 `NetworkPolicy`、`SessionAuthorizer`、`PolicyGuard` 与 `ObservabilitySink`（P2SP daemon 关闭 `ws-relay`）；
  - DB 新增 `src_p2p_bytes` 与 `p2p_seed_items`（含 `resource_key_json`），DTO 镜像同步；
  - 故障与治理注入测试套件（恶意篡改单字节、做种端本地文件被意外修改触发 `ERR_LOCAL_DATA_CHANGED` 优雅下架且不误拉黑、运行中注入 `PolicyEnvelope` 触发 `ERR_CONTENT_REVOKED` 秒级断流下架并安全退回原协议源站、随机截断、超慢速拖延、中途断连、断点续传恢复）。
- **退出门禁**：
  - 所有故障注入用例下，落盘文件与源站 **100% 逐字节一致**，恶意坏块首个分组即触发封禁，做种端本地篡改 100% 在发出前拦截且下载方不误拉黑 `peer_pk`，零脏数据写入任务文件；
  - 空闲做种 1 小时磁盘写计数为 **0**（NAS 休眠验证）；
  - 模拟 5 个 5 MB/s 做种者聚合下，总吞吐达到理论叠加值 85% 以上。

### Phase 3 · 社区控制与治理面、多协议目录与三层信任链（3–4 周）

**目标**：上线面向多协议与多宿主的社区控制与治理闭环（先以 FluxCloud 独立命名空间承载，首发验证 HTTP，同步打通五大可管可查台账与秒级内容可控机制，不污染 `fluxlink-*` 核心）。

- **交付物**：
  - 多协议目录与五大可管可查台账（`content_registry`、`resource_mappings`、`app_registry`/`peer_registry`、`ticket_audit`/`transfer_audit`、`governance_audit`，支持 `ResourceKey` 全协议枚举与 `StrongDigest` 跨协议关联）；
  - 源站强摘要（锚 1：`Repr-Digest` / 平台校验头 / 用户 checksum / 社区认证发布者）自动识别与终验；
  - 社区纯回源共识索引（锚 2：账号龄 + `/24`&`/48` + ASN 门槛）+ 基于 `tlog_tiles` / `tlog_checkpoint` / `tlog_cosignature`（`BSD-3-Clause`）的 C2SP 透明日志 + 独立见证人联署；
  - 本机回源抽查（锚 3：首尾 + 随机分组比对，不一致立刻废弃对端数据并上报冲突告警）；
  - 可执行文件/安装包后缀默认高门槛策略与禁止黑盒无元数据内容入池；
  - 社区 Tracker（NAT × 运营商/省份联合评分）+ 审计能力票据签发（填充 `app_id` / `policy_epoch` / `audit_trace_id` / `app_scope=P2SP` + `content_id`）+ 带 `sequence` 的 `PolicyEnvelope` 实时撤销下发 + 治理检索管理接口；
  - `fluxlink-rv` 与宿主 `ObservabilitySink` 审计流按 `audit_trace_id` 全链路汇入 `transfer_audit`；
  - 所有线协议与证明解码器接入 `cargo-fuzz`。
- **退出门禁**：
  - 投毒与越权模拟测试（单/多女巫上报、伪造索引、未入透明日志、旧版本验证器漂移、黑盒无元数据内容、无票据/低 `policy_epoch`/跨 `app_claims` 越权、过期票据）**100% 拦截**；
  - 治理可控压测：在管理台下发单条 `content_id` / `peer_pk` / `app_id` 撤销指令后，全网 `fluxlink-rv` 与在线客户端在数秒内中断在途流（`ERR_CONTENT_REVOKED`）并拒绝新会话，且 `audit_trace_id` 可完整反查任意一次会话的签票、中继与传输回执记录；
  - 解码器 fuzzing 连续跑 24 小时零 panic / OOM。
### Phase 4 · 难 NAT 穿透与三级 TCP/代理兜底（2–3 周）

**目标**：吃掉剩余长尾，补齐对称 NAT、UDP QoS 限速与 UDP 封禁场景。

- **交付物**：
  - 顺序对称 NAT 基于 $\Delta P/\Delta t$ 的**单向非对称偏置**端口预测（单侧 + 双顺序对称）；
  - 块内（支持多离散端口块）与全空间生日攻击 socket 池 + **`EasySym × BlockRandomSym` ADM/APDM 分层交叉打洞**（按需触发、随机洗牌、速率与小时预算硬限制、胜出即释放其余 socket）；
  - **运行时 UDP QoS 逃逸守护**（丢包/锁速触发切 IPv6 或经 `MagicSock` 新 `MappedAddr(PooledSock)` 单连接换口迁移，持续劣化再降级）；
  - **阶梯 13 三级 TCP/代理兜底**：① TCP UPnP/PCP 映射 + 反向拨号 → ② 独立临时句柄的受控 TCP 同时打开（与通用监听端口隔离，按 OS 策略门控，Windows 禁用通用监听 `SO_REUSEADDR`）→ ③ 标准 HTTPS WebSocket 443（经宿主 `RelayTransport` 或可选 `ws-relay` 支持 `HTTP CONNECT`/`SOCKS5` 企业代理）与 TLS 1.3 TCP 多路复用流数据面（显式标注 `TransportMode::TcpFallback`）。
- **退出门禁**：
  - `fluxlink-lab` 矩阵中 `稳定×顺序对称`、`稳定×块内随机`、`稳定×全空间随机`、`ADM 顺序×块内随机`、`UDP 封禁`、`UDP QoS 1 Mbps 限速单连接迁移逃逸` 与 `强制企业代理` 全部达到设计目标；
  - 确认生日攻击/交叉打洞在 256 socket 场景下无文件描述符泄漏、超时后 100% 归还；Windows 实机无 `WSAEADDRINUSE` 监听冲突。

### Phase 5 · 极限速度、弱网抗膨胀与 DATAGRAM 调优（2 周）

**目标**：消除高速与弱网瓶颈，并为未来组网/串流场景完成 DATAGRAM 数据面压测。

- **交付物**：
  - 全平台 UDP 卸载（Linux GSO/GRO、Windows USO + **显式 opt-in `set_gro(true)` URO 含畸形包自动回退**、非商店 macOS 按需启用 `noq-udp/fast-apple-datapath`）；
  - `AckFrequencyConfig` 调优与动态大流控窗口；
  - `Bbr3` vs `Cubic` 生产默认定型 + **自定义 `YieldingController`（`ControllerFactory`）做种方上行控制**（经 `Arc<AtomicU64>` 动态预算 + `Controller::on_ack` 滑动 `min_rtt` 实时输出 `ControllerMetrics.pacing_rate` 实现 LEDBAT++ 背景让路）；
  - `Connecting::into_0rtt` 严格安全重连（票据寿命截断、单次防重放、撤销核查与 `authenticated()` 前禁重型磁盘读）；评估基于同一 `ControllerFactory` 或跟进 `n0-computer/noq#815` 落地 RFC 9959 Careful Resume；
  - RFC 10069 单对端多路径（IPv4+IPv6 / 多网卡）启用与压测；RFC 9221 DATAGRAM 批量收发（`send_many_datagrams`/`read_many_datagrams`）吞吐与尾延迟压测。
- **退出门禁**：
  - 1 Gbps 本地/局域网实测达到链路容量 ≥80%（消除 WWW'24 描述的 45% 掉速）；Windows 主流网卡 URO 兼容性验证通过且异常自动降级；
  - 模拟 30 Mbps 4 秒深缓冲家宽上行做种时，同网本机 ICMP/网页 RTT 增量控制在 <80ms；
  - 0-RTT 重放与过期/撤销票据攻击测试 100% 拦截；
  - DATAGRAM 通道在模拟 1400B IP 包负载下无队头阻塞，丢包 2% 时 P99 延迟稳定。

### Phase 6 · 灰度上线、UI 与跨网设备直连复用（2–3 周）

**目标**：交付给用户，并完成第二个内部消费者（长会话 + 可选后量子 + 企业代理注入）的复用验证。

- **交付物**：
  - GPUI 与 Web SPA 设置项（总开关默认关、显式风险确认弹窗、上行限速/日配额/分享率、下载来源构成新增 P2P 项），同步 `en`/`zh` i18n 与官网隐私政策；
  - 远程急停开关与灰度比例控制；
  - `FluxDown/native/link` L2 跨网设备直连接入 `fluxlink-path`（`SessionPolicy::Persistent` + `Backup` 热切 + 在线续期 + 可选 `pq-hybrid` + agent `egress.rs` 注入 `RelayTransport`）；
  - iOS 商店版构建验证（确认编译期 100% 剔除 `p2p` 代码、符号与界面）。
- **退出门禁**：
  - 小流量灰度实测汇总直连率、群体命中率、平均加速比、全链路治理审计完备率与零崩溃/零误伤报告；
  - 确认 FluxDown P2SP（HTTP）与设备直连两大场景稳定运行并验证治理可控闭环。

### Phase 7 · 多协议加速扩展（FTP / BT / 跨协议互助）与开放 P2P 社区生态（按需分批推进）

**目标**：依托已定型的协议无关内核、`ResourceKey` 目录与治理台账，将 P2P 加速扩展至 FTP 与公共 BT，并开放社区面向非 FluxDown 宿主接入。

- **交付物**：
  - **FTP / FTPS 适配**：为单文件调度层补齐 FTP `REST` 源站适配器、低并发回源抽查与非匿名账密 FTP 硬拦截；
  - **公共 BT 死种救活与跨协议互助**：在 `zerx-lab/rqbit` 中落地外部加速源（External Piece Source）插槽，支持 `BtFile → content_id` 加速与种子哈希零信任终验、v1 多文件边界 Piece 隔离处理及 **`private=1`（PT 私有种子）绝对硬禁止**；打通 HTTP / FTP / BT 间通过 `content_id` 与 `StrongDigest` 的跨协议互助；
  - **社区平台独立演进与开放宿主 SDK**：提供面向外部开发者的标准接入 SDK（封装 `PolicyGuard`、`ObservabilitySink`、社区控制协议与 `app_id` 认证）、独立社区节点/CLI（`fluxlink-node`）及内容审核/举报/发布者认证门户；
  - 仅在社区治理与多协议加速稳定后，按需启动独立可选扩展层 `fluxlink-tun` / `fluxlink-mesh`。
- **退出门禁**：
  - 实测验证跨协议互助（BT 做种 → HTTP/FTP 拉取，HTTP 做种 → BT 外部源救活死种）100% 逐字节一致；
  - 安全合规测试确认非匿名 FTP 与 `private=1` PT 种子 100% 被本地拦截、零请求发出；
  - 至少 1 个非 FluxDown 外部宿主（如社区 `fluxlink-node` CLI）通过标准 `app_id` 接入契约并完整受控于社区 `PolicyEnvelope` 与全链路审计台账。
---

## 2. 架构决策记录（ADR）与开工前待拍板清单

### 2.1 已核实并拍板的架构决策（D1–D5、D12–D13）

| # | 决策项 | 定案 | 实证依据 |
|---|---|---|---|
| **D1** | **FluxLink 仓库许可证** | **Apache-2.0**（已拍板） | 利好开放社区、通用 SDK 与未来组网/商业集成；依赖许可白名单限定 MIT/Apache-2.0/BSD/ISC/Zlib/CC0，严禁引入 EasyTier（LGPL-3.0）或任何 GPL/AGPL 代码 |
| **D2** | **QUIC 引擎与拥塞控制** | **`noq >= 1.7.0`**（`MIT OR Apache-2.0`，已定型）+ `MagicSock` 虚拟 `MappedAddr` + 自定义 `YieldingController` | 源码核实 `>=1.7.0` 含 `#892`/`#943` 后量子修复、原生 `AsyncUdpSocket`/RFC 10069/RFC 9221/QNT/QAD/`AckFrequencyConfig`/`ring-ml-kem`；同时实证 `max_outgoing_bytes_per_second` 为静态只读（改由 `ControllerMetrics.pacing_rate` 动态控速）、`FourTuple` 缺 `local_port` 且有 `noq#738`（改由虚拟 `MappedAddr` 隔离） |
| **D3** | **流式校验实现** | **`bao-tree 0.17+`**（`Apache-2.0`，已定型） | 16 KiB 分组 Merkle 树成熟可用；发送端默认 `encode_ranges_validated` + `ERR_LOCAL_DATA_CHANGED` 防本地静默损坏误封，配合 `ERR_CONTENT_REVOKED` 实现治理断流 |
| **D4** | **端口映射与网卡状态** | **放弃 `librqbit-upnp` 与单独 `portmapper`**；正式采用 **`igd-next 0.18+(aio_tokio, ipv6)` + `crab_nat 0.8+` + `netdev 0.48+`**（全 `MIT`，可经 `PortMapper` 覆盖） | 源码核实 `librqbit-upnp` 写死 TCP + 拉 `reqwest`，`portmapper 0.20` 不支持 IPv6 IGD:2，`if-addrs`/`network-interface` 不暴露 RFC 8981 IPv6 `deprecated` 标志；`igd-next` 须加 SSDP `LOCATION` 字面量私网 IP + 源 IP 校验防 CallStranger 公网 SSRF |
| **D5** | **通用解耦与安全中继协议** | 共享库 `fluxlink-relay` + 17B 认证 `0x0C`（含 Path 0 GSO 拆包与 1200B 上限）+ `SessionAttach` / 直拨隔离槽 + 审计增强型通用票据（`app_id` / `policy_epoch` / `audit_trace_id` / `app_claims` / `RelayTarget` / `ALLOW_ROLE_REVERSAL`）+ 双端 `grease_quic_bit(false)` + 可选 `ws-relay` + 14 级穿透矩阵 | 消除单一宿主/协议耦合，堵死 `0x0C` 配额 DoS、直拨鉴权鸡生蛋、QUIC-over-QUIC、1280B MTU 死锁与公网 HTTP 不变式冲突，原生兼容多宿主社区与未来 `fluxlink-tun`/`fluxlink-mesh` |
| **D12** | **多协议扩展与跨协议加速策略** | 内核协议无关（只认 `content_id`）；目录采用统一 `ResourceKey`（`HttpUrl`/`FtpUrl`/`BtFile`/`Ed2k`/`StrongDigest`/`Custom`）；HTTP/FTP 共用单文件调度，BT 走 `rqbit` **外部加速源注入**（不替换 BT 线协议），硬禁非匿名 FTP 与 `private=1` PT 种子 | 既能实现 HTTP/FTP/BT 跨协议互助与公共 BT 死种救活，又不破坏原生 BT 对公网 Swarm 的互联与 Piece 校验，避免 PT 封号风险（详见 [`docs/07 §2`](07-community-governance-and-protocol-extensibility.md)） |
| **D13** | **开放社区与内容可控可管可查边界** | FluxLink 定位升级为多宿主开放 P2P 加速社区；核心库内置 `PolicyGuard`、`RevocationStore`、`ObservabilitySink` 与审计票据原语；社区控制与治理面维护五大可管可查台账与秒级 `PolicyEnvelope` 撤销闭环（早期可与 FluxCloud 共部署，按独立协议边界拆分） | 兼顾数据面端到端防篡改加密与治理面 100% 内容可控、流向可观、全链路可管可查，同时保持核心库开源零业务硬编码（详见 [`docs/07 §3`](07-community-governance-and-protocol-extensibility.md)） |
### 2.2 仍待产品 / 运维 / 法务拍板项（D6–D11）

| # | 决策项 | 选项 | 建议 | 阻塞阶段 |
|---|---|---|---|---|
| **D6** | **FluxDown 新增依赖审批** | FluxDown 根规则禁止未经确认新增 dependency：涉及 `fluxlink-*`（git rev）、`noq >= 1.7.0`、`bao-tree 0.17+`、`blake3`、`igd-next 0.18+`、`crab_nat 0.8+`、`netdev 0.48+`、`tlog_tiles`/`tlog_checkpoint`/`tlog_cosignature`（agent Phase 3）、RFC 7050 系统 DNS 解析封装及按需启用的 `ws-relay` | 确认允许列表与 `Cargo.lock` 固定策略（P2SP daemon 关闭 `ws-relay`） | Phase 1 |
| **D7** | **FluxDown 遥测红线例外 #3（社区接入披露）** | 显式批准加入 FluxLink P2P 社区所需的 `ResourceKey` 上报/查询、对端 IP 暴露与带 `audit_trace_id` 的标准 `TransferReceipt` 审计回执，并确定官网/社区隐私政策措辞 | 默认关 + 显式同意 + 严格排除带 Cookie/鉴权/代理、非匿名 FTP 与 `private=1` PT 任务 | Phase 3 |
| **D8** | **合规与法务审查** | 确认：① 家宽 PCDN 风险披露文案；② 非商业社区互助加速是否触及 B12 CDN 许可；③ 社区内容审核、五大审计台账留存周期与版权下架 / `PolicyEnvelope` 撤销流程 | 上线灰度前完成书面确认 | Phase 6 |
| **D9** | **基础设施与见证人** | ① 大陆 ≥2 不同 IP + 海外 ≥1 会合节点预算与选址；② 透明日志至少 1 个独立见证人（第三方或隔离独立实体） | 先上 2 大陆 + 1 亚太轻量双栈节点 | Phase 1 / Phase 3 |
| **D10** | **互惠机制** | A. v1 二元制（开开关既享加速也承担做种；关则完全不参与）<br/>B. v1 就做签名收据信用账本 | **A（v1 二元制）**，避免账本复杂度与刷分对抗拖慢验证 | Phase 2 |
| **D11** | **平台范围、私有接口与 Windows URO** | ① iOS 商店包编译期剔除；② 移动端 v1 不做种；③ 非商店 macOS 是否开启 `noq-udp/fast-apple-datapath`；④ Windows `set_gro(true)` URO 显式门控与自动降级 | ①②④ 必选；③ 默认关，仅非商店 macOS 按需开启 | Phase 5 / Phase 6 |

## 3. 收益预期校准（防误判）

在启动投入前需对齐产品现实：
- **短期首发（Phase 2–6，HTTP 优先）**：主流网盘的个人临时签名链接按 URL 无法命中且不应上报；首发核心收益来自**公开直链热门大文件**（AI 模型权重、系统 ISO、开源发行包、游戏补丁）以及携带稳定强摘要的平台（GitHub Release asset digest、HuggingFace LFS SHA-256 oid）。
- **中期多协议扩展（Phase 7，FTP + 公共 BT + 跨协议互助）**：
  - **公共 BT 冷门/死种救活**：公网 BT Swarm 无人做种但 FluxLink 社区节点仍留存完整文件时，可直接从 0 KB/s 救活，且借助种子原生哈希零信任防投毒；
  - **跨协议互助**：同一开源镜像/大包在 HTTP、FTP、BT 三个协议间共享同一 `content_id` 做种池，显著放大社区有效做种密度。
- 灰度评测应按协议分桶统计（HTTP 公开直链加速比、公共 BT 死种救活率、跨协议命中率），不拿私有网盘/PT 场景虚报预期。
---

## 4. 面向非下载器与未来组网的演进基线

通过上述解耦改造，FluxLink 核心层（`proto`/`sock`/`relay`/`path`/`rv`）可直接服务下载器以外的场景而无需重构线协议：
- **私有制品 / 大模型分发**：直接复用 `fluxlink-path` + `fluxlink-xfer` 与锚 1（强摘要），无需公网共识索引与透明日志，同时避开家宽 PCDN 与 B12 牌照合规面。
- **远程桌面 / 串流 / 联机 / 本地优先应用直连 SDK**：直接复用 `PeerConn`（可靠流承控制 + RFC 9221 DATAGRAM 承音视频/状态帧）与 `Persistent` `Backup` 热切。
- **未来三层虚拟组网（`fluxlink-tun` + `fluxlink-mesh`）**：作为独立可选 crate 构建于 `fluxlink-path` 之上——TUN 包走 `PeerConn` DATAGRAM、宿主 `NetworkPolicy` 仅排除自家虚拟网卡并通过 `SO_MARK`/`IP_BOUND_IF` 绑物理出口防路由环路、成员节点直接复用 v1 协议化的一等 **Peer Relay**（含云静态端点）、另配组网控制面管理 IPAM / MagicDNS / ACL。
- **浏览器端互通边界**：核心库坚持不引入 WebRTC 重协议栈；未来如需浏览器直连内部节点，在 `fluxlink-rv` 或边缘节点提供可选 **WebTransport / WebSocket 桥接网关**。
