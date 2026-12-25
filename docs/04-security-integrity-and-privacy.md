# 04 · 数据完整性、安全架构与隐私合规

P2SP 从陌生对端拉取数据替代/补充官方源站，最严重的风险是**供应链/安装包投毒**（用户下载公开软件安装包时被注入恶意字节）。本章确立不可妥协的安全不变式与分层防御体系。

---

## 1. 内容寻址与流式完整性（防传输篡改）

- **内容标识**：`content_id = (blake3_root_hash: [u8; 32], total_bytes: u64)`。
- **验证粒度**：BLAKE3 树按 **16 KiB chunk group**（16 × 1 KiB 叶子）构建，对应 `bao-tree` 编码格式（outboard 开销约 0.39%，1 GB 文件 ~4 MB）。
- **流式即验**：每收到一个 16 KiB 分组及其最小父哈希路径，立即使用 `blake3` SIMD 校验回锚至 `content_id.blake3_root_hash`：
  - 校验通过 → 才允许写入目标文件并更新已完成位图；
  - 首个失败分组立即丢弃。本任务隔离来源、重新调度并保存本地诊断。TLS 认证通信端身份，单方回执仅证明报告者曾作此声明。处理争议时不得仅凭报告封禁整个账号或同网段其他节点。
- **任务快照**固定 `epoch`、`ContentBinding`、原协议表示版本和可信根来源。HTTP 要求强 ETag、固定内容编码与范围响应一致，弱 ETag、Last-Modified、FTP SIZE/MDTM 单独均不足以绑定版本。自己的设备之间代取时可以没有强 ETag，改由发布者的强摘要或抽查核对，结果不写入目录，见 [09 第 5 节](09-verified-multi-source-download.md)。任何版本变化都停止旧写入，废弃旧租约并重建快照。
- **发布条件**见 [03 §3](03-transport-and-performance.md)。在临时文件上验证每段，写入并同步后才记录进度。恢复时重新校验，完成时核对整树、大小及独立摘要，最后同目录原子发布。若只有 SHA-256 等异构摘要可信，BLAKE3 根只作临时校验依据，独立终验前不得发布、执行或做种。

---

## 2. 内容根信任与准入

|等级|证据|默认行为|
|---|---|---|
|Verified|用户独立给出的强摘要、经过认证的发布者签名，或可信 HTTPS 端点提供且覆盖同一完整表示的 [Repr-Digest](https://www.rfc-editor.org/rfc/rfc9530.html)|允许加速，强制独立终验。直接信任 BLAKE3 根时同时绑定大小|
|ProtocolVerified|可信原协议元数据和逐片校验|仅限普通公共 BT 任务，由原协议引擎验完整 Piece，不能将 v1 SHA-1 提升为跨协议强锚|
|CommunityAttested|账号、网络多样性、纯回源声明、见证日志与抽查|允许互助，但不得显示为已验证。运营方要求独立证据的文件类别仍然纯回源|
|Unverified|未知来源、未认证的 HTTP/FTP 自报摘要、孤立 MD5 或 ED2K MD4|纯回源|

公开池只接受 SHA-256、SHA-512、BLAKE3 等强算法作为独立终验依据。发布者签名必须覆盖内容、大小、映射与版本，并验证发布权限和撤销状态。哪些文件类别必须达到 Verified 由社区运营方决定：控制面在 `verifiedOnlyClasses` 中列出，默认为空，宿主据此计算 `high_risk`。所有等级仍须满足隐私门禁。

### 2.1 共识与透明日志的证据边界

`peer_bytes == 0` 是宿主声明。账号龄、网段数和 ASN 分布仅为风控信号。目录将不透明映射承诺写入 [C2SP 日志](https://c2sp.org/tlog-tiles@main)，客户端核对收录证明、独立见证人联署、检查点时效和前后的一致性证明，拒收倒退或分叉的检查点。`fluxlink_proto::transparency` 实现这些检查：先用 `LogState::accept` 接受检查点，再用 `LogState::verify_inclusion` 核对收录。宿主负责取得数据、钉扎日志与见证人公钥，并持久保存 `LogState`；恢复旧状态会失去倒退保护。时效只依据见证人时间戳，目前只支持 Ed25519 联署。日志证明某个声明被记录，内容仍须独立验证。公开日志不写明文 URL、用户身份或可枚举的无盐 URL 哈希。

### 2.2 抽查和冲突处理

在首尾之外的 $N$ 个分组中均匀无放回抽查 $m$ 组，若其中 $k$ 组变化，检出率为 $1-\\binom{N-k}{m}/\\binom{N}{m}$。1 GiB 文件按 16 KiB 划分，仅一处内部变更时抽 8 组的检出率约为 0.0122%。抽查只提供提前发现冲突的机会。发现差异立即使该任务快照失效，清除受影响进度并回到原协议。重新评估该映射，避免误伤同内容的合法镜像。

---

## 3. 通道安全与通用离线能力票据

### 3.1 身份、RFC 7250 Raw Public Key 与可选后量子密钥交换

- **设备身份**：持久 Ed25519 密钥对（与 `FluxDown/native/link/src/identity.rs` 模式兼容），`PeerId` 为 Ed25519 公钥的 32 个原始字节。
- **TLS 1.3 Raw Public Keys（RFC 7250）与双准入机制**：经源码核实，`rustls 0.23.46+` 原生提供 `AlwaysResolvesClientRawPublicKeys` 与 `AlwaysResolvesServerRawPublicKeys`，并可通过 `noq_proto::crypto::rustls::QuicClientConfig::try_from(Arc<rustls::ClientConfig>)` 与 `QuicServerConfig::try_from` 直接注入 `noq`（TCP 兜底复用同一套 `rustls` 配置），**完全不依赖 X.509 证书链或 CA**：
  - 客户端握手固定使用确定性占位 SNI（如 `<公钥前16字节的小写十六进制>.rpk.fluxlink.invalid`）满足 `ServerName::try_from` 校验，并按票据钉扎 `responder_pk`；
  - **响应方准入分两路（消除直拨鸡生蛋矛盾）**：
    1. **经原生 RV 建连**。双方分别向已钉扎的 RV 提交宿主分发的同一张票。B 在内层握手前已知 `initiator_pk`，由 `ClientCertVerifier` 钉扎。双方再校验内层授权是否与本次中继票据一致。控制连接与端到端业务连接分开验真。
    2. **无中继直拨（公网/端口映射/静态端点）**：由于 TLS 握手前 B 尚未拿到 `SignedTicket`，`ClientCertVerifier` 先仅校验合法 Ed25519 RPK 并将其放入**严格受限隔离槽（quarantine：限 1 条流、2s 超时、禁止 0-RTT、零业务数据暴露）**，发起方必须在 Stream 0 Frame 0 呈交 `SignedTicket` 并经 `SessionAuthorizer` 核验与握手 RPK 一致后才升级放行，超时或验票失败立即关闭。
- **可选混合后量子密钥交换（`pq-hybrid` feature，须 `noq >= 1.7.0`）**：经 `noq-proto 1.7.0` 源码核实，其已提供纯 Rust **`ring-ml-kem` feature**（`X25519MLKEM768`，**无需切换加密后端至 `aws-lc-rs`**），且 `noq 1.7.0`（PR `#943`）修复了 `#892` 双 Initial 握手挂死缺陷。注意 `X25519MLKEM768` 客户端密钥共享占 1216B，ClientHello 约 2400B 需以**QUIC 多 Initial 包 CRYPTO 帧**传输：
  - 公开直链 P2SP 默认关闭（公开内容无“先截获后解密”价值，省去额外握手包开销）；
  - **跨网设备直连、私有同步与未来虚拟组网**场景由宿主在构造双方 TLS 配置时使用 `fluxlink_path::quic::prefer_hybrid_key_exchange(&mut provider)` 启用（同时将中继初始握手配额按 ≥2× 预算配置），在零 C 依赖变化的前提下获得抗量子窃听能力。

### 3.2 通用短时能力票据（解耦业务语义，支撑多场景复用）

为兼顾**多宿主社区治理（所有信息可管可查）**与**核心传输层业务解耦**，能力票据分为**传输与审计治理字段**（由 `fluxlink-path`、`fluxlink-relay`、`PolicyGuard` 与 `ObservabilitySink` 原生解析执行）和**不透明业务载荷**（由宿主通过 `SessionAuthorizer` trait 校验，中继零感知内容细节）：

```text
TicketFlags (u16 bitflags):
  ALLOW_RELAY_DATA    = 1 << 0  // 允许转发不透明载荷。关闭时只有控制 RPC，不能经中继承运内层握手
  ALLOW_REFRESH       = 1 << 1  // 允许长会话在线续期票据与配额
  ALLOW_BIRTHDAY      = 1 << 2  // 允许对该对端触发对称 NAT 生日攻击 / 交叉打洞
  ALLOW_TCP_FALLBACK  = 1 << 3  // 允许触发 TCP / 企业代理兜底通道
  ALLOW_PEER_RELAY    = 1 << 4  // 允许使用第三方成员节点作为 Peer Relay
  ALLOW_ROLE_REVERSAL = 1 << 5  // 允许 Stage 2 重试时交替发起/响应角色（双向匹配 {initiator_pk, responder_pk}）

RelayTarget {
  Direct                         // tag=2，纯直连，无中继授权
  Rv   { rv_id: String }
  Peer { relay_pk: [u8; 32], static_endpoints: Vec<SocketAddr> }
}

TicketPayload {
  version: u8,
  ticket_id: [u8; 16],          // 全局唯一标识，用于中继内存防重放与配额账本
  audit_trace_id: [u8; 16],     // 全链路可观测追踪 ID（串联控制面签票、中继日志与客户端 TransferReceipt）
  app_id: u32,                  // 发起方的宿主应用登记 ID（如 1=FluxDown, 2=fluxlink-node, >=1000=第三方社区宿主）
  policy_epoch: u64,            // 签票时的社区治理策略版本（PolicyGuard 拒收低于最低允许版本的陈旧票据）
  flags: TicketFlags,           // 传输行为能力位图
  initiator_pk: [u8; 32],       // 发起方 Ed25519 公钥
  responder_pk: [u8; 32],       // 响应方 Ed25519 公钥
  relay_target: RelayTarget,    // Direct 或强绑定单一中继目标
  relay_instance: [u8; 16],     // Direct 必须全零；中继使用账本生命周期唯一的非零代次
  binding: Option<ContentBinding>, // P2SP 必填 {content_id, mapping_id: [u8; 16]}，映射 ID 非零
  relay_quota_bytes: u64,       // 中继硬配额（如 P2SP 64 KiB；开启 pq-hybrid 或 Persistent 场景按需放大）
  punch_budget: u16,            // 允许的最大探测次数上限
  issued_at: i64,
  expires_at: i64,              // 短有效期（如 120–300 秒；长会话走在线续期）
  app_scope: AppScope,          // 应用范围，线上为 u16；编号登记在 docs/10 §4.1
  app_claims: Vec<u8>,          // P2SP：空，或响应方所属的关联应用；其他范围由宿主解释。不能覆盖标准授权字段
}
SignedTicket { key_id: String, payload: TicketPayload, sig: [u8; 64] }
```

### 3.3 v2 协商、代次与租约

`Direct` 使用新目标标签，原有 RV 和成员中继编码不变。旧版解码端会拒绝未知标签，须先部署支持新目标的客户端和会合端。纯直连票强制中继配额为零，禁止 `ALLOW_RELAY_DATA`、`ALLOW_PEER_RELAY` 和 `ALLOW_TCP_FALLBACK`。即使不需要中继，签名、绑定、有效期与策略检查也不可省略。已知地址可以直接连接；会合和候选开孔要求正数 `punch_budget`。

- 双方须在认证通道中确认版本和能力。QUIC 与 TLS/TCP 使用独立的协议标识，WebSocket 子协议携带同一主版本。当前只接受 v2，拒绝旧票、未知必选能力和保留位，不自动降级。新旧部署隔离签票与路由。先升级验票端，再开放签票，排空旧会话后移除旧池。
- 签名域为 `fluxlink-ticket-v2` 和 `fluxlink-policy-envelope-v2`，使用 `canonical_sign_bytes` 所定义的大端整数、定长字段、显式可选标签与长度前缀。只通过本地可信密钥表选择 `key_id`。先发布新公钥再切签发，保留旧验证密钥至租约排空。紧急吊销同时作用于在途会话。
- 每个账本生命周期绑定唯一 `relay_instance`。原生 RV 通过激活连接的 TLS exporter 绑定 `rv_id` 派生该值，成员中继以同样方式绑定完整目标（公钥与静态端点），控制员核对 `activate` 返回的 `instance`，签票端原样写入票据，不得另行分配。其他中继适配器可由可信签发端分配，并在激活时绑定同一代次。禁止多副本共用同一个代次。重启、迁移或账本丢失后重新注册、获得最新策略水位并重新签票，旧票失效。有效记录不得因容量压力逐出。配额按双向内层字节累计，单独统计线上开销。P2SP 即便只经中继握手也须授权有限字节的加密载荷，不能从密文识别用途。
- 控制适配器须绑定双方已验证身份、地址及相互独立的会话密钥。只有 `ALLOW_ROLE_REVERSAL` 允许交换发起角色。成员中继另要求 `ALLOW_PEER_RELAY`，静态端点按 [02 §6](02-nat-traversal-and-punch.md) 校验。数据包不能自行改绑，须由已认证控制通道验证新地址可达并递增路径代次。
- 建连凭证、业务访问租约与中继额度分别检查。每张票有效期 `1..=300s`，区间左闭右开。`ALLOW_REFRESH` 允许同一授权范围获取新票，禁止延长旧票或复用旧票 ID。该标志由签票方经 `Grant::renewable` 决定；每张新票都重新经过准入与签发检查，再由 `NativeSession::renew` 原地换用。没有该标志时，新票须重新建连并验签。`ALLOW_TCP_FALLBACK` 由签票方经 `Route::Relay::tunnel` 授予，仅适用于 RV 中继。同票重连继承剩余中继额度，但已经开始过传输的 `P2SP` 票据不能再用，中断后须取得新票（[协议规范](10-protocol-specification.md)第 3.1 节）。到期未续、权限收窄或策略失效时停止相关流，只有相同且有效的内容快照可恢复。

---

## 4. 完整威胁模型与缓解矩阵

| 威胁 | 攻击面 | 缓解措施 |
|---|---|---|
| 链路窃听 / 中间人篡改 | 运营商/局域网路径 | QUIC TLS 1.3 + 双向 RFC 7250 Raw Public Key 钉扎；私密/组网场景可启 `pq-hybrid`（`X25519MLKEM768`，须 `noq >= 1.7.0`） |
| 坏块投毒 / 供应链替换 | 恶意做种者 / 被攻破索引 | 按 §2 独立验真。社区运营方可以要求某些文件类别必须达到 Verified，默认不要求 |
| 做种方本地文件被改/坏道致误封 | 正常做种者磁盘损坏 | 发送端默认启用 `bao_tree::encode_ranges_validated`，发前自检捕获异常后以专用 `RESET_STREAM` 错误码 `ERR_LOCAL_DATA_CHANGED` 优雅中止并下架，下载方重调度且**不误拉黑** `peer_pk` |
| 枚举他人下载历史或内网拓扑 | 恶意发起方试探响应方 | 经中继 `SessionAttach` 握手前预钉扎；直拨走受限隔离槽（1 流/2s/禁 0-RTT）验票后才放行；**陌生对端之间**永不传递私密 URL 或本地路径（仅凭经社区登记授权的 `content_id` 交互）。自己的设备之间代取时，完整网址只经加密会话交给用户确认过的设备 |
| 会合节点 / Peer Relay / 企业代理被入侵或 SSRF | 被攻破中继、恶意静态端点或企业 TLS 代理 | 内层始终为双向 RFC 7250 RPK 端到端加密 QUIC，微探测 MAC 密钥严禁由明文票据派生、只由端到端 `export_keying_material`/X25519 导出；Peer Relay 必须凭 `ALLOW_PEER_RELAY` 票据鉴权，且 `static_endpoints` 签票前经控制面主动签名挑战并禁私网/云元数据段 |
| 伪造源地址刷爆 `0x0C` 中继配额 DoS | 同网段/同 CGNAT 攻击者注入垃圾包 | `0x0C` 升级为 17B 逐跳认证帧（`4B session_id + 4B seq + 8B keyed BLAKE3 tag`），MAC 密钥由客户端↔中继控制连接独立导出，先验签与滑动窗口防重放再转发扣费；同时兼容 NAT 端口重绑定 |
| 同票据跨节点/重复重连透支中继 | 客户端重复请求 | 目标与实例双重绑定、单一账本、累计扣费，详见 §3.3 |
| 0-RTT 过期/撤销票据绕过与重放磁盘放大 | 捕获重放 0-RTT `RangeRequest` | TLS 票据寿命截断 `<= min(SignedTicket.expires_at, 300s)` 并按 `(peer_pk, app_scope, content_id)` 隔离；服务端启用单次防重放（`BloomTokenLog`）+ 撤销核查，重型磁盘读与 >16 KiB 响应硬门控于 `Connection::authenticated().await` |
| UDP 反射 / 放大 / 错包解复用 / SSDP SSRF | 伪造源地址、QUIC Bit Greasing 碰撞或局域网恶意 SSDP | 双端强制 `grease_quic_bit(false)` + RFC 9443 首字节 `[0x04..=0x0F]`；`0x0D` 过滤探测仅由已 Retry 验签的控制面 RPC 触发单次回包；Hairpin 自检携带 128-bit 随机 nonce；微探测恒 20B（<21B 无状态重置阈值）；UPnP SSDP `LOCATION` 强制校验字面量私网 IP 且匹配源 IP |
| 做种方资源耗尽（DoS / Slowloris） | 恶意下载方占满连接或慢速耗带宽 | 每个会话同时打开的流有防滥用的上限；收齐请求和取走应答都有时限；上传占用全进程共用的内存预算，各对端公平分配。不用固定的小数量限制上传，见 [10 第 7 节](10-protocol-specification.md) |
| 断点续传脏写 | 异常中断导致未校验数据落盘 | 先校验后 `pwrite`；仅持久化已验分组位图；完成前复核整树根与源站强摘要 |
| 解析器内存安全漏洞 | 畸形报文 / 畸形证明树 | `fluxlink-*` 全仓 `#![forbid(unsafe_code)]`；签名消息、探测帧、中继帧和区间证明由确定性变异测试覆盖，在 CI 中运行。`fuzz/` 含十个 `cargo-fuzz` 目标。CI 对触及解析器的 PR 每目标运行 60 秒，每周合计运行 24 小时。验收要求见 [06](06-roadmap-and-decisions.md) |
| 紧急安全事件 | 违规传播 | 签名快照、连续增量与失联截止时间见 [07 §3](07-community-governance-and-protocol-extensibility.md) |
---

## 5. 治理可管可查边界、隐私保护与合规红线

### 5.1 “对端最小暴露”与“社区控制面可管可查”的双层定位

在面向多宿主的 FluxLink P2P 社区中，必须诚实、清晰地划分两类信息边界（完整五张台账与审计模型见 [`docs/07 §3`](07-community-governance-and-protocol-extensibility.md)）：

1. **面向陌生对端（P2P 数据面）最小暴露**：对端间始终采用端到端 TLS 1.3 RPK 加密，只交互授权后的 `content_id` 与字节区间，不向陌生对端暴露私密 URL、本地路径或账号信息（直连必然向持票对端暴露公网 IP，与 BitTorrent 相同）。宿主设置 `PeerConnConfig::traversal` 后，持票对端还能得知本机 NAT 的映射、过滤和端口分配类型、最新外部端口，以及本机是否正与他人打洞。其中的端口块可能长期不变，可用于关联同一用户。此项默认关闭，详见 [08](08-relay-coordinated-traversal.md)。同一账号的设备不是陌生对端：`DEVICE_LINK` 会话传什么由宿主决定，代取会话会交出完整网址，两者都须先由用户在两边确认设备，见 [11 第 3.12 节](11-host-integration.md)。
2. **面向社区控制与治理面全量可管可查**：为了实现内容可控、可观与合规追责，加入公共社区加速池的客户端（含 FluxDown 作为首个旗舰宿主）必须与社区控制面交换以下可审计信息：
   - 做种节点宣告其持有的 `content_id`、NAT 画像与宿主 `app_id`；
   - 下载节点查询多协议 `ResourceKey` 并获取带 `audit_trace_id` 的 `SignedTicket`；
   - 经 `ObservabilitySink` 回传标准 `TransferReceipt`（建连路径、交付字节、校验结果与坏块归因 `peer_pk`），并与中继审计流关联落入五大治理台账；
   - 实时订阅并强制执行社区 `PolicyEnvelope`（下架、封禁与急停）。

FluxDown 社区数据流例外仍待 D7 审批。批准前不得启用，批准后须满足以下约束。
- **默认关闭**，开启前 UI 显式披露加入社区后的信息流向（含社区可管可查审计元信息范围）、IP 暴露与运营商上行风险，须用户主动同意；
- 关闭即立刻停止公告、停止接受入站、清空待上报的内容与内存做种索引，已有票据的回执仍须提交；
- 官网与社区隐私政策新增专项章节完整披露；
- 与 `analytics_enabled` 完全解耦。

### 5.2 多协议资源准入与隐私过滤（自动拒绝入池与加速）

宿主在首次查询前、每跳重定向、重新解析 DNS、切换出口和任务恢复时检查完整链路。仅在来源可公开共享、实际连接地址和出口合规、路径及参数无私密信息、表示一致时标记 `PublicAnonymous`。未知状态按私有处理，包括尚未取得元数据的 Magnet。FluxLink 只接收宿主已经核实的分类，`admit_resource` 不解析 URL 或执行 DNS。切换到 StrongDigest 查询也不能跳过原任务隐私门禁。

以下任务**无论开关是否打开，一律禁止上报目录、查询索引、签票加速或参与做种**，自己的设备之间代取的两处例外见本节末尾：
- **HTTP(S)**：请求携带 `Cookie`、`Authorization`、自定义鉴权头或基本认证凭据；URL 命中典型私有/签名特征（`token=`、`sig=`、`signature=`、`X-Amz-Signature`、`OSSAccessKeyId`、`Expires=` 等）或私网/内网地址；忽略了 TLS 证书校验；
- **FTP / FTPS**：使用非匿名账号密码（非 `anonymous`）的私密 FTP 或内网 FTP 地址；
- **BT / Magnet**：**私有种子（`private=1`，PT 站）绝对硬禁止**接入社区索引与 P2P 加速（防止破坏 PT 站规则导致用户封号）；
- **通用环境与体积门控**：任务走代理或处于已识别的 TUN/VPN 全局路由（与 `cdn_crowd_enabled` 的 `unproxied_tls` 门控一致，`download_manager.rs:12150`）；小于最小体积阈值（如 <16 MiB，原协议直连即可秒下）。

自己的设备之间代取时有两处例外，条件见 [11 第 3.12 节](11-host-integration.md)。它们不适用于目录、索引、做种和社区撮合：
- **带签名或有效期参数的 URL** 可以代取。发给控制面之前先去掉这些参数，控制面把去掉之后的网址记入台账。
- **走代理或 VPN 的任务** 可以请求代取。开着代理或 VPN 的代取设备把访问来源的连接绑定到物理网卡，不能绑定时才拒绝。

需要 Cookie、鉴权头或账号密码的来源、内网地址，以及忽略 TLS 证书校验的任务，仍然一律禁止。

### 5.3 合规与法务待核实项

- **家宽 PCDN 风险**：运营商限速/局停风险须在开启确认弹窗明确告知，且不提供任何金钱/积分激励（避免落入商业 PCDN 特征）。[加速资格](12-acceleration-eligibility.md)不是积分，不能累积、转让或兑换。但会员付费后使用的是其他用户的上行，按规则执行之前须经 D8 确认。
- **电信业务许可（B12 CDN 牌照）**：非商业、用户自愿互助的社区 P2P 调度服务在大陆是否触及增值电信业务分类目录 B12，**未核实，上线前须法务确认**。
- **版权与违法内容责任**：依托 [`docs/07 §3`](07-community-governance-and-protocol-extensibility.md) 建立的五大可管可查台账、内容状态机、审核巡检与秒级 `PolicyEnvelope` 撤销机制，满足可审计的版权下架与违法内容处置要求（具体法务流程上线前书面确认）。
