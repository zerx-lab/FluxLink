# 04 · 数据完整性、安全架构与隐私合规

P2SP 从陌生对端拉取数据替代/补充官方源站，最严重的风险是**供应链/安装包投毒**（用户下载公开软件安装包时被注入恶意字节）。本章确立不可妥协的安全不变式与分层防御体系。

---

## 1. 内容寻址与流式完整性（防传输篡改）

- **内容标识**：`content_id = (blake3_root_hash: [u8; 32], total_bytes: u64)`。
- **验证粒度**：BLAKE3 树按 **16 KiB chunk group**（16 × 1 KiB 叶子）构建，对应 `bao-tree` 编码格式（outboard 开销约 0.39%，1 GB 文件 ~4 MB）。
- **流式即验**：每收到一个 16 KiB 分组及其最小父哈希路径，立即使用 `blake3` SIMD 校验回锚至 `content_id.blake3_root_hash`：
  - 校验通过 → 才允许写入目标文件并更新已完成位图；
  - 首个分组校验失败 → 立即丢弃该分组、断开该对端连接（`STOP_SENDING` / 关闭连接），**永久拉黑该对端公钥（本次任务）并上报异常计数**。因为连接经 TLS 1.3 绑定对端 Ed25519 公钥，坏数据归因 100% 确定，无法抵赖。
- **断点续传安全**：任务进度只记录已通过分组校验的区间；合并完成后，如存在源站强摘要（锚 1），按源站算法对落盘文件做最终整文件核对，不通过则删除临时文件并回退纯源站重下。

---

## 2. 多协议内容根信任模型（解决 `ResourceKey → content_id` 绑定）

流式校验只能保证“收到的字节匹配 `content_id`”；在**公网多协议 P2P 社区**场景下，真正的薄弱点在于客户端如何相信某个协议来源（HTTP URL、FTP URL、BT 种子文件、ED2K 链接等统一抽象为 `ResourceKey`，详见 [`docs/07 §2`](07-community-governance-and-protocol-extensibility.md)）对应正确的 `content_id`。以下分层信任模型（全部位于社区控制面与宿主协议适配层，不侵入 `fluxlink-*` 传输内核）按协议能力叠加；在**私有制品/大模型分发、跨网设备直连或虚拟组网**等非公网社区场景中，可直接使用锚 1 或跳过公网共识索引：
### 锚 1：源站自带强摘要（零信任 FluxCloud，最强）

当源站、协议元数据或任务参数本身携带强加密哈希时（**按跨协议 `StrongDigest` 互通，零信任控制面**）：
- 来源：
  - **HTTP(S)**：[RFC 9530 `Repr-Digest`](https://www.rfc-editor.org/rfc/rfc9530.html) 响应头、对象存储校验头、GitHub Release / HuggingFace LFS 平台元数据摘要、用户提供的 `tasks.checksum`（FluxDown 已有 `downloader.rs:4430`）；
  - **BT / Magnet**：种子自身携带权威 SHA-1（v1）或 SHA-256（v2）Piece 哈希，**天然等价于锚 1**（拉回数据先过 `bao-tree` 归因坏块 `peer_pk`，落盘前再过种子原哈希终验，防投毒不依赖控制面共识）；
  - **FTP / 其他协议**：服务器提供的强摘要校验或社区认证发布者（Publisher Signature）直接签名发布的 `(content_id, metadata, resource_keys)`。
- 保障：即使控制面被攻破并下发假 `content_id`，终验哈希仍会 100% 拦截，恶意对端只能浪费带宽、无法投毒落盘文件。

### 锚 2：社区多方共识索引 + C2SP 透明日志（防服务端定向投毒）

对于无源站强摘要的公开资源（如普通 HTTP/FTP 直链、弱哈希 ED2K），社区控制面维护 `ResourceKey → content_id` 共识索引，沿用并强化现有多方共识与签名模式：

1. **纯回源上报铁律（Origin-Pure Rule）**：只有 **100% 字节全部来自原协议源站**（`peer_bytes == 0`）完成的客户端才允许上报 `(ResourceKey, ContentMetadata, content_id)`，彻底切断"假数据 → 被下载 → 再次上报强化共识"的正反馈环。
2. **抗女巫共识门槛**：需同时满足：
   - $\ge N$ 个正常且满足最小账龄的独立登录账号（如 $N \ge 5$，可执行/高危后缀提高至 $N \ge 10$）；
   - 跨越 $\ge M$ 个不同 IP 网段（IPv4 `/24`、IPv6 `/48`）与 $\ge A$ 个不同 ASN；
   - 严格校验 `total_bytes` 与源站验证器一致（HTTP 校验 `ETag`/`Last-Modified`，FTP 校验 `SIZE`/`MDTM`；若源站文件更新，旧映射立即失效，绝不跨版本复用）。
3. **C2SP 瓦片透明日志 + 独立见证人联署**：
   - 共识生效的每条 `ResourceKey → content_id` 映射追加写入遵循 [C2SP `tlog-tiles`](https://c2sp.org/tlog-tiles@main) 的只增透明日志（Rust 生态已核实有 Cloudflare [`azul`](https://github.com/cloudflare/azul) 的 `tlog_tiles` / `tlog_checkpoint` / `tlog_cosignature` / `tlog_witness`，`BSD-3-Clause`，兼容 Apache-2.0，亦可参考 `prefix-dev/siglog`）；
   - 由至少 1 个独立于社区控制面的见证人按 [C2SP `tlog-witness`](https://c2sp.org/tlog-witness@main) 定期联署 Checkpoint（cosignature）；
   - 客户端在采用索引项前离线验证**收录证明（Inclusion Proof）与见证人签名**。由此确保社区控制面即使被入侵，也无法对单个目标用户静默下发特制假映射（split-view 攻击可被公开日志审计立即抓出）。

### 锚 3：本机回源抽查（实时拦截脏映射与静态变更）

对支持随机偏移读取的原协议（HTTP `Range`、FTP `REST`），下载方连源站时执行实时抽查：
- 固定从源站拉取**首分组、尾分组 + $m$ 个均匀随机分组**（如 HTTP $m = 4\text{–}8$；FTP 因站点并发连接受限，串行低频抽查 $m = 2\text{–}4$），与已获取的 BLAKE3 树比对。
- 若任意抽查分组与树不一致：立即判定索引过期或被污染，**本任务立刻废弃所有对端数据，回退纯原协议源站下载**，并向社区控制面发出冲突信号触发该 `ResourceKey` 映射冻结与审计告警。
- 量化检出率：若攻击者篡改比例为 $\alpha$ 的分组，随机抽查 $m$ 组的单次检出概率为 $1 - (1 - \alpha)^m$（篡改 20%、抽 8 组检出率 83.2%；全文件替换检出率 100%）。

### 残余风险（必须明示）

若某文件**同时满足**：① 无源站强摘要（无锚 1）；② 攻击者控制足够多跨网段/跨 ASN 老账号凑齐共识；③ 只篡改极小字节段（$\alpha \ll 1$）躲过随机抽查——则实时拦截可能失效，只能依赖透明日志的事后审计与紧急撤销名单处置。
**缓解策略**：对可执行文件与安装包后缀（`.exe`, `.msi`, `.dmg`, `.pkg`, `.AppImage`, `.deb`, `.rpm`, `.apk`, `.sh`, `.ps1` 等），建议**默认要求锚 1（源站强摘要）或更高共识门槛**，无强摘要时保守不启用 P2P 加速。

---

## 3. 通道安全与通用离线能力票据

### 3.1 身份、RFC 7250 Raw Public Key 与可选后量子密钥交换

- **设备身份**：持久 Ed25519 密钥对（与 `FluxDown/native/link/src/identity.rs` 模式兼容），`peer_id = sha256(ed25519_pub)`。
- **TLS 1.3 Raw Public Keys（RFC 7250）与双准入机制**：经源码核实，`rustls 0.23.46+` 原生提供 `AlwaysResolvesClientRawPublicKeys` 与 `AlwaysResolvesServerRawPublicKeys`，并可通过 `noq_proto::crypto::rustls::QuicClientConfig::try_from(Arc<rustls::ClientConfig>)` 与 `QuicServerConfig::try_from` 直接注入 `noq`（TCP 兜底复用同一套 `rustls` 配置），**完全不依赖 X.509 证书链或 CA**：
  - 客户端握手固定使用确定性占位 SNI（如 `<base32_peer_id>.rpk.fluxlink.invalid`）满足 `ServerName::try_from` 校验，并按票据钉扎 `responder_pk`；
  - **响应方准入分两路（消除直拨鸡生蛋矛盾）**：
    1. **经中继建连（RV / Peer Relay）**：中继先经 B 的 QUIC 控制连接发送 `SessionAttach { session_id_b, signed_ticket, peer_hint }`，B 离线验票后预注册 `initiator_pk`，在 `ClientCertVerifier` 握手阶段即严格钉扎拒绝一切未授权连接；
    2. **无中继直拨（公网/端口映射/静态端点）**：由于 TLS 握手前 B 尚未拿到 `SignedTicket`，`ClientCertVerifier` 先仅校验合法 Ed25519 RPK 并将其放入**严格受限隔离槽（quarantine：限 1 条流、2s 超时、禁止 0-RTT、零业务数据暴露）**，发起方必须在 Stream 0 Frame 0 呈交 `SignedTicket` 并经 `SessionAuthorizer` 核验与握手 RPK 一致后才升级放行，超时或验票失败立即关闭。
- **可选混合后量子密钥交换（`pq-hybrid` feature，须 `noq >= 1.7.0`）**：经 `noq-proto 1.7.0` 源码核实，其已提供纯 Rust **`ring-ml-kem` feature**（`X25519MLKEM768`，**无需切换加密后端至 `aws-lc-rs`**），且 `noq 1.7.0`（PR `#943`）修复了 `#892` 双 Initial 握手挂死缺陷。注意 `X25519MLKEM768` 客户端密钥共享占 1216B，ClientHello 约 2400B 需以**QUIC 多 Initial 包 CRYPTO 帧**传输：
  - 公开直链 P2SP 默认关闭（公开内容无“先截获后解密”价值，省去额外握手包开销）；
  - **跨网设备直连、私有同步与未来虚拟组网**场景可按需一键启用（同时将中继初始握手配额按 ≥2× 预算配置），在零 C 依赖变化的前提下获得抗量子窃听能力。

### 3.2 通用短时能力票据（解耦业务语义，支撑多场景复用）

为兼顾**多宿主社区治理（所有信息可管可查）**与**核心传输层业务解耦**，能力票据分为**传输与审计治理字段**（由 `fluxlink-path`、`fluxlink-relay`、`PolicyGuard` 与 `ObservabilitySink` 原生解析执行）和**不透明业务载荷**（由宿主通过 `SessionAuthorizer` trait 校验，中继零感知内容细节）：

```text
TicketFlags (u16 bitflags):
  ALLOW_RELAY_DATA    = 1 << 0  // 允许中继转发业务数据（关=仅限信令/握手）
  ALLOW_REFRESH       = 1 << 1  // 允许长会话在线续期票据与配额
  ALLOW_BIRTHDAY      = 1 << 2  // 允许对该对端触发对称 NAT 生日攻击 / 交叉打洞
  ALLOW_TCP_FALLBACK  = 1 << 3  // 允许触发 TCP / 企业代理兜底通道
  ALLOW_PEER_RELAY    = 1 << 4  // 允许使用第三方成员节点作为 Peer Relay
  ALLOW_ROLE_REVERSAL = 1 << 5  // 允许 Stage 2 重试时交替发起/响应角色（双向匹配 {initiator_pk, responder_pk}）

RelayTarget {
  Rv   { rv_id: String }
  Peer { relay_pk: [u8; 32], static_endpoints: Vec<SocketAddr> }
}

TicketPayload {
  version: u8,
  ticket_id: [u8; 16],          // 全局唯一标识，用于中继内存防重放与配额账本
  audit_trace_id: [u8; 16],     // 全链路可观测追踪 ID（串联控制面签票、中继日志与客户端 TransferReceipt）
  app_id: u32,                  // 宿主应用登记 ID（如 1=FluxDown, 2=fluxlink-node, >=1000=第三方社区宿主）
  policy_epoch: u64,            // 签票时的社区治理策略版本（PolicyGuard 拒收低于最低允许版本的陈旧票据）
  flags: TicketFlags,           // 传输行为能力位图
  initiator_pk: [u8; 32],       // 发起方 Ed25519 公钥
  responder_pk: [u8; 32],       // 响应方 Ed25519 公钥
  relay_target: RelayTarget,    // 强绑定单一中继目标（防跨 RV / 跨 Peer Relay 并发多花）
  relay_quota_bytes: u64,       // 中继硬配额（如 P2SP 64 KiB；开启 pq-hybrid 或 Persistent 场景按需放大）
  punch_budget: u16,            // 允许的最大探测次数上限
  issued_at: i64,
  expires_at: i64,              // 短有效期（如 120–300 秒；长会话走在线续期）
  app_scope: u16,               // 业务命名空间 ID（例: 1=P2SP, 2=DeviceLink, 3=Mesh, 4=PrivateDist）
  app_claims: Vec<u8>,          // 不透明业务声明（如 P2SP 编码 content_id + mapping_id；组网编码 network_id/role/acl_ver）
}
SignedTicket { key_id: String, payload: TicketPayload, sig: [u8; 64] }
```

- **离线验证、角色反转与防跨节点透支（RV 与 Peer Relay 同权同责）**：
  - 响应方、会合节点与开启转发的 Peer Relay 均内置控制面票据验证公钥（支持多 `key_id` 平滑轮换）并挂载 `PolicyGuard` / `RevocationStore` 热加载带 `sequence` 防回滚的 `PolicyEnvelope`，**无需回查数据库**即可离线验证合法性、目标公钥、`app_id`、`policy_epoch`、`relay_target` 与实时撤销状态；
  - 票据强绑定单个 `relay_target`（单个 `rv_id` 或单个 `relay_pk`）防止跨中继重复消费；中继节点内存维护以 `ticket_id` 为键的有界 TTL 账本（TTL 等于票据有效期），同票据重连累计扣除 `relay_quota_bytes`，杜绝单票反复重连透支；
  - **Peer Relay `static_endpoints` 防 SSRF 校验**：控制面在将 `Peer { relay_pk, static_endpoints }` 签入票据前，必须对每个静态端点完成主动签名挑战回测，且默认拒绝私网/回环/链路本地/云元数据段（如 `169.254.169.254`，私有组网显式白名单除外）；
  - **角色反转与长会话续期**：当 `ALLOW_ROLE_REVERSAL` 置位时，Stage 2 重试允许 `{initiator_pk, responder_pk}` 无序匹配（仍强制 TLS RPK 匹配票据对端公钥）；当 `ALLOW_REFRESH` 置位时，两端在到期前通过端到端连接与中继控制面提交新签发票据平滑刷新配额与期限。
- **响应方零未授权暴露**：经中继连接在握手阶段拒绝未授权方，直拨连接在未通过隔离槽 Stream 0 Frame 0 票据验证前零业务响应、零磁盘访问，陌生人无法枚举设备持有的文件或网络拓扑。

---

## 4. 完整威胁模型与缓解矩阵

| 威胁 | 攻击面 | 缓解措施 |
|---|---|---|
| 链路窃听 / 中间人篡改 | 运营商/局域网路径 | QUIC TLS 1.3 + 双向 RFC 7250 Raw Public Key 钉扎；私密/组网场景可启 `pq-hybrid`（`X25519MLKEM768`，须 `noq >= 1.7.0`） |
| 坏块投毒 / 供应链替换 | 恶意做种者 / 被攻破索引 | `bao-tree` BLAKE3 16 KiB 逐组验真 + 三层信任锚（源站摘要 / 共识+透明日志 / 回源抽查）+ 可执行文件高门槛 |
| 做种方本地文件被改/坏道致误封 | 正常做种者磁盘损坏 | 发送端默认启用 `bao_tree::encode_ranges_validated`，发前自检捕获异常后以专用 `RESET_STREAM` 错误码 `ERR_LOCAL_DATA_CHANGED` 优雅中止并下架，下载方重调度且**不误拉黑** `peer_pk` |
| 枚举他人下载历史或内网拓扑 | 恶意发起方试探响应方 | 经中继 `SessionAttach` 握手前预钉扎；直拨走受限隔离槽（1 流/2s/禁 0-RTT）验票后才放行；**对端之间**永不传递私密 URL 或本地路径（仅凭经社区登记授权的 `content_id` 交互） |
| 会合节点 / Peer Relay / 企业代理被入侵或 SSRF | 被攻破中继、恶意静态端点或企业 TLS 代理 | 内层始终为双向 RFC 7250 RPK 端到端加密 QUIC，微探测 MAC 密钥严禁由明文票据派生、只由端到端 `export_keying_material`/X25519 导出；Peer Relay 必须凭 `ALLOW_PEER_RELAY` 票据鉴权，且 `static_endpoints` 签票前经控制面主动签名挑战并禁私网/云元数据段 |
| 伪造源地址刷爆 `0x0C` 中继配额 DoS | 同网段/同 CGNAT 攻击者注入垃圾包 | `0x0C` 升级为 17B 逐跳认证帧（`4B session_id + 4B seq + 8B keyed BLAKE3 tag`），MAC 密钥由客户端↔中继控制连接独立导出，先验签与滑动窗口防重放再转发扣费；同时兼容 NAT 端口重绑定 |
| 同票据跨节点/重复重连透支中继 | 恶意客户端刷中继流量 | 票据强绑定单一 `relay_target`；中继维护有界 TTL `ticket_id` 消费账本累计计费，超配额立刻注销 `session_id` |
| 0-RTT 过期/撤销票据绕过与重放磁盘放大 | 捕获重放 0-RTT `RangeRequest` | TLS 票据寿命截断 `<= min(SignedTicket.expires_at, 300s)` 并按 `(peer_pk, app_scope, content_id)` 隔离；服务端启用单次防重放（`BloomTokenLog`）+ 撤销核查，重型磁盘读与 >16 KiB 响应硬门控于 `Connection::authenticated().await` |
| UDP 反射 / 放大 / 错包解复用 / SSDP SSRF | 伪造源地址、QUIC Bit Greasing 碰撞或局域网恶意 SSDP | 双端强制 `grease_quic_bit(false)` + RFC 9443 首字节 `[0x04..=0x0F]`；`0x0D` 过滤探测仅由已 Retry 验签的控制面 RPC 触发单次回包；Hairpin 自检携带 128-bit 随机 nonce；微探测恒 20B（<21B 无状态重置阈值）；UPnP SSDP `LOCATION` 强制校验字面量私网 IP 且匹配源 IP |
| 做种方资源耗尽（DoS / Slowloris） | 恶意下载方占满连接或慢速耗带宽 | 每对端并发流数、请求速率、空闲超时、每对端与全局上传配额硬限制 |
| 断点续传脏写 | 异常中断导致未校验数据落盘 | 先校验后 `pwrite`；仅持久化已验分组位图；完成前复核整树根与源站强摘要 |
| 解析器内存安全漏洞 | 畸形报文 / 畸形证明树 | `fluxlink-*` 全仓 `#![forbid(unsafe_code)]`；所有线协议与证明解码器配置 `cargo-fuzz` 持续模糊测试 |
| 紧急安全事件 / 违规内容传播 / 绕过治理 | 发现严重漏洞、违规内容或黑盒匿名分发 | 社区池禁止无元数据黑盒内容入池；控制面签发带 `sequence` 防回滚的 **`PolicyEnvelope`**（按 `content_id`、`ResourceKey` 规则、`peer_pk`、`app_id`、`key_id` 或全局熔断），`fluxlink-rv`、Peer Relay 与客户端 `PolicyGuard` 秒级热加载并触发 **`ERR_CONTENT_REVOKED`** 强制断流下架；全链路经 `audit_trace_id` 可查可追责（详见 [`docs/07`](07-community-governance-and-protocol-extensibility.md)） |
---

## 5. 治理可管可查边界、隐私保护与合规红线

### 5.1 “对端最小暴露”与“社区控制面可管可查”的双层定位

在面向多宿主的 FluxLink P2P 社区中，必须诚实、清晰地划分两类信息边界（完整五张台账与审计模型见 [`docs/07 §3`](07-community-governance-and-protocol-extensibility.md)）：

1. **面向陌生对端（P2P 数据面）最小暴露**：对端间始终采用端到端 TLS 1.3 RPK 加密，只交互授权后的 `content_id` 与字节区间，不向陌生对端暴露私密 URL、本地路径或账号信息（直连必然向持票对端暴露公网 IP，与 BitTorrent 相同）。
2. **面向社区控制与治理面全量可管可查**：为了实现内容可控、可观与合规追责，加入公共社区加速池的客户端（含 FluxDown 作为首个旗舰宿主）必须与社区控制面交换以下可审计信息：
   - 做种节点宣告其持有的 `content_id`、NAT 画像与宿主 `app_id`；
   - 下载节点查询多协议 `ResourceKey` 并获取带 `audit_trace_id` 的 `SignedTicket`；
   - 经 `ObservabilitySink` 回传标准 `TransferReceipt`（建连路径、交付字节、校验结果与坏块归因 `peer_pk`），并与中继审计流关联落入五大治理台账；
   - 实时订阅并强制执行社区 `PolicyEnvelope`（下架、封禁与急停）。

对 FluxDown 而言，接入 FluxLink P2P 社区作为**用户拍板的第三个遥测/数据流例外**，须满足全部约束：
- **默认关闭**，开启前 UI 显式披露加入社区后的信息流向（含社区可管可查审计元信息范围）、IP 暴露与运营商上行风险，须用户主动同意；
- 关闭即立刻停止公告、停止接受入站、清空待上报队列与内存做种索引；
- 官网与社区隐私政策新增专项章节完整披露；
- 与 `analytics_enabled` 完全解耦。

### 5.2 多协议资源准入与隐私过滤（自动拒绝入池与加速）

以下任务**无论开关是否打开，一律禁止上报目录、查询索引、签票加速或参与做种**：
- **HTTP(S)**：请求携带 `Cookie`、`Authorization`、自定义鉴权头或基本认证凭据；URL 命中典型私有/签名特征（`token=`、`sig=`、`signature=`、`X-Amz-Signature`、`OSSAccessKeyId`、`Expires=` 等）或私网/内网地址；忽略了 TLS 证书校验；
- **FTP / FTPS**：使用非匿名账号密码（非 `anonymous`）的私密 FTP 或内网 FTP 地址；
- **BT / Magnet**：**私有种子（`private=1`，PT 站）绝对硬禁止**接入社区索引与 P2P 加速（防止破坏 PT 站规则导致用户封号）；
- **通用环境与体积门控**：任务走代理或处于已识别的 TUN/VPN 全局路由（与 `cdn_crowd_enabled` 的 `unproxied_tls` 门控一致，`download_manager.rs:12150`）；小于最小体积阈值（如 <16 MiB，原协议直连即可秒下）。

### 5.3 合规与法务待核实项

- **家宽 PCDN 风险**：运营商限速/局停风险须在开启确认弹窗明确告知，且不提供任何金钱/积分激励（避免落入商业 PCDN 特征）。
- **电信业务许可（B12 CDN 牌照）**：非商业、用户自愿互助的社区 P2P 调度服务在大陆是否触及增值电信业务分类目录 B12，**未核实，上线前须法务确认**。
- **版权与违法内容责任**：依托 [`docs/07 §3`](07-community-governance-and-protocol-extensibility.md) 建立的五大可管可查台账、内容状态机、审核巡检与秒级 `PolicyEnvelope` 撤销机制，满足可审计的版权下架与违法内容处置要求（具体法务流程上线前书面确认）。
