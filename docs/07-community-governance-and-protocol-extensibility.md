# 07 · P2P 社区边界、多协议扩展与全链路可管可查设计

本章确立 FluxLink 从“单一产品内部 HTTP 加速库”升级为**面向多宿主、多下载协议的开放 P2P 加速社区基础设施**后的架构边界、协议扩展模型，以及**内容可控、可观、所有信息可管可查**的治理与审计体系。

---

## 1. 四层生态边界（解耦内核、社区与宿主）

FluxLink 不只服务 FluxDown 单一客户端，也不只加速 HTTP 协议。整个体系严格划分为四层，确保**内核零业务耦合、社区独立可演进、宿主开放可接入**：

```mermaid
flowchart TB
  subgraph L4["L4 · 多宿主生态（Hosts）"]
    H1["FluxDown（首个旗舰宿主: HTTP/FTP/BT/ED2K + DeviceLink）"]
    H2["社区轻量节点 / CLI（fluxlink-node，未来形态）"]
    H3["第三方下载器 / 分发客户端 / 私有集成 SDK"]
  end

  subgraph L2["L2 · 协议适配与内容验证层（Multi-Protocol Adapters）"]
    A1["HTTP(S) Adapter（Range + Repr-Digest/共识/抽查）"]
    A2["FTP Adapter（REST + SIZE/MDTM 共识/限并发抽查）"]
    A3["BT Adapter（rqbit 外部加速源 + 种子哈希零信任 + 禁 private=1）"]
    A4["ED2K / StrongDigest / Custom Adapter"]
  end

  subgraph L1["L1 · FluxLink 核心库（fluxlink-*，Apache-2.0，协议无关）"]
    CORE["fluxlink-proto / sock / relay / path / xfer / rv"]
    PRIM["内置可管可查原语: Audit Ticket + PolicyGuard + RevocationStore + ObservabilitySink"]
    CORE --- PRIM
  end

  subgraph L3["L3 · FluxLink 社区控制与治理面（Community Control & Governance Plane）"]
    DIR["内容资产目录 + 多协议 ResourceKey 映射 + C2SP 透明日志"]
    TRK["社区账号/节点/宿主管理 + Tracker 配对 + 审计签票"]
    GOV["审核巡检 + 合规处置/下架 + 实时撤销下发 + 全链路可观测审计库"]
  end

  L4 --> L2 --> L1
  L4 -- "标准社区控制与审计协议（HTTPS）" --> L3
  L1 -- "实时 PolicyFeed / RevocationList + Relay AuditSink" --> L3
```

### 各层硬边界

| 层级 | 归属组件 | 职责 | 明确不做什么 |
|---|---|---|---|
| **L1 核心传输与校验内核** | `fluxlink-proto` / `sock` / `relay` / `path` / `xfer` / `rv` | 协议无关的 NAT 穿透、双模传输、`bao-tree` 流式区间校验、中继转发；**提供可管、可控、可查的一等原语**（审计票据字段、`PolicyGuard` 实时拦截、`RevocationStore`、全量结构化 `ObservabilitySink`） | 不硬编码具体控制面域名；不直接解析 HTTP/FTP/BT 协议；默认构建不自带绕过宿主的公网 HTTP 上报客户端 |
| **L2 协议适配与校验层** | 宿主引擎适配层 / 可复用 `fluxlink-adapter-*` 规范 | 将 HTTP/FTP/BT/ED2K 等原协议任务解析为统一 `ResourceKey` 与字节区间任务；提供各协议专属信任锚（摘要/抽查/种子哈希）与协议隐私门禁 | 不破坏原协议自身回源与冷门兜底能力；不替代原生 BT 公网 Swarm 协议 |
| **L3 社区控制与治理面** | FluxLink Community Control Plane（早期可与 FluxCloud 共部署，按独立边界设计） | 多宿主 `app_id` 接入管理、成员与节点台账、内容元数据与多协议资源目录、Tracker 匹配与签票、内容审核/举报/下架处置、全链路可观测检索与合规审计 | 不经手直连用户数据面字节流（除受限中继外），不破坏端到端加密防篡改保障 |
| **L4 宿主客户端** | FluxDown、未来社区客户端/CLI、第三方集成方 | 协议下载执行、UI/用户显式同意、上行限速与家宽保护、挂接社区 `PolicyGuard` 与 `AuditReporter` 完成合规接入 | 不允许绕过社区治理策略私自向社区网络注入未登记内容或屏蔽撤销指令 |

> **关键原则**：**“原协议支持仍依赖客户端，P2P 加速网络全协议共享。”** FluxLink 不会凭空下载某客户端本身不支持的协议；只要客户端能下载某协议并实现 L2 适配器，就能接入同一张跨协议 FluxLink P2P 加速社区网络。

---

## 2. 多协议扩展模型与跨协议互助

### 2.1 统一资源键（`ResourceKey`）

FluxLink 内容数据面始终以 `content_id = (blake3_root_hash: [u8; 32], total_bytes: u64)` 为唯一内容主键；控制面目录通过可扩展的 `ResourceKey` 将多协议下载来源收敛至同一 `content_id`，从而天然支持**跨协议互助**（例如用户 A 通过 BT 下完某开源 ISO 并共享，用户 B 通过 HTTP 或 FTP 下载同一 ISO 时直接由 A 加速，反之亦然）：

```text
ResourceKey (版本化可扩展枚举):
  HttpUrl      { normalized_url, total_bytes, validator: EtagOrLastModified }
  FtpUrl       { normalized_url, total_bytes, mdtm: Option<i64> }
  BtFile       { infohash: BtInfoHash(V1|V2), file_index: u32, file_size: u64 }
  Ed2k         { ed2k_md4: [u8; 16], file_size: u64 }
  StrongDigest { algo: Sha256|Sha512|Blake3, digest: Vec<u8>, total_bytes: u64 }
  Custom       { namespace: String, key: String, total_bytes: u64 }
```

### 2.2 分协议接入规范、信任锚与红线

| 协议 | 调度接入模式 | `ResourceKey → content_id` 信任锚 | 协议专属安全与隐私硬红线 |
|---|---|---|---|
| **HTTP(S)** | 单文件字节流统一调度（`OriginFetcher` + `PeerProvider`） | 锚 1（`Repr-Digest`/平台摘要/`checksum`）+ 锚 2（纯回源共识 + C2SP 透明日志）+ 锚 3（HTTP `Range` 随机抽查） | 禁带 `Cookie` / `Authorization` / 临时签名参数 / 私网地址 / 走代理或跳过 TLS 校验任务 |
| **FTP / FTPS** | 与 HTTP 共享单文件字节流调度（源站实现 FTP `REST` 区间拉取） | 优先锚 1（若服务器支持校验命令或用户提供摘要）；否则锚 2（`FtpUrl + SIZE + MDTM` 纯回源共识 + 透明日志）+ 锚 3（**低并发克制版** FTP `REST` 首尾/随机抽查，规避 FTP 站点并发连接限制） | **非匿名带账密 FTP（非 `anonymous`）与内网 FTP 一律硬禁止**上报与参与 P2P |
| **BT / Magnet** | **外部加速源注入模式**（在 `rqbit` 等 BT 内核中挂载虚拟外部 Piece 源，保留原 BT 协议连公网 Swarm，**不替换 BT 线协议**） | **原生零信任强锚（等价锚 1）**：种子自带权威 SHA-1（v1）或 SHA-256（v2）Piece 哈希。控制面仅做 `BtFile → content_id` 查找加速；拉回字节先过 `bao-tree` 定位坏块归因 `peer_pk`，落盘前再过种子原哈希终验，**防投毒不依赖 URL 共识** | ① **私有种子（`private=1`，PT 站）绝对硬禁止**上报、查询与加速（防止触发 PT 作弊封号）；② v1 多文件种子**跨文件边界的首尾 Piece** 默认由原生 BT 拉取（或由相邻文件 `content_id` 拼接凑齐整 Piece 后验真），禁止脏写破坏 Piece 校验 |
| **ED2K / 强摘要源** | 外部区间源或单文件调度 | `StrongDigest`（SHA-256/512/BLAKE3）直接等价锚 1；ED2K MD4 属弱哈希，须叠加共识门槛或回源抽查，不得单独作为可执行文件唯一信任锚 | 仅限公开内容；高危可执行后缀须满足高共识或强摘要门槛 |
| **社区认证发布源** | 任意协议或纯 `content_id` 直发 | **社区认证发布者签名锚（Publisher Signature）**：经社区实名/组织认证的开源项目、镜像站或制品发布方直接签名发布 `(content_id, metadata, resource_keys)`，免冷启动共识即可入池 | 发布者密钥受透明日志与撤销名单约束，违规可整链吊销 |

---

## 3. 内容可控、可观与“所有信息可管可查”体系

为确保 P2P 社区在长期开放运营中**内容可控、流向可观、违规可追责、所有信息可管可查**，系统确立以下架构原则：

> **核心边界（加密与可管可查兼容原则）**：
> - **数据面**保持端到端 TLS 1.3 RPK 加密与 `bao-tree` 流式校验，防止运营商劫持、中间人投毒或恶意中继篡改文件内容；
> - **控制面、目录面、中继面与审计面**对所有业务与网络元信息实行**全量结构化登记、关联追踪、实时可查与强制策略执行**——不存在脱离治理面的“匿名黑盒公共转发”。

### 3.1 五大可管可查资产台账（Governance & Observability Data Model）

社区治理面必须持久维护以下五张可查询、可检索、可导出的核心台账（均通过唯一键互相关联）：

| # | 台账 | 主键与核心字段 | 可查能力 |
|---|---|---|---|
| **1** | **内容资产台账** (`content_registry`) | `content_id (blake3_root, total_bytes)`、规范文件名、MIME/内容分类、文件头特征指纹、多算法强摘要集合（SHA-256/SHA-512/MD5/infohash/ED2K）、关联协议集合、来源类型（纯回源共识/认证发布者）、风险等级、审核状态（`Pending / Active / Restricted / Blocked / Takedown`）、创建时间、活跃做种数、累计加速流量 | 按 `content_id`、任一强摘要、文件名/分类、协议、风险等级、合规状态、热度排行精确或组合检索 |
| **2** | **多协议资源映射台账** (`resource_mappings`) | `mapping_id`、`ResourceKey`（规范化 URL / FTP / `BtFile` / `Ed2k` / `Custom`）、目标 `content_id`、信任锚等级、上报宿主 `app_id` 分布、独立贡献样本数、透明日志树叶序号、状态（`Active / Frozen / Blocked`） | 查任意 URL/域名/`infohash` 映射到的内容及全部历史版本；支持单条映射精准冻结而不误伤合法镜像 |
| **3** | **宿主应用与节点台账** (`app_registry` & `peer_registry`) | 宿主：`app_id`、名称/版本、签发公钥/准入配额、策略状态；节点：`peer_id (sha256(peer_pk))`、绑定社区成员/账号 ID、所属 `app_id`、最近 NAT 画像、运营商/省域桶、在线状态、当前宣告持有的 `content_id` 列表、累计上传/下载量、信誉分、坏块投毒计数、举报与封禁状态 | 查任意节点当前做种清单、历史活跃、所属账号/宿主、信誉与违规记录；按 `content_id` 反查全网全部做种者分布 |
| **4** | **会话、票据与传输事件台账** (`ticket_audit` & `transfer_audit`) | 以 `audit_trace_id` + `ticket_id` 串联三方日志：① **控制面签票记录**（谁 `initiator_pk` 在何时、通过哪个 `app_id`、凭哪条 `mapping_id`/`ResourceKey`、向谁 `responder_pk` 请求了哪份 `content_id`、分配的 `relay_target` 与 `policy_epoch`）；② **中继面日志**（`fluxlink-rv`/Peer Relay 的建连结果、耗用中继字节、NAT 组合、MAC 拒绝/配额耗尽）；③ **客户端回执**（穿透胜出阶梯与耗时、传输模式 `QuicDirect/TcpFallback/Relay`、实际交付字节、平均速率、校验结果、坏块归因 `peer_pk`、`ERR_LOCAL_DATA_CHANGED` / `ERR_CONTENT_REVOKED`） | 还原任意一次加速会话的完整端到端时间线；实时可观测全网直连率、各 NAT/运营商命中率、加速比、故障与投毒热力图 |
| **5** | **治理、审核与处置台账** (`governance_audit`) | 工单 ID、触发源（自动策略/巡检/用户举报/版权或法规下架）、处置目标（`content_id` / `ResourceKey` / URL 域名 / `infohash` / `peer_pk` / 账号 / `app_id` / 地域）、操作人、生效原因、生成的 `PolicyFeed` / 撤销信封 `sequence`、全网 RV 与活跃节点送达确认状态 | 完整留痕、不可篡改审计追踪，满足版权下架与合规举证要求 |

### 3.2 内容“可控”的三道技术强制闭环（不可绕过）

1. **非黑盒准入（No Uncatalogued Content in Community Pool）**：
   - 公共社区池拒绝只报孤立哈希、无来源元数据与无校验锚的“黑盒内容”；
   - 新内容入池按风险等级走策略流：高危后缀（可执行文件/安装包）、未知来源或命中敏感规则的内容默认进入 `Pending` / `Restricted` 状态，需满足锚 1 强摘要、高共识门槛或社区审核放行后才允许签票加速。
2. **签票即治理（Mandatory Control-Plane Authorization）**：
   - 社区模式下所有 P2P 建连（含中继与直拨隔离槽）默认**无票拒连**；
   - 票据新增 **`app_id`**、**`policy_epoch`** 与 **`audit_trace_id`** 字段，签票前控制面实时检查 5 项状态：`content_status == Active`、`mapping_status == Active`、`initiator/responder` 均未封禁、`app_id` 合法、地域/合规策略放行；任一项不满足即拒签并落审计日志。
3. **秒级全网熔断与在途断流（Real-Time Policy & Revocation Enforcement）**：
   - 治理面将封禁/下架/急停指令打包为带单调递增 `sequence` 与 Ed25519 签名的 **`PolicyEnvelope`**（覆盖按 `content_id`、按 `ResourceKey` 规则、按 `peer_pk`、按 `app_id`、按 `key_id` 及全局熔断）；
   - `fluxlink-rv`、Peer Relay 与客户端内置的 **`PolicyGuard` / `RevocationStore`** 热加载该信封：
     - **中继层**：立即注销受影响 `session_id` / `ticket_id` 并拒收后续 `SessionAttach`；
     - **做种端**：立即从内存/本地做种索引摘除被撤销 `content_id`，并以专用应用错误码 **`ERR_CONTENT_REVOKED`**（或 `ERR_POLICY_DENIED`）中止所有进行中的流；
     - **下载端**：收到撤销或 `ERR_CONTENT_REVOKED` 后立即停止该 `content_id` 的 P2P 拉取，安全退回原协议源站下载（不误伤正常用户原协议下载，同时彻底停止社区分发）。

### 3.3 FluxLink 核心库提供的标准可管可查原语（保持内核纯净）

为了做到“**FluxLink 核心库支持所有信息的可管可查能力**，同时又不把核心库写死成某个固定云端私有 SDK”，`fluxlink-*` 核心层内置以下四组一等 trait / 结构，由接入社区的宿主直接挂接标准实现：

1. **审计增强型通用票据（`fluxlink-proto::TicketPayload`）**：
   - 原生携带 `ticket_id`、`app_id`、`app_scope`、`policy_epoch`、`audit_trace_id`、`initiator_pk`、`responder_pk`、`relay_target`、`app_claims`（P2SP 场景内含 `content_id` 与可选 `mapping_ref`）。
2. **强制策略守卫与热撤销接口（`fluxlink-path::PolicyGuard` & `fluxlink-relay::RevocationStore`）**：
   - 建连前、直拨隔离槽验票时、流开启前、以及在途传输中（收到新 `PolicyEnvelope` 推送时）均同步触发策略评估，支持原子撤流与下架回调。
3. **全生命周期结构化可观测事件流（`fluxlink-proto::ObservabilityEvent` + `ObservabilitySink` trait）**：
   - 核心库在每个关键状态迁移点（NAT 画像变更、候选收集、打洞阶梯尝试与胜出、Path 升级/QoS 逃逸/降级、会话建立/关闭、每流交付字节、校验失败归因 `peer_pk`、`ERR_LOCAL_DATA_CHANGED`、`ERR_CONTENT_REVOKED`、`PolicyGuard` 拒绝原因）发射强类型、带 `audit_trace_id`/`ticket_id` 关联键的结构化事件；
   - `fluxlink-rv` 原生内置结构化 JSON / OpenTelemetry / 审计日志 Sink；
   - 客户端宿主经 `ObservabilitySink` 接收事件：接入公共社区的宿主按社区协议上报回执与可观测指标，私有部署宿主可接入自有 SIEM/监控系统，FluxDown 则经 `agent/egress.rs` 统一出口合批上报，零冲突满足其静态网络与空闲静默不变式。
4. **标准社区控制协议 Schema（`fluxlink-proto::control`，零 I/O 纯类型定义）**：
   - 将 `ResourceKey`、`ContentMetadata`、`PolicyEnvelope`、`TransferReceipt`、`RevocationEntry`、`AuditEvent` 定义为 `fluxlink-proto` 的版本化纯数据类型（零网络依赖），确保 FluxDown、未来社区客户端、第三方集成方与社区治理后端 100% 共享同一套契约，无需各自重复造轮子。

---

## 4. 开放社区与多宿主接入契约

任何客户端（包括 FluxDown、未来官方社区节点 `fluxlink-node` 及第三方软件）接入 FluxLink 公共社区网络，必须满足以下硬准入契约：

1. **宿主登记（`app_id`）**：向社区平台注册获得 `app_id`、客户端公钥/证书及配额等级，禁止伪造或冒用他方 `app_id`。
2. **强制治理同步**：启动与在线期间必须挂载社区 `PolicyGuard`，按周期或长连接同步并验签 `PolicyEnvelope`（含 `sequence` 防回滚）；离线超过最大策略宽限期（如 24 小时未刷新有效 `policy_epoch`）时自动暂停参与社区做种，防止失联节点持续分发已下架内容。
3. **遵守协议与隐私准入红线**：严禁上报带登录态/私密签名的 HTTP/FTP 链接、内网地址及 `private=1` 的私有 BT 种子；面向普通家宽用户默认开启上行克制（显式同意开关默认关、默认限速与日配额）。
4. **标准审计回执**：按社区控制协议回传带 `audit_trace_id` 的会话/传输回执与坏块归因证据，支撑全链路可观测与恶意节点自动处置。
5. **合规披露与用户知情**：宿主 UI 须向用户明确披露加入 FluxLink P2P 社区后的共享行为、公网 IP 暴露、可管可查审计元信息范围及运营商上行风险。
