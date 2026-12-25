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
>
> **核心库负责打洞和提供经过认证、加密的通道，上面传什么由宿主决定。** 同一账号的设备之间可以用 `DEVICE_LINK` 会话传送任何数据。本章的内容登记和回执只适用于受审计的特例，即内容会话与代取会话，见 [10 第 3.2 节](10-protocol-specification.md)。

---

## 2. 多协议扩展模型与跨协议互助

### 2.1 统一资源键（`ResourceKey`）

FluxLink 的内容会话始终以 `content_id = (blake3_root_hash: [u8; 32], total_bytes: u64)` 为唯一内容主键（代取会话没有 `content_id`，用资源哈希识别文件，见 [11 第 3.13 节](11-host-integration.md)）；控制面目录通过可扩展的 `ResourceKey` 将多协议下载来源收敛至同一 `content_id`，从而天然支持**跨协议互助**（例如用户 A 通过 BT 下完某开源 ISO 并共享，用户 B 通过 HTTP 或 FTP 下载同一 ISO 时直接由 A 加速，反之亦然）：

```text
ResourceKey (版本化可扩展枚举):
  HttpUrl      { normalized_url, total_bytes, validator: EtagOrLastModified }
  FtpUrl       { normalized_url, total_bytes, mdtm: Option<i64> }
  BtFile       { infohash: BtInfoHash(V1|V2), file_index: u32, file_size: u64 }
  Ed2k         { ed2k_md4: [u8; 16], file_size: u64 }
  StrongDigest { algo: Sha256|Sha512|Blake3, digest: Vec<u8>, total_bytes: u64 }
  Custom       { namespace: String, key: String, total_bytes: u64 }
```

### 2.2 分协议准入

以 [04 §2、§5](04-security-integrity-and-privacy.md) 的信任等级和隐私门禁为准。资格检查先于目录查询、签票、下载和公告。跨协议共享字节时，原任务的限制始终有效。自己的设备之间代取的例外见 [04 §5.2](04-security-integrity-and-privacy.md)。

|来源|宿主必须验证的条件|
|---|---|
|HTTP、FTP|完整重定向链和连接地址均公开、无凭据或临时秘密，版本与内容表示稳定。独立强锚才算已验证，社区佐证只允许互助|
|BT|读取并验证元数据后才能判定为公共种子。未知或 `private=1` 一律拒绝。按文件注入外部源，跨文件 Piece 由原协议处理或收齐相邻数据再验。v1 片哈希只适用原协议|
|ED2K、Custom|独立认证的强摘要与长度。MD4 仅供检索|
|认证发布者|核实签名权限、绑定的资源、版本与内容，并检查撤销。禁止仅凭目录给出的摘要认定可信|

目录对内部 `ResourceKey` 分配不可复用的非零 128 位 `mapping_id`。同一内容的不同来源独立编号，变更版本重新分配。公开日志只保存加随机盐的承诺及必要的版本信息，证明材料由有权的查询方获取。禁止把公开日志作为私密 URL 的存储位置。

---

## 3. 授权、撤销与审计

### 3.1 五类台账及证据边界

|台账|可信记录与限制|
|---|---|
|`content_registry`|内容标识、大小、风险分类、证据等级、发布者、审核状态与来源。既无独立证据也无社区佐证的候选不能签票|
|`resource_mappings`|内部来源、版本、映射 ID、状态、历史、承诺与证明。来源规则由目录解析为受影响的映射 ID|
|`app_registry`、`peer_registry`|凭证、所属成员、应用配额与状态。节点声明的持有内容、NAT 和上报流量单独标记为自报|
|`ticket_audit`、`transfer_audit`|按票据与追踪 ID 关联已签授权、实例计量及端点签名回执，分别记录缺失、单报、一致和争议|
|`governance_audit`|操作主体、工单、依据、范围、策略序号、应送达数、确认数和未确认对象|

签票证明授权事实。官方中继可验证自身计量，成员中继和端点报送的数字各自注明来源。每次内容传输或代取，每端一份最终 `SignedReceipt`（代取的回执没有内容标识，`DEVICE_LINK` 会话没有回执），写明建立会话时使用的票据，按 `(ticket_id, local_peer)` 幂等接收，冲突版本保留供复核。回执绑定双方身份、内容、票据、应用和追踪 ID，并分别记录本端已验证接收字节与已发送字节。任一方的已验证接收不超过对方已发送即视为一致，对冲落败或中途丢弃的响应不构成争议；贡献只按接收方已验证字节计入。双方一致也无法证明密文内容。客户端拒报、回执丢失或禁用后清空队列须记录为缺失。隔离本任务的失败来源，单方报告不得自动触发全局封禁。治理面无法强制不受信任客户端执行本地策略或阻止社区外连接。

### 按类型审核与签票

`fluxlink_proto::governance::Directory` 是宿主可嵌入的纯签发引擎，不读数据库或接收未审核的用户报告。`Classification::inspect` 从可信回源样本识别有限的文件特征并计算内容主键，不以文件名判型。未知格式、冲突证据和未检查的容器默认不入池。图片内含 ZIP、RAR、7z、CAB、TAR、ISO/UDF、DMG 或 PDF 特征时不判为图片，FLAC 内含 PDF 特征、可执行文件或脚本的前 1 KiB 内含 PDF 特征时同样不予分类，均转人工审核；其他内嵌格式不保证识别。复杂格式由受信审核方独立检查，`Classification::reviewed` 录入实际内容及所有内嵌类别，不能直接采用对端声明。`Review::validate` 只接受公开、已同意、依据为 `Verified` 或 `CommunityAttested` 的活跃映射，通过后返回不可伪造的 `Enrollment`，由 `Participant` 携带。`Directory` 只保存在途授权，不保存映射目录：可用映射数量不限，发布开销也与其无关，新增镜像无需等待下一次发布。

宿主保存完整 `Rules`，每次 `publish` 传入全量而非差量。`admit`、`select` 和 `issue` 分别控制参与资格、匹配与签票，均直接按当前已发布的类型、大小和来源规则判断。发布时只为被规则禁止的在途授权展开目标：类型和大小规则展开为内容撤销，来源规则展开为映射撤销。账号、地域、域名等业务限制由宿主解析为相应目标。停用中继不会吊销纯直连授权。解禁只允许新票，不恢复仍处于有效期内的旧授权。一份策略最多 16,384 个目标；已被内容、映射、节点等规则覆盖的在途票不另占目标。停用中继固定只占一个目标，与在途票数量无关，未允许中继的策略始终占用它。类型、大小和来源规则按在途授权涉及的不同内容或映射各占一个目标。解禁则须逐票列出仍未过期的已吊销票。超限时发布返回 `Capacity`，端点沿用上一份策略直到其租约到期；把最低策略代次提高到已发布的最后序号之上，在途授权便不再占用目标，代价是更早签发的票全部失效；`Rules.revoked` 本身仍全部计入。宿主须持久化签发记录和序号。

映射目录由宿主负责。宿主须从变更后的首次发布起，在每次发布的 `Rules.revoked` 中列出：被冻结、停用或封禁的映射，被下架或封禁的内容，以及现行类型被本次规则禁止的重审内容。禁止规则可能晚于重审出现，因此所有重审过的内容都须持续跟踪。

确认变更前的读取结果不会再进入 `issue` 后，满足以下任一条件的策略可以不再列出这些目标：

- `issued_at` 不早于依据变更前读取结果签发的所有票的 `expires_at`；
- `min_policy_epoch` 高于此前已发布的最后序号，使这些票全部失效。待列目标超出一份策略的上限时用此方式恢复。

仅提高最低策略代次不够：它既不减少 `Rules.revoked` 中的目标，也不能阻止之后依据过时读取结果签票。

在途授权保留签发时的类型。内容由被禁止的类型更正为允许的类型后，可能仍被拒绝，直到更正前签发的票过期或低于最低策略代次。

签发端时钟超前后又回拨时，若策略的 `issued_at` 早于某张已清理票的到期时间，发布返回 `SnapshotRequired`。宿主应把最低策略代次提高到已发布的最后序号之上，或等时钟越过该时间。正常时钟下不会触发。

新进程不知道旧进程签发的票，其首份全量策略会替换端点已有的全部目标。在旧票过期前，宿主须自行列出其中被规则禁止或曾被吊销的票所对应的目标，包括已解禁的；否则应把最低策略代次提高到旧进程最后序号之上，使旧票全部失效。

库不限制单个身份的在途票数，宿主签票时须按（发起方，响应方）限制，并限制单个身份的签票速率。每个节点的打洞台账最多记录 1,024 张票，超量签票会让少数身份占满它。

将已签字节分发到会合、两端和获准中继。`CommunityGuard` 使用独立钉扎的授权与治理公钥，拒绝高于本地已同步序号的新票；每个任务通过 `watch` 登记独立的 `CommunityWatch`，避免两次轮询之间的撤销和解禁被遗漏。不同映射的任务不能复用一个监视器。

### 3.2 策略同步和在途处理

1. 仅对 `Active` 内容和映射、有效身份和获准地域签票。审批不能替代独立终验。签发端登记每次中继激活的唯一代次和可信策略水位。原生 RV 的代次只取自已核对的 `activate` 返回值。数据许可、业务租约、重启行为见 [04 §3.3](04-security-integrity-and-privacy.md)。
2. 启动时拒绝服务，取得至少达到可信水位的签名全量快照后才能参与。`PolicyRevision` 包含 `sequence`、`base_sequence`、`min_policy_epoch`、`issued_at` 与 `expires_at`。全量以空基序号标识并替换旧集合。增量要求基序号等于当前序号且新序号严格加一。缺口须暂停并拉取覆盖缺失变更的全量快照。禁止降低策略下限。持久化最高水位或每次冷启动重新向可信控制面取得水位。更换密钥时通过独立信任根更新验签表。
3. 策略有效期最长 60 秒，使用可信时间，失效后拒绝挂接并中止转发和业务读写。缓存命中、HTTP 304、网络心跳均不得延长签名期限。系统时钟回拨不超过 5 秒时，`CommunityGuard` 按已记录的最晚时间判断，不中断会话，也不恢复已过期的策略；超过 5 秒则拒绝，直到时钟回到容差内或收到有效的新快照。宿主定时清理空闲会话。控制面健康时分别报告签发到接收、验证到断流的 P50/P95/P99，在线 P99 目标 5 秒。分区时按本地截止时间停止并报告未确认。
4. 规则覆盖全局、票据、签发密钥、应用、双方节点、内容和映射。映射冻结仅停止该映射的访问。内容下架停止所有关联映射和做种。控制面停止签票，中继同步逐出，宿主在每次提交和发布前检查策略。远端重置码只能中断该来源，独立核实签名策略后再采取全局处置。原协议可按原权限重新下载。

### 3.3 FluxLink 核心库提供的标准可管可查原语（保持内核纯净）

为了做到“**FluxLink 核心库支持所有信息的可管可查能力**，同时又不把核心库写死成某个固定云端私有 SDK”，`fluxlink-*` 核心层内置以下四组一等 trait / 结构，由接入社区的宿主直接挂接标准实现：

1. **审计增强型通用票据（`fluxlink-proto::TicketPayload`）**：
   - v2 票据独立签入 `relay_instance` 和 `binding`。P2SP 绑定内容及映射，`Direct` 不占中继账本。P2SP 票据的 `app_claims` 为空，或写明响应方所属的另一个关联应用；标准 `CommunityGuard` 拒绝其他形式，见 [10 §5.3](10-protocol-specification.md)。其他范围的声明由宿主解释。
2. **强制策略守卫与热撤销接口（`fluxlink-path::PolicyGuard` & `fluxlink-relay::RevocationStore`）**：
   - 建连前、直拨隔离槽验票时、流开启前、以及在途传输中（收到新 `PolicyEnvelope` 推送时）均同步触发策略评估，支持原子撤流与下架回调。
3. **全生命周期结构化可观测事件流（`fluxlink-proto::ObservabilityEvent` + `ObservabilitySink` trait）**：
   - 核心库发射强类型、带 `audit_trace_id`/`ticket_id` 关联键的结构化事件：打洞尝试与胜出、会话建立与关闭（含路径类型和关闭原因，并区分由对端还是中继关闭）、策略或授权拒绝（含错误码，如 `ERR_CONTENT_REVOKED`）、校验失败归因 `peer_pk`、经 `Exchange` 共享的本地文件变化（`LocalDataChanged`，每个 `Exchange` 只报告一次）、传输完成与 `TransferReceipt`；
   - 连接层事件由宿主经 `SessionGuards::events` 注入接收端。P2SP 会话必须注入，否则两端都拒绝票据；其他范围可以不注入，此时不产生事件。签发者签名未经验证的票据不产生事件，对端也只会收到 `ERR_POLICY_DENIED`。同一票据因同一错误码反复被拒时只报告一次；
   - 会话在直连与中继之间切换时发出 `SessionPathChanged`。业务流句柄释放时发出 `StreamClosed`，含已交给 QUIC 发送的字节和已交付本地应用的字节；前者不证明对端已读取；
   - 候选收集、NAT 画像和更换 socket（`NativeEndpoint::rebind`，可用于 QoS 逃逸）由宿主直接调用并取得结果，不另发事件；
   - `fluxlink-rv` 通过 `AuditSink` 报告中继会话和计量；命令行服务输出键值格式的标准错误日志。JSON / OpenTelemetry 由嵌入方提供适配器；
   - 客户端宿主经 `ObservabilitySink` 接收事件：接入公共社区的宿主按社区协议上报回执与可观测指标，私有部署宿主可接入自有 SIEM/监控系统，FluxDown 则经 `agent/egress.rs` 统一出口合批上报，零冲突满足其静态网络与空闲静默不变式。
4. **标准社区控制协议 Schema（`fluxlink-proto::control`，零 I/O 纯类型定义）**：
   - 将 `ResourceKey`、`ContentMetadata`、`PolicyEnvelope`、`TransferReceipt`、`RevocationEntry` 定义为 `fluxlink-proto` 的版本化纯数据类型（零网络依赖），确保 FluxDown、未来社区客户端、第三方集成方与社区治理后端 100% 共享同一套契约，无需各自重复造轮子。

---

## 4. 开放社区与多宿主接入契约

任何软件（包括 FluxDown、`fluxlink-node` 和第三方软件）加入公共社区之前，都必须满足 [11 · 宿主接入规范](11-host-integration.md)。它规定接入步骤、带编号的要求、控制面接口、验收清单和违规后果，并写明每条要求由谁强制。编号、消息格式、版本规则与变更流程见 [10 · 协议规范](10-protocol-specification.md)。
