# 05 · FluxDown（首个旗舰宿主）与 FluxCloud（社区控制面早期载体）集成方案

本章基于对 `FluxDown` 与 `FluxCloud` 两仓源码的实地勘察（每条坐标均已核实），明确 **FluxDown 作为 FluxLink 开放社区首个旗舰宿主（`app_id = 1`）** 的多协议接入点、高风险边界与依赖变化，以及 **FluxCloud 作为 FluxLink 社区控制与治理面早期共部署载体** 的接口规范（严格按 [`docs/07`](07-community-governance-and-protocol-extensibility.md) 独立社区协议边界实现，支持未来平滑拆分为独立社区平台以服务更多第三方宿主）。

---

## 1. 现有代码基线（已核实坐标）

### 1.1 FluxDown 引擎与客户端

| 子系统 | 现状事实 | 精确坐标 |
|---|---|---|
| **HTTP 多源池** | 无通用 source trait；worker 经 `nodes.lease_for(LeaseRequest)` 租用 `NodeLease { client, ip, route: RoutePath, link }`，随后用 `lease.client()` 与 `build_request` 发 HTTP Range 请求。`RoutePath` 只有 `Direct / Proxy / Link(u32)` 三种 | `native/engine/src/cdn/node_pool.rs:209,257,627`、`segment_coordinator.rs:5227,5259,5853`、`auto_proxy.rs:150` |
| **来源字节统计** | `SourceBytes { cdn, proxy, nic }` 仅记录三类增量，源站字节由 `downloaded_bytes - (cdn+proxy+nic)` 推导；落库列 `src_cdn_bytes / src_proxy_bytes / src_nic_bytes`（`BIGINT`），按 `segments_epoch` 守卫更新；DTO 为 `TaskSourceBytesDto` | `model.rs:246`、`db.rs:1897,2267`、`native/protocol/src/task_activity.rs:24`、`native/engine-protocol/src/lib.rs:103` |
| **内容校验与验证器** | HTTP 下载期间**无流式分片哈希**；仅有完成后的 `file_hash`（`Md5/Sha1/Sha256/Sha512`）与用户传入的 `tasks.checksum`（落盘改名前核对）；源站验证器存 `orig_etag` / `orig_last_modified` / `total_bytes` / `range_verified` | `file_hash.rs:11`、`downloader.rs:4376,4430,5029,5610`、`db.rs:191,198-210` |
| **端口映射** | 已有 `librqbit_upnp::PortMapper`，但**经源码核实其写死 `<NewProtocol>TCP</NewProtocol>`、不含 NAT-PMP/PCP 且强依赖 `reqwest`**，**不可复用于 `fluxlink-path` UDP 穿透** | `bt_downloader.rs:1031`、`ed2k/upnp.rs:55`、`Cargo.toml:62` |
| **BT 打洞** | 锁定的 `zerx-lab/rqbit` 分支支持 uTP、DHT、PEX、BEP 19 webseed，**无 BEP 55 `ut_holepunch`**（仅设计文档列为计划） | `bt_downloader.rs:979-1078`、`docs/bt-rqbit-parity-design.md:114` |
| **设备直连 `native/link`** | 纯 HTTP(S)/TCP + mDNS（`_fluxdown._tcp.local.`），Ed25519 身份（`sha256(pub)`）+ X25519 + 6 位 SAS + ChaCha20-Poly1305；明确声明"不做 NAT 穿透"；L2 跨网打洞/中继仍在设计阶段 | `native/link/src/{lib,transport,identity,crypto,discovery}.rs`、`.omp/knowledge/ops.md:154` |
| **云端协同先例** | ① CDN 加速网络：引擎免登录直查 `/api/v1/cdn/hints`，agent 登录后批量上报 `/api/v1/cdn/report`；② 防吸血：agent 经 `signed_envelope.rs`（Ed25519 `verify_strict` + `sequence` 防回滚）验签后经 RPC 下发 daemon | `native/engine/src/cdn/{hints,telemetry}.rs`、`native/agent/src/cdn_worker.rs`、`native/agent/src/signed_envelope.rs:4`、`native/agent/src/bt_guard/` |
| **`Cargo.lock` 依赖** | 已有 `socket2 0.6.5`、`rustls 0.23.46`、`ed25519-dalek 3.0.0`、`x25519-dalek 3.0.0`、`chacha20poly1305`；`blake3 1.8.7` 仅 agent 可选依赖；原有 `if-addrs 0.15.0`/`network-interface 2.0.5` 不暴露 RFC 8981 IPv6 `deprecated` 标志。需新审批引入：`noq >= 1.7.0`、`bao-tree 0.17+`、`igd-next 0.18+(aio_tokio, ipv6)`、`crab_nat 0.8+`、`netdev 0.48+`、`tlog_tiles`/`tlog_checkpoint`/`tlog_cosignature`（agent Phase 3）、RFC 7050 系统 DNS 解析封装，以及仅非 P2SP 场景按需启用的 `ws-relay` | `Cargo.lock:1198,6519,8089,9996,10763,11553`、`native/agent/Cargo.toml:19` |

### 1.2 FluxCloud 后端

| 子系统 | 现状事实 | 精确坐标 |
|---|---|---|
| **技术栈与部署** | Rust edition 2024 + axum + SeaORM（生产 Postgres，默认 SQLite）；**北京单机 ECS `123.57.37.142`**，单进程（1Panel supervisor），**无 Redis**；1Panel OpenResty 反代至 `127.0.0.1:8720`，前端过阿里云 ESA | `FluxCloud/README.md:3-9,1117`、`FluxDown/.omp/knowledge/ops.md:77,81` |
| **域名与 DNS-only** | `cloud.fluxdown.com` 过 ESA 代理；`*` 与 `relay-ja` 为仅 DNS A 记录直指 ECS（`relay-ja` 用途未见文档） | `FluxDown/.omp/knowledge/ops.md:77` |
| **实时通道** | `/api/v1/tasks/ws`（优先）、`/tasks/events`、`/sync/events`；**按 `user_id` 扇出**的进程内 `broadcast`，不支持跨用户、不支持多实例 | `FluxCloud/server/crates/server/src/{remote_tasks,sync}.rs`、`routes/client_remote_tasks.rs:1007` |
| **UDP 能力** | **零 UDP 监听**，无 STUN/TURN/QUIC，无外网 IP 回显端点 | `FluxCloud/server/crates/server/src/main.rs:286` |
| **可复用模块** | ① `cdn.rs` GeoIP 地域分桶与 k-匿名策略；② `bt_guard/{evidence,consensus,document,publish}.rs` 多账号跨网段共识 + Ed25519 环境变量签名（`Signer::sign_envelope`）；③ `entitlement.rs` `define_entitlements!` 宏声明套餐能力；④ `offline/node_auth.rs` 节点 Ed25519 签名鉴权 | `FluxCloud/server/crates/server/src/{cdn,entitlement}.rs`、`bt_guard/`、`offline/node_auth.rs` |
| **设备身份** | 持久 UUID `deviceId` 绑定在登录用户下（JWT HS256 含 `dev` claim），**无匿名设备密钥**；匿名端点仅限只读配置/名单与认证 | `FluxCloud/server/crates/server/src/{auth,extract}.rs`、`entity/src/devices.rs` |

---

## 2. FluxDown 侧接入设计

### 2.1 分层归属（严格遵守 daemon / agent 边界）

- **`fluxdown_engine`（经新 Cargo feature `p2p` 门控，默认关闭）**：
  - 仅依赖 `fluxlink-proto`、`fluxlink-xfer` 与轻量 `PeerProvider` trait 抽象（**不在 engine 内实例化 `Endpoint` / `MagicSock`**，避免与 daemon 双实例冲突）；
  - 扩展多协议调度接入：
    - **单文件字节流协议（HTTP / FTP）**：将 `NodePool` / `segment_coordinator` 中面向源站的拉取逐步抽象为通用源拉取接口（HTTP `Range` 与后续 FTP `REST` 共用），`NodeLease` 新增对等端源分支（与 `ClientRoute` 平行，不强行伪装成 `reqwest::Client`），通过 `PeerProvider` 租用由 daemon 维护的 `PeerConn`；
    - **BT 协议（`zerx-lab/rqbit`，后续协议扩展阶段）**：不替换原生 BT 线协议，而在 `rqbit` 中预留**外部加速源（External Piece Source / 虚拟 WebSeed）插槽**，按公共非私有种子（`private == false`）的 `BtFile → content_id` 经 `PeerProvider` 拉取字节喂入 `rqbit`，由种子自带 SHA-1/SHA-256 哈希做终验；**`private == true`（PT 私有种子）在协议适配层硬禁止接入**；
    - `segment_coordinator` worker 依源类型分支：原协议源走 `OriginFetcher`/`lease.client()`，Peer 走 `fluxlink-xfer` 流式校验拉取，校验通过后再落盘并计入 `src_p2p_bytes`（收到 `ERR_LOCAL_DATA_CHANGED` 仅重调度区间不误拉黑；收到 `ERR_CONTENT_REVOKED` 立即中止该 `content_id` 的全部 P2P 拉取并安全退回原协议源站）；
  - 新增 DB 列：`tasks.src_p2p_bytes BIGINT NOT NULL DEFAULT 0`（同步 `SQLITE_SCHEMA`、`POSTGRES_SCHEMA` 与 `add_column_if_missing`）；新增本地做种索引表 `p2p_seed_items(task_id, content_id, resource_key_json, total_bytes, outboard_path, enabled, uploaded_bytes, ...)`；
  - 新增 `SourceBytes.p2p` 与 `TaskSourceBytesDto.p2p_bytes`（同步 `mirror-wire-protocol` 与 `mirror-downloads`）。
  - **高风险路径提示**：`segment_coordinator.rs`、`downloader.rs`、`download_manager.rs`、`db.rs`、`native/daemon/**`、`native/protocol/**` 均为 FluxDown 高风险路径，必须由主会话亲自实现，不委派普通子代理。
- **`fluxdown_daemon`（`Endpoint` / `MagicSock` 单例所有者）**：
  - 依赖 `fluxlink-path`（**编译期关闭 `ws-relay` feature**，确保 daemon 内零公网 HTTP/WebSocket 客户端代码），持有全局单例 `MagicSock` / `noq::Endpoint`、做种调度器、`PolicyGuard` 热撤销执行器与 `PeerProvider` 实现并注入 `fluxdown_engine`；
  - 向 `fluxlink-path` 注入 FluxDown 专属宿主策略：`NetworkPolicy`（跳过已识别 TUN/VPN/代理接口）、`SessionAuthorizer` + `PolicyGuard`（验签并校验 `app_id`、`policy_epoch`、`app_scope == P2SP`、`content_id` claims 与实时撤销状态）、`ObservabilitySink`（将带 `audit_trace_id` 的连接/传输/校验归因事件缓存并经 RPC 交由 agent 上报社区治理面）、`SessionPolicy::Ephemeral`（P2SP 直连后立刻关闭 Path 0 中继）；
  - 暴露 RPC 方法给 agent：`daemon.p2p.config.apply`、`daemon.p2p.policy.apply`（注入带 `sequence` 的 `PolicyEnvelope` 触发热撤流与做种下架）、`daemon.p2p.tickets.feed`、`daemon.p2p.index.peek/ack`、`daemon.p2p.audit.drain`（拉取结构化 `TransferReceipt`/坏块归因事件）、`daemon.p2p.status`（不把云账号状态放进 daemon）。
- **`fluxdown_agent`**：
  - 唯一持有账号登录态与设备身份的进程，作为 FluxDown 宿主对接 FluxLink 社区控制与治理面的唯一出口；
  - 负责：向社区控制面查询多协议 `ResourceKey` 索引/候选与申请审计能力票据、上报纯回源完成后的内容元数据与 `ResourceKey` 映射、拉取并经 `signed_envelope.rs` + `tlog_*` 验签透明日志 Checkpoint 与 `PolicyEnvelope`（实时撤销/策略名单）并下推 daemon、定期拉取 daemon `ObservabilitySink` 产出的 `TransferReceipt` 与校验归因事件经统一出口上报治理面；
  - **统一出口**：agent 全部公网 HTTPS 请求走 `native/agent/src/egress.rs`；P2SP daemon 默认构建不含任何公网 HTTP/WebSocket 客户端。
  - **未来复用（Phase 6）**：`native/agent/src/link.rs` 的 L2 跨网设备直连复用同一套 `fluxlink-path`，切为 `SessionPolicy::Persistent`（Path 0 转 `PathStatus::Backup` 热备 + 在线续期票据）并按需开启 `pq-hybrid` 混合后量子密钥交换；企业代理环境下由 agent 经 `egress.rs` 注入 `RelayTransport` 提供合规的 HTTPS WebSocket 443 隧道。

### 2.2 平台与编译期门控

| 平台 / 构建 | `p2p` feature | 做种能力 | 备注 |
|---|---|---|---|
| Desktop（macOS 非商店 / Windows / Linux） | 开启 | 可由用户显式开启 | GPUI 设置页 + 来源构成展示同步更新 |
| Headless / NAS（`fluxdown-agent --server` + Web SPA） | 开启 | 可由用户显式开启 | Web 设置归属对齐 GPUI（`rule://dual-client-parity`）；严格零空闲磁盘写 |
| Android（原生） | 可选（v1 建议仅评估） | **v1 禁止做种** | 蜂窝流量、后台保活与耗电限制 |
| iOS 商店版（`--no-default-features`） | **编译期彻底剔除** | **彻底剔除** | 遵循 App Review 5.6 红线：本机与远端主机界面一律不含 P2P 入口与文案（Swift `FULL_FLAVOR` 门控） |
| CLI `--local` | 默认关闭 | 关闭 | 保持轻量 |

### 2.3 FluxDown 硬不变式核对

- **零 `unsafe` 与许可兼容**：`fluxlink-*` 全仓启用 `#![forbid(unsafe_code)]`，所有 socket 选项（含 RAII 串行低 TTL、跨平台绑卡）与 IPv6 状态检查通过 `socket2` `"all"` / `noq-udp` / `netdev` 安全封装完成；FluxLink 采用 **Apache-2.0**（可被 AGPL-3.0 的 FluxDown 合法依赖，同时绝不反向引入任何 GPL/LGPL/AGPL 代码）。
- **空闲静默（NAS 硬盘休眠）**：无活动下载、无入站拉取请求时，做种索引驻留内存，仅维持 `25s` 纯网络 UDP 保活，**零周期性读写 `data_dir` 或 `save_dir`**。
- **统一出口**：所有对 FluxCloud 的公网 HTTPS 控制面流量走 agent 统一出口；P2SP daemon 关闭 `ws-relay` feature 保持零公网 HTTP/WS 客户端；`fluxlink-path` 若启用可选 `portmap` feature，其 UPnP SSDP `LOCATION`/SOAP 请求强制执行字面量私网 IP + 子网匹配 + SSDP 源 IP 校验（防 CallStranger 公网 SSRF）；直连数据面由宿主 `NetworkPolicy` 门控（任务走代理/VPN 时自动跳过）。
- **错误与日志**：Rust 侧禁止 `todo!`/`unimplemented!`/静默忽错，anyhow 一律 `{e:#}`，遵循 `fluxdown_logfile` 脱敏规范（不记录对端 IP 之外的敏感路径或完整私密 URL）。

---

## 3. 社区控制与治理面（FluxCloud 早期共部署载体）与会合服务接入设计

### 3.1 社区控制与治理面标准路由（纯 HTTPS，不加 UDP）

以下接口按 **FluxLink 开放社区多宿主规范**（`docs/07`）设计，早期可挂载在 FluxCloud 进程下共部署（共享账号与 Postgres 基础设施），但数据表与路由命名保持独立命名空间，未来可直接独立部署并开放第三方 `app_id` 宿主接入：

| 模块 | 路由（`/api/v1/fluxlink/...`） | 鉴权 | 说明 |
|---|---|---|---|
| **配置与节点清单** | `GET /config` | 匿名 / `AppId`（IP 限速） | 下发会合节点列表（域名/IP/端口/区域）、票据验签公钥、最低允许 `policy_epoch` 与全局熔断状态 |
| **多协议内容与映射上报** | `POST /catalog/report` | `UserAuth` + `dev` + `app_id` | 接收 100% 原协议纯回源样本或社区认证发布者签名样本，提交 `ResourceKey`（`HttpUrl`/`FtpUrl`/`BtFile`/`Ed2k`/`StrongDigest`/`Custom`）、`ContentMetadata` 与 `content_id`；入库 `content_registry` 与 `resource_mappings` 并按风险策略走共识或审核 |
| **目录查询与透明日志** | `POST /catalog/lookup`、`GET /tlog/{checkpoint,tile/...}` | 登录用户 / `app_id` | 按 `ResourceKey`（或跨协议 `StrongDigest`）查询处于 `Active` 状态的 `content_id`、元数据、收录证明与见证人联署 Checkpoint（采用 `tlog_tiles` / `tlog_checkpoint` / `tlog_cosignature`） |
| **做种者公告** | `POST /peers/announce`、`DELETE /peers/announce` | `UserAuth` + `dev` + `app_id` | 内容集合变化时推送 + 低频续期；提交 NAT 画像、归属会合节点与持有 `content_id` 列表；更新 `peer_registry` 并标注 GeoIP 运营商/省份桶 |
| **候选匹配与审计签票** | `POST /peers/match` | `UserAuth` + `dev` + `app_id` | 实时核查内容状态、映射状态、节点信誉与宿主配额；按 NAT × 运营商/省份挑出 Top-K 候选，签发带 `app_id`、`policy_epoch`、`audit_trace_id`、`content_id` 与单一 `relay_target` 的 `SignedTicket`，同步落库 `ticket_audit` |
| **全链路审计与传输回执** | `POST /audit/receipts` | `UserAuth` + `dev` + `app_id` | 接收宿主 `ObservabilitySink` 合批上报的 `TransferReceipt`（穿透路径、交付字节、吞吐、坏块归因 `peer_pk`、`ERR_LOCAL_DATA_CHANGED`/`ERR_CONTENT_REVOKED`），与 `fluxlink-rv` 中继审计流按 `audit_trace_id` 关联写入 `transfer_audit` |
| **策略与实时撤销下发** | `GET /policy/envelope` | 匿名 / `AppId`（ETag 304） | 下发带 `sequence` 防回滚的 Ed25519 签名 `PolicyEnvelope`（按 `content_id`、`ResourceKey` 规则、`peer_pk`、`app_id`、`key_id` 与全局熔断），同时推送全部 `fluxlink-rv` 与活跃宿主 `PolicyGuard` |
| **治理与可查管理台（内部）** | `/admin/fluxlink/{contents,mappings,peers,apps,audits,governance}` | 管理员 RBAC | 面向社区运营/合规团队提供五大台账检索、内容审核、举报处理、版权下架、节点/宿主封禁与全链路会话追踪 |

> **水平扩展与独立拆分提醒**：FluxCloud 当前为单进程架构（`FluxCloud/README.md:1117`）。早期在线做种表可落内存 + Postgres 定时快照，所有 `fluxlink_*` 治理台账表使用独立前缀/Schema；社区规模扩大或开放外部第三方宿主时，可将控制与治理面整包拆出为独立服务，零协议变更。

### 3.2 独立会合节点 `fluxlink-rv` 部署

- **最小可用拓扑**：
  - 大陆节点 A（如北京现有 ECS 或独立轻量节点，双栈 IPv4+IPv6）；
  - 大陆节点 B（不同地域/不同公网 IP，如华东/华南，双栈）——**至少 2 个不同公网 IP 是主动 NAT 映射分类的硬前提**；
  - 海外节点 C（如新加坡/日本/美西，双栈）。
- **DNS 配置**：`rv-cn-1.fluxdown.com`、`rv-cn-2.fluxdown.com`、`rv-ap-1.fluxdown.com` 等均配 **仅 DNS（DNS-only）A + AAAA 记录**，绕过 ESA/Cloudflare。
- **协议、成本与中继可观测**：采用“QUIC 控制面 + 17B 认证 `0x0C` 轻帧 UDP 数据面 + 标准 HTTPS WebSocket 443 兜底”与 `ticket_id` 内存防重放账本（由共享库 `fluxlink-relay` 实现）；同时实时加载社区 `PolicyEnvelope` 执行秒级熔断，并将带 `audit_trace_id` 的中继审计日志导出至社区治理面 `transfer_audit`；P2SP 场景票据中继配额严格锁定为 64 KiB（仅够完成 TLS 握手与候选交换，单次建连中继消耗 <15 KiB），千并发建连带宽成本可忽略。
