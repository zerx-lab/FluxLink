# 06 · 实施路线图、验收标准与待拍板决策

---

## 1. 分期实施路线图

以下为交付目标。通过本地契约测试只能证明被测场景，生产指标须附原始样本、测试版本、环境、失败分母和置信区间。D6–D11 沿用下表审批边界。

### Phase 0A · 验证基础组件

在 Linux namespace、nftables 和 netem 环境建立可重复的链路基线。覆盖 IPv4/IPv6、NAT64、不同映射和过滤组合、双层 NAT、Hairpin 开关、UDP 不可用、1280B MTU、乱序、丢包和深队列。分别验证 `noq` 抽象 socket、地址映射、分段封装、端点分流、RPK、可选混合密钥交换及 `bao-tree`。输出单项通过条件和失败记录，不依赖尚未实现的生产转发器或拥塞控制器。

### Phase 0B · 冻结 v2 契约

门禁覆盖签名转录、版本和必选能力、实例代次、身份及授权绑定、冷启动策略快照、增量缺口、签名失效、到期停止、回执争议。要求旧票拒收、同范围续期无越权、同内容不同映射可独立暂停。审核 [04](04-security-integrity-and-privacy.md) 与 [07](07-community-governance-and-protocol-extensibility.md) 的信任边界。

### Phase 1 · 已认证路径、中继与内容快照

并行交付两个独立组件。

- 连接层实现双向认证、受限直拨、受控候选交换、主备路径、官方与成员中继共享核心。RV 必须完成实际控制连接、可信激活与密钥注册、策略订阅、双向转发和退出清理。覆盖跨实例、重启、并发重连、已消费配额、满账本、新旧地址乱序与链路切换。验证端口复用、分段和 TTL 恢复。按拓扑记录直连、回退和明确拒绝，不把回退计入直连。记录可靠流停顿和数据报损失。
- 内容层验证可信内容快照、重叠区间唯一提交、撤销和过期、异步写入屏障、崩溃后重验及同目录原子发布。任何失败不得发布未通过完整终验的文件。

### Phase 2 · 可信公开资源加速

首个验证场景采用公开 HTTPS 和独立强摘要，接入 FluxDown 的 daemon 单例、`PeerProvider`、`OriginFetcher`、`segment_coordinator` 与持久化进度。仅在受控测试环境验证。要求版本变化、迟到写入、冲突结果、磁盘失败和撤销恢复后最终字节与可信版本一致。记录纯回源基线、每个来源实际贡献、重复流量和主机总上行。空闲做种一小时无周期性数据盘写入。五个 5 MB/s 可用来源的实验室聚合目标为理论值的 85%，注明主机预算和瓶颈。

### Phase 3 · 社区治理与证据

接入目录、授权、透明日志见证、撤销、审计与运维台账。验收覆盖单方虚报、重复或冲突回执、验证器漂移、过期授权、签发密钥轮换与撤销传播。无可信根时不得自动加速。在线控制通道健康时断流目标 P99 ≤5 秒，失联后最迟在已签策略失效时停止。分别统计正常、迟到、缺失确认。解码器持续模糊测试 24 小时，记录输入上限和内存峰值。

### Phase 4 · 网络可靠性与企业网络接入

在授权测试网络验证 [02](02-nat-traversal-and-punch.md) 的候选策略与观测隔离，比较同批设备、同时间窗口的连接结果。覆盖仅 TCP、允许或拒绝 WebSocket、代理鉴权和控制面不可用。禁用 UDP 时验证宿主独立控制通道，策略不允许时明确拒绝。跨协议重新认证和恢复必须维持字节一致性。核对超时资源释放、Windows 监听隔离与 NAT 状态过期。按运营商与网络类型发布 P50/P95/P99 和样本量。

### Phase 5 · 性能、主机预算与数据报

对照 Cubic、BBR、ACK 策略、批量卸载和共享主机预算。分别报告局域网 1 Gbps 吞吐目标 ≥80%、30 Mbps 深队列的 RTT 增量目标 <80ms、CPU、丢包和公平性。验证 Windows URO 异常回退和 Apple 可选路径。恢复票据不得超过业务授权，0-RTT 未完成安全验证前保持禁用。只有协商容量足够才测试 1400B 数据报，容量缩小时必须报告超限。测量故障发现、接管时间、丢包率和备用路径维护成本。

### Phase 6 · 灰度上线、UI 与跨网设备直连复用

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
| **D5** | **中继协议** | 共享 `fluxlink-relay`、17B 认证外层、1200B 内层上限、v2 票据、控制面确认改绑、实例独占账本 | 账本丢失后换代并重新签票。密文只按授权字节计量。组合验证见 Phase 1 |
| **D12** | **多协议扩展与跨协议加速策略** | 内核协议无关（只认 `content_id`）；目录采用统一 `ResourceKey`（`HttpUrl`/`FtpUrl`/`BtFile`/`Ed2k`/`StrongDigest`/`Custom`）；HTTP/FTP 共用单文件调度，BT 走 `rqbit` **外部加速源注入**（不替换 BT 线协议），硬禁非匿名 FTP 与 `private=1` PT 种子 | 既能实现 HTTP/FTP/BT 跨协议互助与公共 BT 死种救活，又不破坏原生 BT 对公网 Swarm 的互联与 Piece 校验，避免 PT 封号风险（详见 [`docs/07 §2`](07-community-governance-and-protocol-extensibility.md)） |
| **D13** | **开放社区与治理边界** | 强制独立终验、签名策略租约和分级审计。控制面管理授权，中继执行标准撤销标识 | 官方基础设施可计量授权与中继。直连端点回执单独标注可信度，详见 [07 §3](07-community-governance-and-protocol-extensibility.md) |
### 2.2 仍待产品 / 运维 / 法务拍板项（D6–D11）

| # | 决策项 | 选项 | 建议 | 阻塞阶段 |
|---|---|---|---|---|
| **D6** | **FluxDown 新增依赖审批** | FluxDown 根规则禁止未经确认新增 dependency：涉及 `fluxlink-*`（git rev）、`noq >= 1.7.0`、`bao-tree 0.17+`、`blake3`、`igd-next 0.18+`、`crab_nat 0.8+`、`netdev 0.48+`、`tlog_tiles`/`tlog_checkpoint`/`tlog_cosignature`（agent Phase 3）、RFC 7050 系统 DNS 解析封装 | 确认允许列表与 `Cargo.lock` 固定策略 | Phase 1 |
| **D7** | **FluxDown 遥测红线例外 #3（社区接入披露）** | 显式批准加入 FluxLink P2P 社区所需的 `ResourceKey` 上报/查询、对端 IP 暴露与带 `audit_trace_id` 的标准 `TransferReceipt` 审计回执，并确定官网/社区隐私政策措辞 | 默认关 + 显式同意 + 严格排除带 Cookie/鉴权/代理、非匿名 FTP 与 `private=1` PT 任务。自己的设备之间代取时，带签名的链接去掉秘密后记入台账，走代理或 VPN 的任务也可以使用，见 [04 §5.2](04-security-integrity-and-privacy.md) | Phase 3 |
| **D8** | **合规与法务审查** | 确认：① 家宽 PCDN 风险披露文案；② 非商业社区互助加速是否触及 B12 CDN 许可；③ 社区内容审核、五大审计台账留存周期与版权下架 / `PolicyEnvelope` 撤销流程；④ 会员付费后使用其他用户的上行（[加速资格](12-acceleration-eligibility.md)） | 上线灰度前完成书面确认；④ 在 `enforce` 之前完成 | Phase 6 |
| **D9** | **基础设施与见证人** | ① 大陆 ≥2 不同 IP + 海外 ≥1 会合节点预算与选址；② 透明日志至少 1 个独立见证人（第三方或隔离独立实体） | 先上 2 大陆 + 1 亚太轻量双栈节点 | Phase 1 / Phase 3 |
| **D10** | **互惠机制** | A. v1 二元制（开开关既享加速也承担做种；关则完全不参与）<br/>B. v1 就做签名收据信用账本<br/>C. 贡献或会员二者居其一 | **C**：正在共享、近 7 天共享够久或者是会员，都可以使用加速，见 [12](12-acceleration-eligibility.md)。规则只在控制面执行，并且只适用于社区加速：自己的设备互相代取和使用通用通道，不要求贡献或会员。仍不做信用账本，避免账本复杂度与刷分对抗 | Phase 2 |
| **D11** | **平台范围、私有接口与 Windows URO** | ① iOS 商店包编译期剔除；② 移动端 v1 不做种；③ 非商店 macOS 是否开启 `noq-udp/fast-apple-datapath`；④ Windows `set_gro(true)` URO 显式门控与自动降级 | ①②④ 必选；③ 默认关，仅非商店 macOS 按需开启 | Phase 5 / Phase 6 |

## 3. 收益预期校准（防误判）

在启动投入前需对齐产品现实：
- **短期首发（Phase 2–6，HTTP 优先）**：主流网盘的个人临时签名链接按 URL 无法命中且不应上报目录，只能由自己的设备代取；首发核心收益来自**公开直链热门大文件**（AI 模型权重、系统 ISO、开源发行包、游戏补丁）以及携带稳定强摘要的平台（GitHub Release asset digest、HuggingFace LFS SHA-256 oid）。
- **中期多协议扩展（Phase 7，FTP + 公共 BT + 跨协议互助）**：
  - **公共 BT 冷门/死种救活**：公网 BT Swarm 无人做种但 FluxLink 社区节点仍留存完整文件时，可直接从 0 KB/s 救活，且借助种子原生哈希零信任防投毒；
  - **跨协议互助**：同一开源镜像/大包在 HTTP、FTP、BT 三个协议间共享同一 `content_id` 做种池，显著放大社区有效做种密度。
- 灰度评测应按协议分桶统计（HTTP 公开直链加速比、公共 BT 死种救活率、跨协议命中率），不拿私有网盘/PT 场景虚报预期。
---

## 4. 面向非下载器与未来组网的演进基线

以下为待验证的扩展方向，各业务必须先协商所需能力，并适配路径容量、恢复与授权限制。
- **私有制品 / 大模型分发**：直接复用 `fluxlink-path` + `fluxlink-xfer` 与锚 1（强摘要），无需公网共识索引与透明日志，同时避开家宽 PCDN 与 B12 牌照合规面。
- **远程桌面 / 串流 / 联机 / 本地优先应用直连 SDK**：直接复用 `PeerConn`（可靠流承控制 + RFC 9221 DATAGRAM 承音视频/状态帧）与 `Persistent` `Backup` 热切。
- **未来三层虚拟组网（`fluxlink-tun` + `fluxlink-mesh`）**：作为独立可选 crate 构建于 `fluxlink-path` 之上——TUN 包走 `PeerConn` DATAGRAM、宿主 `NetworkPolicy` 仅排除自家虚拟网卡并通过 `SO_MARK`/`IP_BOUND_IF` 绑物理出口防路由环路、成员节点直接复用 v1 协议化的一等 **Peer Relay**（含云静态端点）、另配组网控制面管理 IPAM / MagicDNS / ACL。
- **浏览器端互通边界**：核心库坚持不引入 WebRTC 重协议栈；未来如需浏览器直连内部节点，在 `fluxlink-rv` 或边缘节点提供可选 **WebTransport / WebSocket 桥接网关**。
