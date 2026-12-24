# 01 · 技术调研、候选对比与文献基线

本文汇总开源候选调研、EasyTier 源码对比、公开论文与标准，以及中国大陆网络环境的公开数据。第三方生产报告、受控实验、理论模型和 FluxLink 自身的实测分别记录。引文中的成功率只适用于其样本与统计口径。

---

## 1. 候选技术栈评估

针对「用户 A 下载直链时，经授权的 B/C 贡献直连流量加速（P2SP）」这一目标，对备选技术逐一核查：

| 候选 | 实际定位 | NAT 穿透能力 | 与本需求匹配度 | 结论 |
|---|---|---|---|---|
| **Sia** | 付费去中心化存储网络（`renterd` / `hostd`），租户与存储商签链上合约并用 Siacoin 结算 | 无打洞；存储商文档明确要求公网可达并手动[配置端口转发](https://docs.sia.tech/provide-storage/configuring-your-host) | 不匹配 | **排除** |
| **Willow** | 本地优先的数据模型、细粒度能力权限（Meadowcap）与同步协议规范族（[willowprotocol.org/specs](https://willowprotocol.org/specs)） | 协议栈不含传输与 NAT 穿透层（`iroh-willow` 将穿透委托给 iroh） | 不匹配 | **排除** |
| **Pear / Hyperswarm（HyperDHT）** | Kademlia DHT + UDX 传输 + 协调打洞；内置对称 NAT 生日攻击（`BIRTHDAY_SOCKETS=256`、`HOLEPUNCH_TTL=5`，源码见 [`holepuncher.js`](https://github.com/holepunchto/hyperdht/blob/main/lib/holepuncher.js)） | 策略成熟，但官方只有 JS 运行时；Rust 第三方移植 [`cowlicks/hyperswarm`](https://github.com/cowlicks/hyperswarm/blob/master/IMPLEMENTATION_STATUS.md) 文档仍将服务端打洞列为未完成；公网 DHT 引导节点在大陆可达性无保障；另有[未鉴权打洞路径导致 UDP 反射的漏洞记录（#296）](https://github.com/holepunchto/hyperdht/issues/296) | 策略高度可参考，实现不可直接依赖 | **仅作策略参考** |
| **libp2p（rust-libp2p）** | 通用去中心化网络栈（Kademlia、AutoNAT v2、Circuit Relay v2、DCUtR） | 实测全 NAT 综合成功率约 70%，端口受限锥形 82.9%；无对称 NAT 端口预测/生日攻击；依赖重，公网中继在大陆不可依赖，仍需自建 | 可用但偏重且缺对称 NAT 手段 | **排除** |
| **iroh 1.0 + `noq`** | Rust 原生 QUIC 穿透栈，[2026-06 发布 1.0 稳定版](https://www.iroh.computer/blog/v1)；底层 QUIC 引擎 [`noq`](https://iroh.computer/blog/noq-announcement)（已发布至 **v1.7.0**，`MIT OR Apache-2.0`）原生支持 `AsyncUdpSocket`、RFC 10069 多路径、RFC 9221 DATAGRAM、QNT、QAD、`AckFrequencyConfig`、`Bbr3` 与 `ring-ml-kem` 混合后量子；配套 `bao-tree`（**v0.17.0**，`Apache-2.0`）做 BLAKE3 流式校验 | 官方称直连率约 90%（95% 流量直连），失败自动回退中继；公开文档未见对称 NAT 端口预测/端口块生日攻击与 TCP 打洞；默认公共中继不在大陆 | 最接近需求；其底层 `noq 1.7+` 与 `bao-tree` 许可完全兼容 Apache-2.0 且能力实证就绪 | **基线对照；正式采用 `noq 1.7+` + `bao-tree`** |
| **复用 BT（`librqbit`）** | 把 HTTP 任务包装为带 BEP 19 webseed 的临时种子 | FluxDown 锁定的 `librqbit` 分支有 uTP/BEP 19，**无 BEP 55 打洞**（仅在 `FluxDown/docs/bt-rqbit-parity-design.md:114` 计划中）；**经源码核实 `librqbit-upnp` 仅写死 `<NewProtocol>TCP</NewProtocol>`，不支持 UDP 映射、不支持 NAT-PMP/PCP 且强依赖 `reqwest`**；发到公共 DHT 会暴露用户下载内容，且 BT 协议特征易受运营商限速 | 穿透最弱、端口映射不适用于 UDP，且有隐私/限速问题 | **排除（含 `librqbit-upnp`）** |
| **WebRTC（`str0m` / `webrtc-rs`）** | 面向浏览器的 ICE + DTLS + SCTP | 浏览器无法做原生 UDP 打洞；SCTP 大文件吞吐弱于原生 QUIC/TCP。FluxLink 核心库不背 WebRTC 重包袱；未来若非下载器场景需要浏览器直连，最佳形态是在 `fluxlink-rv` 或边缘节点提供可选 **WebTransport（2026 Baseline）/ WebSocket** 桥接网关 | 协议栈过重 | **核心库排除（留边缘网关位）** |

---

## 2. 与 EasyTier 的源码级对比

以下依据 EasyTier `main` 分支源码核对（[`easytier-core/src/connectivity/hole_punch/udp/{common,client,server,socket_array,runtime,rpc}.rs`](https://github.com/EasyTier/EasyTier/blob/main/easytier-core/src/connectivity/hole_punch/udp/common.rs)、`tcp.rs`、[`easytier/src/common/{stun,upnp}.rs`](https://deepwiki.com/EasyTier/EasyTier/3.8-nat-traversal-and-hole-punching) 与 [`README_CN.md`](https://raw.githubusercontent.com/EasyTier/EasyTier/main/README_CN.md)，未通读全仓）。

### 2.1 EasyTier 现有穿透机制核实

- **NAT 分类与矩阵（`udp/common.rs`）**：将 NAT 归为 `Open`、`Cone`（NoPat/FullCone/Restricted/PortRestricted）、`EasySymmetric(inc|dec)`（对称递增/递减）、`HardSymmetric`（Symmetric/SymUdpFirewall）。支持的客户端方法：`ConeToCone`、`SymToCone`、`EasySymToEasySym`；`HardSym × HardSym` 和 `EasySym × HardSym` 返回 `None`（走中继）。
- **核心参数（`udp/client.rs`）**：`UDP_ARRAY_SIZE_FOR_HARD_SYM = 84`、`UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM = 25`、`DST_PORT_OFFSET = 20`、`max_port_num = 50`、`REMOTE_WAIT_TIME_MS = 5000`；`punch_cone_to_cone` 本地探测重发间隔 `200ms`，要求对端发包间隔 `400ms`；`UdpSocketArray::send_with_all` 每个候选 socket 连发 3 包。
- **其他手段**：具备 TCP 打洞（`tcp.rs`，含 IPv6；但工程实践表明 Windows 上 `SO_REUSEADDR` 存在端口劫持与 `WSAEADDRINUSE` 冲突风险，且部分状态防火墙拦截纯 SYN-SYN 同时打开，EasyTier 已引入 `--disable-tcp-simultaneous-open` 开关、Windows 监听改用 `SO_EXCLUSIVEADDRUSE` 并新增 TCP UPnP 辅助）、IPv6 打洞（v2.3.0+）、UPnP IGD + NAT-PMP（租期 300s，`upnp.rs`）、默认公共 STUN 列表（UDP/TCP/IPv6 UDP）。
- **分发与许可**：LGPL-3.0；未发布至 crates.io。

### 2.2 架构差异

| 维度 | EasyTier | FluxLink 方案 |
|---|---|---|
| 核心问题 | 三层组网 VPN：固定成员全网互联，任意指定一对都必须通 | **通用 P2P 连接与穿透内核**（Apache-2.0）：支持 P2SP 陌生人按内容临时直连，也可通过 `Persistent` 模式与 QUIC DATAGRAM 支撑设备直连与未来三层组网 |
| 不可直连时 | 经公共/自建共享节点中继全部业务流量 | P2SP 按策略换候选或回源。设备直连可为同一 QUIC 连接维护经过验证的中继备用路径。 |
| 信令与兜底通道 | 组网内对端 RPC（双方需先接入同一虚拟网络） | UDP 可用时可以使用 QUIC 控制和 17 B 认证中继帧。UDP 不可用时，兜底依赖宿主许可的独立控制及数据承载。 |
| 信任与安全模型 | 共享 `network_name` + `network_secret` 的成员互信 | 宿主签发 v2 短时能力票据，绑定中继目标与实例启动代次。P2SP 同时绑定内容与目录映射。端点通过身份钉扎及票据校验建立连接。 |
| 配对优化 | 无法挑选通信对象 | P2SP 的业务 tracker 可以参考有时效的画像、运营商和接入区域给候选排序。 |
| NAT 观测 | 公共 STUN 列表 | 地址发现按实际数据 socket 归属。过滤测量使用隔离样本，映射证据单独收集。画像允许缺失、失效和冲突。 |
| 对称 NAT 策略 | 支持部分顺序与随机分配组合，其余转中继 | 分别评估两侧映射与过滤、端口保留的稳定性及随机分配假设。预算和成功率按组合实测。 |
| 时序 | 观测到 200ms/400ms 周期重发，未见 NAT-RTT 对齐（未通读全文件） | 候选增量竞速与路径质量对比仍需在相同授权条件和网络样本上验收。 |
| 传输协议 | 自有隧道（TCP/UDP/WSS/WG，外加 KCP/QUIC 代理） | `noq 1.7+` QUIC 多路径及 DATAGRAM。宿主获许可时可选用独立控制通道和 TCP 重连，由业务恢复状态。 |

### 2.3 能否超越 EasyTier 的冷静评估

- **单对建连**。在同批设备、同一预算和同一验证标准下，比较端口保留、顺序与块内分配组合、IPv6 与多候选竞速的增益和成本。
- **P2SP 群体建连与吞吐**。tracker 的排序可能改变可用候选比例，收益取决于候选供给、共享故障域、回退条件和实际可用上行。统计单对直连率与任务获得至少一个直连的比例，并分别比较真实好吞吐和源站节省流量。
- **不直接嵌入 `easytier-core` 的原因**：它耦合了虚拟网路由/对端管理/共享密钥模型、未发 crates.io、同网互信不适用于陌生人防反射场景；且其 LGPL-3.0 许可与本仓已拍板的 **Apache-2.0** 不可兼容，严禁复用其代码。

### 2.4 UDP 打洞策略的源码对比

以下依据 2026-12 的源码版本：EasyTier `0e65855`（LGPL-3.0）、frp `1faa8c6`（Apache-2.0）、Tailscale `71dd0c8`（BSD-3-Clause）、iroh `8c8b4be`、Nebula `928dc0c`、ZeroTier `899352e`（MPL-2.0）、NetBird `1d65edc`、rust-libp2p `d1d9a59`。数值是代码中的常量，不代表实测效果。

| 项目 | socket | 端口与轮次 | 发送节奏 | 多个公网 IP | 低 TTL | 端口预测 | 源文件 |
|---|---|---|---|---|---|---|---|
| EasyTier | 对称对锥形 84 个；双侧易预测对称各 25 个 | 随机阶段每次 RPC 扫两段，每段 600–800 个端口，第 3 轮起递减，下限 180 | 每端口每 IP 发 3 包，端口间隔 1 ms；失败后退避 1–64 秒 | 每个端口发往全部公网 IPv4 | 未见 | 从基准端口按增减方向试 50 个，发两遍，未命中再随机；双侧易预测时偏移 20 | `hole_punch/udp/{client,server,socket_array,connector}.rs` |
| frp | 1 个；模式 2、4 的接收方 257 个 | 发送方随机 1000 个端口；范围扫描半径最大 10；单次尝试只发一遍 | 随机端口间隔 15 ms，范围扫描间隔 2 ms | 发往对端全部已观测 IP | 接收方依次尝试 7、4 和正常 TTL；发送方的响应晚 1 秒，部分模式再延迟 2–10 秒 | 端口差 1–5 视为规律变化，扫描邻近端口；模式 4 与随机端口并用 | `pkg/nathole/{analysis,classify,controller,nathole}.go` |
| Tailscale 客户端 | IPv4、IPv6 各 1 个 | 只试候选地址 | 探测间隔 5 秒，收到 `CallMeMaybe` 时立即探测 | 公布多次观测到的全部地址 | 未见 | 无；仅增加“STUN IP + 本地固定端口”候选 | `wgengine/magicsock/{magicsock,endpoint}.go`、`net/netcheck/netcheck.go` |
| iroh | 未核实 | 只试候选地址，最多 32 个 | 候选变化时立即重试，否则至少间隔 5 秒；逐包节奏在 `noq` 中，未核实 | 候选可含多个地址 | 未核实 | 无；同样增加“公网 IP + 本地端口”候选 | `iroh/src/socket.rs`、`iroh/src/socket/remote_map/remote_state.rs` |
| Nebula | 未核实 | 只试 lighthouse 给出的地址 | 默认延迟 1 秒；可选的反向应答默认延迟 5 秒 | 发往全部允许的地址 | 未设置 | 无 | `punchy.go`、`lighthouse.go` |
| ZeroTier | 沿用收到通知的 socket | 每次 `RENDEZVOUS` 一个地址和端口 | 同一对节点至少间隔 30 秒 | 定期推送本机及观测到的地址 | 先发一个 TTL 为 2 的 4 字节包，随即发 `ECHO`，不等待 | 无 | `node/{IncomingPacket,Switch,Peer,SelfAwareness}.cpp` |
| NetBird | 与 WireGuard 共用 | ICE 候选，另加一个“公网 IP + 关联端口”候选 | 由 ICE 控制；部分连通时重试 3 次，此后每小时一次 | 由 ICE 候选决定 | 未见 | 无 | `client/internal/peer/worker_ice.go`、`client/internal/peer/guard/` |
| rust-libp2p DCUtR | 默认复用监听端口 | 只试交换的地址，最多 3 次 | 一方等待 RTT/2 后拨号，另一方收到 `Sync` 立即拨号 | 尝试交换的全部候选 | 未见 | 无 | `protocols/dcutr/src/` |

Tailscale 发布的客户端、iroh 和 Nebula 都不含端口猜测代码。Tailscale 文章中的生日碰撞推导不代表其客户端的行为。

FluxLink 只借鉴思路，未使用上述项目的代码：

- 搜索对端的全部公网地址（EasyTier、frp）。
- 端口预测与随机端口并用（EasyTier、frp）。
- 先发低 TTL 包打开本地 NAT，延迟后再正常探测（frp）。

具体行为见[端口预测与多 socket 打洞](02-nat-traversal-and-punch.md#42-端口预测与多-socket-打洞)。

---

## 3. 公开实测数据与最新论文/标准基线

### 3.1 穿透成功率公开数据汇总

| 来源 | 覆盖范围 | 场景 | 直连成功率 | 关键发现 |
|---|---|---|---|---|
| [Trautwein et al., IMC'26](https://arxiv.org/abs/2604.12484) / [arXiv:2510.27500](https://arxiv.org/html/2510.27500v1) | 440 万次打洞、85,000+ 网络、167 国（IPFS DCUtR） | 全 NAT 汇总 | **70% ± 7.1%** | 该实验未观察到同步 TCP 与 QUIC 的成功率有显著差异，97.6% 的成功发生在首次尝试。 |
| [ProbeLab 2026-08](https://probelab.io/blog/can-libp2p-punch-through-nats)（[完整报告](https://github.com/probe-lab/dcutr-project/blob/main/docs/dcutr-final-report.md)） | 50,052 节点分类、11,908 合格节点 | 端口受限锥形（EIM×APDF） | **82.9%**（99.3% 为真实同时打开） | 全网 91.7% 位于 NAT 后；**42.5% 为 APDF 但映射轴未定**；~36% 广告 DCUtR 的节点未成功拿到中继预留；实验室中 go/rust 互通在所有可打洞 NAT 上达 100% |
| 同上 | 536 个标记为对称型的样本 | 标记为对称型（APDM） | ~39.7%（存疑） | 映射刷新与移动切网可能导致误分类，不能推断真实随机分配的直连率 |
| [Tailscale 2025 系列](https://tailscale.com/blog/nat-traversal-improvements-pt-1) | 全球生产尾网 | 全部 NAT | **>90%** | 结合 STUN、端口映射、IPv6、hairpin 与持续改进；[Part 3](https://tailscale.com/blog/nat-traversal-improvements-pt3-looking-ahead) 指出下一步把 TCP DERP 演进为 UDP 中继 / Peer Relays |
| [iroh 文档](https://docs.iroh.computer/concepts/nat-traversal) & [1.0 博客](https://www.iroh.computer/blog/v1) | 30 天超 2 亿 endpoint | 全部 NAT | **约 90%**（约 95% 流量直连） | 厂商自报，尚无第三方独立分 NAT 测量 |
 
单侧生日碰撞模型给出两组独立均匀端口集合的交集概率。实际建连还需满足路径验证、网络和资源条件。[NAT 组合与数学模型](02-nat-traversal-and-punch.md#41-群体连通率碰撞和包量) · [Tailscale 推导](https://blog.apnic.net/2022/04/26/how-nat-traversal-works-nat-notes-for-nerds)

### 3.2 最新学术改进路线与 IETF 标准

| 领域 | 文献 / 标准 | 现状（截至 2026-12） | 本方案采纳点 |
|---|---|---|---|
| **打洞协议改进** | [arXiv:2510.27500 §7](https://arxiv.org/html/2510.27500v1) | IMC'26 论文 | 记录论文提出的同步时序、角色交替及端口映射方向。模型带来的预期提升需通过各自网络样本和包量预算验证。 |
| **对称 NAT 端口预测** | [Kumar 2025 预印本](https://www.researchsquare.com/article/rs-6128432/v1)、[Keller 2022 (DEVM)](https://downloads.hci.informatik.uni-wuerzburg.de/2022-icce-keller.pdf) | 工程已验证（EasyTier 等） | 对顺序递增/递减映射采样步长并窗口预测 |
| **QUIC 多路径** | [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html)（原 `draft-ietf-quic-multipath`） | **2026-11 正式 RFC（Proposed Standard）** | 同一连接可维护经验证的中继、IPv4 和 IPv6 路径。各路径可维护独立拥塞状态，切换与聚合效果按场景实测。 |
| **QUIC NAT 穿透** | [`draft-seemann-quic-nat-traversal-04`](https://datatracker.ietf.org/doc/draft-seemann-quic-nat-traversal) | 活跃草案（2026-11 更新） | 通过既有代理路径交换 `ALTERNATIVE_ADDRESS`，经 `PUNCH_GRANT`/`PUNCH_REQUEST`/`PUNCH_DONE` 协调双方用标准 `PATH_CHALLENGE` 打洞；不依赖角色反转 |
| **QUIC 地址发现** | [`draft-ietf-quic-address-discovery-01`](https://datatracker.ietf.org/doc/draft-ietf-quic-address-discovery) | 活跃 WG 草案，`noq 1.7.0` 已原生实现 | 用 QUIC `OBSERVED_ADDRESS` 帧替代明文 STUN，同连接加密回传观测外网地址 |
| **QUIC 同端口解复用** | [RFC 9443](https://www.rfc-editor.org/rfc/rfc9443.html) + [RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html) | 正式标准（Standards Track） | 在明确支持该约定的双方关闭 `grease_quic_bit`，按既定首字节范围分流 QUIC 与私有帧。 |
| **QUIC 不可靠数据报** | [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) | 正式标准，`noq 1.7.0` 支持 | 数据报不重传，不能在 QUIC 层分片。业务须按当前路径可用容量发送，并处理拥塞及切换时丢包。 |
| **Rust QUIC 引擎** | [`noq`](https://github.com/n0-computer/noq)（Quinn 硬分叉，**>= v1.7.0**，`MIT OR Apache-2.0`） | 2026 稳定生产引擎，iroh 1.0 底层；**须 ≥1.7.0 含 `#892`/`#943` 后量子握手修复** | **源码已核实**原生提供 `Endpoint::new_with_abstract_socket`、`rebind_abstract`、RFC 10069、RFC 9221、QNT、QAD、`AckFrequencyConfig`、`ControllerFactory`（逐包 `ControllerMetrics.pacing_rate`）、`Bbr3`、`export_keying_material` 与 `ring-ml-kem`（注：`max_outgoing_bytes_per_second` 为静态只读；`FourTuple` 不含 `local_port` 且存在 `noq#738`，须在 `MagicSock` 内通过虚拟 `MappedAddr` 映射表隔离） |
| **QUIC 高速性能瓶颈** | [Zhang et al., WWW'24 (`arXiv:2310.09423`)](https://arxiv.org/abs/2310.09423) | 顶会实测 | >500 Mbps 起 QUIC 落后，1 Gbps 慢 **45.2%**；根因是接收端缺 UDP GRO 与用户态高频 ACK；缓解：`noq-udp` GSO/GRO/USO/URO（Windows URO 因 `quinn#2041` 默认关闭，需显式门控启用）+ `AckFrequencyConfig` 降低 ACK 频率 |
| **拥塞状态复用** | [RFC 9959 (Careful Resume)](https://www.rfc-editor.org/rfc/rfc9959.html) | **2026-05 正式 RFC**，`noq 1.7.0` 尚未内置（`n0-computer/noq#815`） | 单独验证拥塞状态复用。启用 0-RTT 的前提是宿主已定义对应消息的防重放及撤销边界。 |
| **拥塞控制与上行防膨胀** | [`draft-ietf-ccwg-bbr-07`](https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr)（`noq::congestion::Bbr3`）、[RFC 9840 (rLEDBAT)](https://www.rfc-editor.org/rfc/rfc9840.html)、[`draft-irtf-iccrg-ledbat-plus-plus-06`](https://datatracker.ietf.org/doc/draft-irtf-iccrg-ledbat-plus-plus) | BBRv3 实验性；rLEDBAT 2025-09 实验性 RFC | 下行/跨网在 Phase 0 实测对照 `Bbr3` 与 `Cubic`；做种上行通过自定义 `noq::congestion::Controller` 包装层实时输出动态预算与 LEDBAT++ `ControllerMetrics.pacing_rate`（替代静态只读的 `max_outgoing_bytes_per_second`） |
| **ACK 频率控制** | `draft-ietf-quic-ack-frequency-04`（`noq::AckFrequencyConfig`） | 依赖库提供配置，生效取决于两端协商 | 测量不对称链路上的 ACK 占用及尾延迟。 |
| **端口映射与网卡状态** | [`igd-next`](https://github.com/dariusc93/rust-igd)（v0.18+，`MIT`，`aio_tokio` + `ipv6`）、[`crab_nat`](https://github.com/ryco117/crab_nat)（v0.8+，`MIT`）、[`netdev`](https://crates.io/crates/netdev)（v0.48+，`MIT`） | 成熟纯 Rust / 宽松许可；**实证 `portmapper 0.20` 不支持 IPv6 IGD:2** | 正式采用 `igd-next(aio_tokio, ipv6)` + `crab_nat` 覆盖 UPnP IGD (UDP/TCP + IPv6 防火墙开孔)、NAT-PMP 与 PCP（配 SSDP `LOCATION` 子网与源 IP 防 SSRF 守卫）；`netdev` 在 `#![forbid(unsafe_code)]` 下跨平台读取 RFC 8981 IPv6 `deprecated` 标志 |
| **流式完整性校验** | [`bao-tree`](https://docs.rs/bao-tree/latest/bao_tree/)（**v0.17.0**，`Apache-2.0`）+ `blake3` | 稳定公开 API | 16 KiB 分组 Merkle 树，单核多 GB/s；发送端默认 `encode_ranges_validated` + `ERR_LOCAL_DATA_CHANGED` 优雅中止防止静默坏块导致做种者被误封 |
| **内容透明日志** | [C2SP `tlog-tiles`](https://c2sp.org/tlog-tiles@main)、[`tlog-witness`](https://c2sp.org/tlog-witness@main)、Cloudflare [`azul`](https://github.com/cloudflare/azul)（`tlog_tiles` / `tlog_checkpoint` / `tlog_cosignature`，`BSD-3-Clause`） | 2026 工业通行标准，Rust 生态已就绪 | 静态瓦片 + 独立见证人联署，防公网 P2SP 服务端定向投毒（split-view）；留在业务控制面，不侵入传输内核 |
| **源站摘要、RPK 与后量子** | [RFC 9530 (`Repr-Digest`)](https://www.rfc-editor.org/rfc/rfc9530.html)、RFC 7250（Raw Public Keys）、`rustls 0.23.46+`、`noq-proto/ring-ml-kem` | 正式标准 / **源码已核实**原生支持 | 源站摘要作为零信任锚；`rustls` `AlwaysResolves*RawPublicKeys` 省去证书链；**无需切 `aws-lc-rs`**，通过 `noq-proto/ring-ml-kem` 即可提供可选 `X25519MLKEM768` 混合后量子（公开 P2SP 默认关，组网/私密直连可一键开；注意其为双 Initial 包 CRYPTO 帧，需 `noq >= 1.7.0`） |

### 3.3 测量口径

- **单对直连率**按事先定义的合格配对计数。一次配对只有在约定时间预算内通过身份和双向路径验证，才计一次直连成功。分别记录首次尝试、最终结果、超时、策略禁止及中继。重试包数与连接成功数分开。
- **任务连通率**以下载任务能否获得至少一条直连为单位。按下载方接入、运营商、地区、时间及会合节点分层，报告每层分母、样本量、缺失画像与置信区间。有共享故障时，应按共享的采样单位估计不确定性。
- **开销**分别计两侧的映射与 socket 峰值、发送包数、总字节、重试、验证、保活及回退耗时。搜索空间大小和理论碰撞率单独报告。端口分配与过滤轴均保留 `Unknown` 和 `Conflicting` 样本供统计。
- **恢复与业务收益**报告故障检测、备用路径接管和可靠流停顿的延迟分布，另计数据报丢失、业务重连恢复率、热备开销、端点有效吞吐和回源字节。代理场景同时记录组织许可、控制承载、数据承载及不可用原因。

---

## 4. 中国大陆网络与合规实情

1. **IPv6 普及度与光猫防火墙**：
   - 国家 IPv6 发展监测平台（[china-ipv6.cn](https://www.china-ipv6.cn/)）显示活跃用户 8.725 亿（77.55%），固定城域网入口/出口 IPv6 流量占比 33.14%/36.13%，移动核心网 68.99%。
   - 部分光猫或路由器默认开启 IPv6 入站防火墙。公网地址只说明地址作用域，双向可达仍受防火墙、路由和宿主策略影响。[现场记录](https://www.cnblogs.com/lincaomei/p/23121595)
2. **大陆 NAT 分布缺乏权威大样本，现有线索互相矛盾**：
   - 一份[国内实测（家宽 ↔ 电信 5G SA，`uu-remote-study`）](https://github.com/numb747/uu-remote-study/blob/main/docs/08-%E7%9C%9F%E5%AE%9E%E7%BD%91%E7%BB%9C%E6%89%93%E6%B4%9E%E5%AE%9E%E6%B5%8B.md)观测到：电信 5G CGNAT 为 **EIM + APDF（NAT3，可打洞）**，且端口按 RFC 7422 风格成块分配（64 个 socket 全部落在 `18682–18924` 与 `1–437` 两段，每块仅数百端口）；家用路由器映射寿命 60–90 秒（比 CGNAT 的 2–3 分钟更短）；CGNAT 在第 4 跳，低 TTL 预热须 TTL ≥ 5；20ms 探测 + 触发检查把建连从 250ms 压到 **88ms**；家宽上行存在严重深缓冲膨胀（60 Mbps 超发时零丢包、延迟飙至 4.3–6.5 秒），而 5G 上行排队 ~700ms 后大量丢包（20%）。
   - 相反，[EasyTier 文档](https://easytier.cn/guide/aboutp2p.html)指出移动网络绝大多数为对称型 NAT，并提醒[对称 NAT 生日攻击在某些网络可能被运营商识别并阻断](https://easytier.cn/guide/network/p2p-optimize.html)。
   - **工程推论**：绝不能拍脑袋假设 NAT 分布，**Phase 0 必须先实测三家运营商的真实画像**。
3. **跨省结算与跨网拥塞**：
   - 2024 年起三大运营商全面推行网内省间流量结算，高跨省上传直接触发限速；同时跨网互联（如移动/联通与电信之间）在广东、江苏等省晚高峰严重拥塞丢包（[实情分析](https://blog.sunflyer.cn/archives/1208)）。tracker 必须优先同运营商同省配对。
4. **PCDN 严打与合规风险**：
   - 运营商依据工信部《公共互联网网络安全威胁监测与处置办法》严查家宽 PCDN，出现多起[大上传宽带被降速甚至停机案例](https://www.c114.com.cn/news/16/a1296322.html)（含要求签署承诺书）。本产品若让用户贡献上行，必须默认关闭、显式风险告知、默认低强度配额；运营面向不特定公众的加速调度是否涉及 B12 CDN 增值电信业务许可及版权通知删除义务，**需法务确认（未核实）**。
