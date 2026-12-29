# FluxLink

Rust 编写的 P2P 核心库：NAT 穿透、加密直连、限额中继，以及带校验的分段传输。采用 **Apache-2.0** 许可。

本文只描述代码中已有的能力。库不含任何控制面域名，默认构建也不发 HTTP 请求；网络策略、验票、存储和来源访问都由宿主注入。控制面的实现在 FluxCloud 仓库。

## Crate

```text
fluxlink-xfer ──▶ fluxlink-path ──▶ fluxlink-sock ──▶ fluxlink-proto
fluxlink-rv ──▶ fluxlink-relay ──▶ fluxlink-proto
fluxlink-rv ──▶ fluxlink-path
```

| Crate | 内容 |
|---|---|
| `fluxlink-proto` | 纯类型与字节编解码：票据、策略信封、回执、NAT 画像、透明日志，以及签票引擎 `governance::Directory`。零 I/O |
| `fluxlink-sock` | UDP socket 抽象、报文分流、出口预算、网卡过滤（`NetworkPolicy`）。默认不含公网 HTTP / WebSocket 客户端 |
| `fluxlink-path` | 会合、打洞、NAT 画像、QUIC 会话、中继接入、换网与续票、`CommunityGuard` |
| `fluxlink-xfer` | BLAKE3 区间传输（`Exchange`、`Swarm`、`DownloadTask`）；代取（`AssistSession`）与调度（`Planner`、`LaneControl`） |
| `fluxlink-relay` | 中继引擎：会话账本、防重放、限额、撤销。不依赖业务数据库 |
| `fluxlink-rv` | 会合与中继服务程序，可作官方节点，也可由宿主内嵌为成员中继 |
| `fluxlink-lab` | 网络仿真、端到端测试与基准，只用于开发和 CI |

可选 feature，默认全部关闭：

| Feature | 作用 |
|---|---|
| `fluxlink-path/portmap` | UPnP IGD 与 NAT-PMP / PCP 端口映射 |
| `fluxlink-path/ws-relay` | 经 TLS 与 WebSocket 使用中继 |
| `fluxlink-path/pq-hybrid` | 混合后量子密钥交换 |
| `fluxlink-sock/fast-apple-datapath` | macOS 批量收发，不适用于商店版 |

## 文档

| 文档 | 内容 |
|---|---|
| [`docs/10-protocol-specification.md`](docs/10-protocol-specification.md) | 协议规范：字节格式、编号、上限、版本与未决问题。编号表由 `fluxlink-proto/tests/registry.rs` 与代码双向核对 |
| [`docs/11-host-integration.md`](docs/11-host-integration.md) | 宿主接入规范：步骤、要求、控制面接口与验收清单 |
| [`conformance/`](conformance/README.md) | 一致性样例，由测试核对 |

## 会话

`native::NativeEndpoint` 在宿主提供的 UDP socket 上建立双向 Ed25519 公钥认证的 QUIC 连接，应用协议为 `fluxlink/2`。宿主通过 `SessionGuards` 注入网络许可、验票与治理策略。票据的范围决定会话能做什么：

| 范围 | 用途 |
|---|---|
| `P2SP` | 只经 `NativeSession::content` 交换票据绑定的内容 |
| `ASSIST` | 只经 `NativeSession::assist` 代取票据写明的资源，双方可以是同一账号，也可以是不同账号 |
| `DEVICE_LINK` | 同一账号的设备之间的通用通道：双向流，以及有容量上限的数据报 |

- **路径切换**：UDP 中继会话自动尝试直连，成功后在同一 QUIC 连接内切换。`SessionPolicy::Persistent` 保留备用中继，直连失效时切回。`network_changed` 处理换网，`renew` 原地续票。
- **困难 NAT**：`collect_nat_profile` 采集画像，`TraversalPlan` 与 `NativeSession::traverse` 做端口预测和多 socket 打洞。设置 `PeerConnConfig::traversal` 后，中继会话自动完成测量、协调和打洞，默认关闭。
- **UDP 不可用**：`relay_control::join_hosted` 经宿主提供的隧道使用中继。
- **拥塞控制**：默认 CUBIC。`CongestionControl::Bbr` 适合随机丢包的链路，`CongestionControl::Yielding` 按排队延迟让出带宽，适合后台上传。

## 传输

**按内容下载。** `FileSeed` 核对文件并建立索引，上传端用 `Exchange::serve` 应答。下载端用 `DownloadTask::begin_range` 取得租约，用 `Exchange::fetch` 收取，再由宿主的写入线程提交，最后 `publish` 做终验和同目录原子发布。`DownloadTask::partial_seed` 只开放已经验证并同步到暂存文件的区间，`Swarm` 同时调度原始来源和多个对端。已经有自己的分段调度和写盘线程的宿主改用 `Exchange::read`：`PeerRange::verify` 校验之后才交出字节，写入文件后调用 `VerifiedRange::written`，这一段才计入回执；整个文件的终验和发布由宿主完成。

**代取。** 其他设备各自访问原始来源，把数据经直接连接交给请求方。`Planner` 决定向谁要哪一段，`LaneControl` 决定对来源开几路连接。宿主实现 `AssistOrigin`，并负责网址检查和抽查，要求见 [11 第 3.12 节](docs/11-host-integration.md)。

以下能力还没有实现：

- 从对端取得区块索引。没有索引时，来自原始来源的部分在整个文件完成之前不能验证，也不能分享。
- 代取数据的逐块签名与争议流程。
- 可断点恢复的下载账本。

完整流程见 `crates/fluxlink-lab/tests/` 中的 `direct_ranges.rs`、`cooperative.rs`、`assist.rs`、`rv_transport.rs` 和 `coordinated_traversal.rs`。

## 运行会合与中继

`fluxlink-rv` 默认只做诊断。`--serve` 需要显式监听地址和控制端的 Ed25519 公钥（64 位十六进制）。私钥种子为 32 字节，从标准输入传入，不得放在命令行、日志或仓库中。

```sh
fluxlink-rv --serve "$CONTROLLER_PUBLIC_KEY_HEX" --udp-listen 127.0.0.1:8443 --check-config
fluxlink-rv --serve "$CONTROLLER_PUBLIC_KEY_HEX" --udp-listen 127.0.0.1:8443 < "$RV_SEED_FILE"
```

- 控制端用 `fluxlink_rv::Controller` 连接并激活，之后持续推送签名策略。策略过期或出现缺口时停止转发。
- 审计写到标准错误，部署方须持续读取。未获准入的拒绝记录每秒最多 16 条，超出的以 `refusals_suppressed` 计数。停服时最多等待 2 秒写完。
- `--nat-probe-listen` 启用 NAT 画像应答，`--nat-probe-ip-listen` 再增加一个独立 IP 用于判定过滤行为。
- `--ws-listen` 启用 WebSocket 中继，非回环地址须提供 `--ws-cert` 与 `--ws-key`。每个来源 IP 最多 64 条隧道。

全部参数见 `fluxlink-rv --help`。
