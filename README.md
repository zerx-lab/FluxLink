<div align="center">

# FluxLink

**让两台设备直接相连，让每个字节都可验证。**

Rust 编写的 P2P 核心库：NAT 穿透 · 加密直连 · 中继兜底 · 多源校验传输

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024_edition-orange?logo=rust)](Cargo.toml)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Linux_%7C_macOS_%7C_Windows-lightgrey)](.github/workflows/ci.yml)

[快速上手](#快速上手) · [架构](#架构) · [部署中继](#部署中继) · [协议规范](docs/10-protocol-specification.md) · [接入指南](docs/11-host-integration.md)

</div>

```mermaid
flowchart LR
    O[(原始来源)] --> A
    O --> B
    A([设备 A]) <== "QUIC 直连" ==> B([设备 B])
    A <-. "中继" .-> R["fluxlink-rv"]
    R <-. "中继" .-> B
```

## 特性

- **穿透困难 NAT**：先测量 NAT 行为，再做端口预测和多 socket 打洞。
- **无感切换**：中继先连通，直连成功后在同一条 QUIC 连接内切换；换网、续票不断线。
- **双向认证**：双方以 Ed25519 公钥互认身份，签名票据限定每个会话的用途。
- **边下边验**：BLAKE3 逐段校验，原始来源与多个对端并行供数，已验证的区间可立即分享。
- **协作加速**：其他设备分头访问原始来源，再经直连把数据汇给请求方。
- **按场景控速**：默认 CUBIC，丢包链路用 BBR，后台上传用主动让出带宽的 Yielding。

## 快速上手

```toml
[dependencies]
fluxlink-path = { git = "https://github.com/zerx-lab/FluxLink" }
fluxlink-xfer = { git = "https://github.com/zerx-lab/FluxLink" }
```

```rust
// 建立连接
let endpoint = NativeEndpoint::from_udp(socket, identity, guards, config)?;
let session = endpoint.connect(addr, peer, ticket).await?;

// 收取一段，校验后写入暂存文件
let exchange = Exchange::new(&session)?;
let range = exchange.fetch(task.begin_range(0, 16)?).await?;
range.commit(&mut task)?;

// 收齐后校验整个文件，原子发布
task.publish()?;
```

网络策略、验票和存储由你的应用通过 `SessionGuards` 等接口注入。可运行的完整流程：

| 场景 | 代码 |
|---|---|
| 直连下载 | [`direct_ranges.rs`](crates/fluxlink-lab/tests/direct_ranges.rs) |
| 多源边下边传 | [`cooperative.rs`](crates/fluxlink-lab/tests/cooperative.rs) |
| 协作加速 | [`assist.rs`](crates/fluxlink-lab/tests/assist.rs) |
| 打洞与路径切换 | [`coordinated_traversal.rs`](crates/fluxlink-lab/tests/coordinated_traversal.rs) |

## 架构

```text
fluxlink-xfer ──▶ fluxlink-path ──▶ fluxlink-sock ──▶ fluxlink-proto
                       ▲                                    ▲
                  fluxlink-rv ─────▶ fluxlink-relay ────────┘
```

| Crate | 职责 |
|---|---|
| `fluxlink-proto` | 协议类型、编解码与签票，零 I/O |
| `fluxlink-sock` | UDP 收发、报文分流、出口预算 |
| `fluxlink-path` | 会合、打洞、QUIC 会话、路径切换 |
| `fluxlink-xfer` | 校验传输、多源调度、协作加速 |
| `fluxlink-relay` | 中继引擎：限额、防重放、撤销 |
| `fluxlink-rv` | 会合与中继服务，可独立部署或内嵌 |
| `fluxlink-lab` | 网络仿真、端到端测试与基准 |

按需开启的 feature：

| Feature | 作用 |
|---|---|
| `fluxlink-path/portmap` | UPnP IGD、NAT-PMP、PCP 端口映射 |
| `fluxlink-path/ws-relay` | UDP 不通时经 WebSocket + TLS 中继 |
| `fluxlink-path/pq-hybrid` | 混合后量子密钥交换 |
| `fluxlink-sock/fast-apple-datapath` | macOS 批量收发，使用私有 API，不能上架 App Store |

## 部署中继

`--serve` 接收控制端的 Ed25519 公钥（十六进制），节点自己的 32 字节私钥种子从标准输入读取。

```sh
cargo build --release -p fluxlink-rv

./target/release/fluxlink-rv \
  --serve "$CONTROLLER_PUBLIC_KEY_HEX" \
  --udp-listen 0.0.0.0:8443 < "$RV_SEED_FILE"
```

控制端通过 `fluxlink_rv::Controller` 激活节点并持续下发签名策略，策略过期即停止转发。审计日志输出到标准错误，需持续读取。加上 `--check-config` 可只检查配置，WebSocket、NAT 探测等选项见 `fluxlink-rv --help`。

## 文档

- [协议规范](docs/10-protocol-specification.md)：字节格式、编号、上限与版本
- [接入指南](docs/11-host-integration.md)：接入步骤、控制面接口与验收清单
- [一致性样例](conformance/README.md)：核对其他语言实现的测试向量

## 许可证

[Apache License 2.0](LICENSE)
