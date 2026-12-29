<div align="center">

# FluxLink

**让两台设备直接相连，让每个字节都可验证。**

Rust 编写的 P2P 核心库：NAT 穿透 · QUIC 加密直连 · Relay 兜底 · 多源校验传输

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024_edition-orange?logo=rust)](Cargo.toml)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Linux_%7C_macOS_%7C_Windows-lightgrey)](.github/workflows/ci.yml)

[快速上手](#快速上手) · [架构](#架构) · [部署 Relay](#部署-relay) · [协议规范](docs/10-protocol-specification.md) · [接入指南](docs/11-host-integration.md)

</div>

```mermaid
flowchart LR
    O[(Origin)] --> A
    O --> B
    A([Peer A]) <== "QUIC 直连" ==> B([Peer B])
    A <-. "Relay" .-> R["fluxlink-rv"]
    R <-. "Relay" .-> B
```

## 特性

- **Symmetric NAT 穿透**：先探测 NAT 的 mapping / filtering 行为，再做端口预测和多 socket 打洞。
- **无缝切换**：先走 Relay 建连，打洞成功后在同一条 QUIC 连接内切到直连；网络切换、ticket 续期都不断连。
- **双向认证**：双方用 Ed25519 公钥验证身份，签名 ticket 限定每个 session 的权限。
- **边下边校验**：BLAKE3 分段校验，从 Origin 和多个 peer 并行下载，校验通过的 range 可立即分享给其他 peer。
- **协作加速**：其他设备分别从 Origin 拉取不同 block，再通过直连汇总给请求方。
- **可选拥塞控制**：默认 CUBIC，丢包链路用 BBR，后台上传用主动让出带宽的 Yielding。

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

// 拉取一个 range，校验后写入临时文件
let exchange = Exchange::new(&session)?;
let range = exchange.fetch(task.begin_range(0, 16)?).await?;
range.commit(&mut task)?;

// 全部完成后校验整个文件，原子发布
task.publish()?;
```

网络策略、ticket 校验和存储由宿主应用通过 `SessionGuards` 等接口注入。完整的可运行示例：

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
| `fluxlink-proto` | 协议类型、编解码与 ticket 签发，零 I/O |
| `fluxlink-sock` | UDP 收发、packet demux、egress 预算 |
| `fluxlink-path` | Rendezvous、打洞、QUIC session、路径切换 |
| `fluxlink-xfer` | 校验传输、多源调度、协作加速 |
| `fluxlink-relay` | Relay 引擎：配额、防重放、吊销 |
| `fluxlink-rv` | Rendezvous + Relay 服务，可独立部署或内嵌 |
| `fluxlink-lab` | 网络仿真、E2E 测试与 benchmark |

按需开启的 feature：

| Feature | 作用 |
|---|---|
| `fluxlink-path/portmap` | UPnP IGD、NAT-PMP、PCP 端口映射 |
| `fluxlink-path/ws-relay` | UDP 不通时回退到 WebSocket + TLS Relay |
| `fluxlink-path/pq-hybrid` | 后量子混合（PQ hybrid）密钥交换 |
| `fluxlink-sock/fast-apple-datapath` | macOS 批量收发，使用私有 API，不能上架 App Store |

## 部署 Relay

`--serve` 接收 Controller 的 Ed25519 公钥（hex），节点自身的 32 字节私钥 seed 从 stdin 读取。

```sh
cargo build --release -p fluxlink-rv

./target/release/fluxlink-rv \
  --serve "$CONTROLLER_PUBLIC_KEY_HEX" \
  --udp-listen 0.0.0.0:8443 < "$RV_SEED_FILE"
```

Controller 端通过 `fluxlink_rv::Controller` 激活节点并持续下发签名 policy，policy 过期即停止转发。审计日志输出到 stderr，需持续读取。加上 `--check-config` 可只检查配置，WebSocket、NAT 探测等选项见 `fluxlink-rv --help`。

## 文档

- [协议规范](docs/10-protocol-specification.md)：wire format、编号、上限与版本
- [接入指南](docs/11-host-integration.md)：接入步骤、控制面 API 与验收清单
- [Conformance 测试向量](conformance/README.md)：用于验证其他语言的实现

## 许可证

[Apache License 2.0](LICENSE)
