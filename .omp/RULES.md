# FluxLink 粘性红线

本文件随每次请求携带（主会话与所有子代理均生效），只收不可妥协的工程红线：

1. **测试必须用 `cargo nextest run`**：所有单元/集成测试一律使用 `cargo nextest run`（迭代期优先 `-p <crate> <filter>`），**禁止使用 `cargo test`**；唯一例外是显式验证 doctest 时使用 `cargo test --doc`。
2. **依赖必须经审核且经用户确认**：
   - 未经用户明确确认，严禁新增第三方 crate（ADR D1–D5 已定案清单见 `docs/06-roadmap-and-decisions.md`；实际首次写入 `Cargo.toml` 仍须确认版本与 feature）。
   - 严禁引入无人维护、已归档、存在未修复 RUSTSEC 公告或功能残缺的 crate；引入前须核验维护活跃度、跨平台完整性与许可证。
   - 许可硬红线（ADR D1）：仅允许 `Apache-2.0 / MIT / BSD / ISC / Zlib / CC0` 等宽松许可，**严禁 GPL / LGPL / AGPL / MPL / SSPL**（严禁引入 EasyTier 或照搬其代码）。
   - 依赖统一在根 `[workspace.dependencies]` 管理并精简 `default-features`；任何依赖改动后必须运行 `cargo deny check`。
3. **禁止 `unsafe`（确需必须先获豁免）**：
   - Workspace 默认 `unsafe_code = "forbid"`，全仓零 `unsafe`。
   - 若确有极特殊平台/FFI 边界无语义等价安全替代，**必须先获得用户书面批准**；获批后仅允许在最小独立模块内局部覆写为 `deny` + 精确单点 `#[allow(unsafe_code, reason = "...")]` + 完整 `// SAFETY:` 论证 + RAII 资源所有权，并将坐标登记至本文件下方「已批准 unsafe 豁免表」。严禁绕过或静默 `unsafe_op_in_unsafe_fn` / `undocumented_unsafe_blocks`。
4. **零 panic 防线**：
   - 禁止 `.unwrap()` / `.expect()` / `.unwrap_err()` / `.expect_err()` / `panic!()` / `unreachable!()` / `todo!()` / `unimplemented!()` / `std::process::exit`。
   - 禁止未受检切片/数组/字符串下标索引（`buf[i]`、`s[a..b]`、`split_at`），统一改用 `.get()` / `.split_at_checked()` / `bytes::Buf` 受检读取与 `checked_*` / `saturating_*` 算术。
   - 对不可信网络输入、对端帧、磁盘与系统错误，必须返回显式 `Result<_, Error>`（`thiserror`）。
5. **禁止随意 `.clone()`**：
   - 优先借用（`&T` / `&[u8]` / `&str`）、移动所有权、`Cow<'_, T>`、缓冲区复用与零拷贝 `bytes::Bytes`。
   - 仅 `Arc` / `Rc` 等 O(1) 引用计数递增使用显式 `Arc::clone(&x)`；禁止在数据面/收发热路径对 `Vec` / `String` / `HashMap` 做堆拷贝 `.clone()`。
6. **严禁测试造假与绕过**：
   - 禁止用 `#[ignore]` 跳过失败测试、用 `cfg!(test)` / `#[cfg(not(test))]` 在生产代码里给测试开后门、用 `#[allow(...)]` 静默错误/安全 lint、篡改预期值迎合错误实现、写空断言（`assert!(true)`）或用 mock/硬编码绕过被测不变量。
   - 测试失败必须查明并修复根因；测试函数统一返回 `Result<(), Box<dyn std::error::Error>>` 并用 `?` + 明确值/状态断言。
7. **Crate 职责红线**：
   - `fluxlink-proto`：纯类型、零 I/O、零 `unsafe`。
   - `fluxlink-sock`：默认零公网 HTTP/WS 客户端。
   - `fluxlink-relay` / `fluxlink-rv`：无业务 DB 依赖。
   - 核心库不硬编码具体控制面域名，遵守宿主注入边界（`PolicyGuard` / `ObservabilitySink` / `NetworkPolicy` / `RelayTransport`）。
8. **完成前确定性验证门禁**：改动 Rust 代码后必须按顺序通过 `cargo fmt --check` → `cargo clippy -p <crate> --all-targets -- -D warnings` → `cargo nextest run -p <crate>`（跨 crate 或最终合入跑 workspace clippy 与 `cargo deny check`），禁止未验证宣称完成。

## 已批准 `unsafe` 豁免表

（当前为空——全仓保持 100% 零 `unsafe`。）
