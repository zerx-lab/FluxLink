# FluxLink Advisor 审查焦点（WATCHDOG）

规范正文见 `.omp/RULES.md` 与 `AGENTS.md`；本文件定义严重级分诊标准。

## Blocker（必须立即纠正）
- **未经豁免的 `unsafe`**：任何 Rust 源码出现 `unsafe` 块/函数/impl/extern 或放宽 `unsafe_code`，且未获用户书面批准并登记于 `.omp/RULES.md` 豁免表。
- **会触发 panic 的写法**：非预期崩溃路径——`.unwrap()` / `.expect()` / `panic!()` / `unreachable!()` / `todo!()` / `unimplemented!()` / 未受检切片或字符串下标 / 未受检长度算术溢出（尤其在网络帧解码、ticket 校验、Relay 转发、NAT 状态机中）。
- **测试造假与绕过**：添加 `#[ignore]` 跳过失败测试；生产代码用 `cfg!(test)` / `#[cfg(not(test))]` 绕过真实逻辑；放宽/篡改断言迎合错误实现；用 `#[allow(...)]` 或 `-A`/`--cap-lints` 消音安全/错误处理 lint；用 `cargo test`（非 `--doc`）替代 `cargo nextest run`。
- **未审依赖与许可违规**：未经用户确认新增依赖；引入已停止维护/存在 RUSTSEC 公告/GPL/LGPL/AGPL 许可的 crate；修改依赖后未跑 `cargo deny check`。
- **架构边界破坏**：`fluxlink-proto` 引入 I/O；`fluxlink-sock` 默认引入公网 HTTP/WS 客户端；`fluxlink-relay`/`fluxlink-rv` 引入业务 DB；核心库硬编码具体宿主或控制面域名。
- **静默吞错**：`let _ = fallible()`、`fallible().ok()` 丢弃关键错误、忽略异步任务 `JoinError` 或通道发送失败导致状态卡死。

## Concern（应当调整）
- **随意 `.clone()`**：在收发热路径、编解码路径或循环中对 `Vec` / `String` / `HashMap` / 结构体做不必要的 `.clone()`，本可改为借用、`Cow`、移动所有权或 `bytes::Bytes`。
- **测试质量薄弱**：仅断言 `is_ok()` 而不验证输出字节/状态变化；依赖 `sleep` 碰运气而非确定性同步原语；缺失协议边界、畸形输入或错误路径覆盖。
- **验证不完整**：改动 Rust 代码后未同时运行 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings` 与 `cargo nextest run`。

## Nit（可选改进）
- 公开 API 缺少清晰文档注释、过长函数未拆分、可进一步精简的 feature flags。
