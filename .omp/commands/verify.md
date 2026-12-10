---
description: 按改动范围串行执行 FluxLink Rust 门禁（fmt、clippy -D warnings、nextest、cargo-deny）并汇总实测结果
argument-hint: "[crate 名或留空表示按当前改动/全仓检查]"
---
对 FluxLink 当前工作区执行确定性验证。目标范围：`$ARGUMENTS`（留空则按当前变更涉及的 crate 或全仓执行）。

在主会话中**逐条串行**执行以下门禁，遇到首个失败即停止并定位根因（禁止绕过或弱化测试）：

1. **格式门禁**：`cargo fmt --check`（若失败，修复格式后重跑确认通过）。
2. **静态与安全门禁**：
   - 指定了 crate：`cargo clippy -p $ARGUMENTS --all-targets -- -D warnings`
   - 未指定：`cargo clippy --workspace --all-targets -- -D warnings`
   - 严禁附带 `-A` / `--allow` / `--cap-lints`。
3. **测试门禁（必须使用 nextest）**：
   - 指定了 crate：`cargo nextest run -p $ARGUMENTS`
   - 未指定：`cargo nextest run --workspace`
   - 如本次改动了公开文档示例，额外运行：`cargo test --doc`（或 `-p $ARGUMENTS`）。
4. **依赖合规与维护审计**（若 `Cargo.toml` / `Cargo.lock` / `deny.toml` 有改动，或本次为合入前终验）：
   - `cargo deny check`
5. **TTSR / Hook 规则自检**（若 `.omp/` 下配置或规则有改动）：
   - `omp ttsr list`
   - `node --test .omp/hooks/lib/guard-check.test.mjs`

最后按命令逐条汇报 `PASS` / `FAIL`（附错误摘录）/ `未跑（原因）`，严禁将未执行的检查报告为通过。
