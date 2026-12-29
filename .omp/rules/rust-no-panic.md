---
description: "禁止会造成 panic 的函数与方案（unwrap/expect/panic!/unchecked split_at/lint 消音）"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: always
repeatMode: always
astCondition:
  - '$E.unwrap()'
  - '$E.expect($$$)'
  - '$E.unwrap_err()'
  - '$E.expect_err($$$)'
condition:
  - '\b(?:panic|todo|unimplemented|unreachable)!\s*[\(\[\{]'
  - '\bstd::process::exit\s*\('
  - '\.split_at(?:_mut)?\s*\('
  - '#!?\[(?:allow|warn)\s*\([^)]*\b(?:unwrap_used|expect_used|panic|panic_in_result_fn|indexing_slicing|string_slice|unreachable|todo|unimplemented|exit|get_unwrap|unwrap_in_result|fallible_impl_from)\b'
---

FluxLink 是面向不可信公网 peer的 P2P 网络栈，**任何输入或状态异常都不允许触发进程 panic**。根 `Cargo.toml` 与 `clippy.toml` 已将所有 panic 相关 lint 设为 `deny`（含测试代码）。

## 必须这样做
- **替换 `.unwrap()` / `.expect()` / `.unwrap_err()` / `.expect_err()`**：使用 `?`、`ok_or(...)`、`ok_or_else(...)`、`let Some(v) = ... else { ... }`、`unwrap_or` / `unwrap_or_else`，错误类型用 `thiserror` 明确建模。
- **替换 `panic!` / `unreachable!` / `todo!` / `unimplemented!`**：补全真实实现或返回显式 `Err(...)`，不得留占位符或隐式假设。
- **替换未受检切片/索引**：禁止 `buf[i]`、`buf[a..b]`、`s[a..b]`、`.split_at(...)`；改用 `.get(...)`、`.get_mut(...)`、`.split_at_checked(...)`、`.first()`、`.last()`、`bytes::Buf` 受检读取。
- **防算术溢出与除零**：来自网络帧或外部的长度/偏移/计数运算使用 `checked_*`、`saturating_*` 或 `NonZero*`。
- **测试代码同样遵循零 unwrap/expect**：将测试函数签名为 `fn test_xxx() -> Result<(), Box<dyn std::error::Error>>`，使用 `?` 与 `assert_eq!`/`assert!`。
- 严禁通过 `#[allow(...)]` 静默上述 lint。
