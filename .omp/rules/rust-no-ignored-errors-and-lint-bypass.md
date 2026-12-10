---
description: "禁止静默吞错、全局/批量 allow 消音 lint 或用命令行参数绕过门禁"
scope: "tool:bash, tool:edit(*.rs), tool:write(*.rs)"
interruptMode: always
repeatMode: always
condition:
  - '(?:-A\s*|--allow(?:=|\s+))(?:clippy::)?(?:unsafe_code|unsafe_op_in_unsafe_fn|undocumented_unsafe_blocks|unwrap_used|expect_used|panic|indexing_slicing|string_slice|unreachable|todo|unimplemented|exit|let_underscore_must_use|let_underscore_future|unused_result_ok|unused_must_use|allow_attributes_without_reason)\b'
  - '--cap-lints(?:=|\s+)(?:allow|warn)\b'
  - 'git\s+(?:-C\s+\S+\s+)?(?:commit|merge|push|rebase|cherry-pick|am|revert)\b[^\n;&|]*\s--no-verify\b'
  - '#!?\[allow\s*\(\s*(?:warnings|clippy::all|clippy::pedantic|clippy::restriction|unused|let_underscore_must_use|let_underscore_future|unused_result_ok|unused_must_use)\s*\)\]'
---

检测到试图绕过编译期/Clippy 门禁或 git hook 的写法。

## 必须这样做
- 禁止用 `-A` / `--allow` / `--cap-lints` 或 `#[allow(warnings)]` / `#[allow(clippy::all)]` / 静默忽错 lint 的属性来掩盖编译警告与错误。
- 根 `Cargo.toml` 启用了 `clippy::allow_attributes_without_reason = "deny"`，仅允许在极少数非安全类 lint 上使用带清晰 `reason = "..."` 的局部 `#[expect(..., reason = "...")]` / `#[allow(..., reason = "...")]`。
- 禁止 `git ... --no-verify` 跳过本地门禁；请直接修复报错根因后重跑检查。
