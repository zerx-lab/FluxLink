---
description: "修改 Cargo.toml 依赖前必须完成维护活跃度/功能完整性/许可证核验并获用户确认"
scope: "tool:edit(**/Cargo.toml), tool:write(**/Cargo.toml)"
interruptMode: always
repeatMode: after-gap
condition:
  - '(?m)^\[(?:workspace\.)?(?:dev-|build-)?dependencies(?:\.[^\]]+)?\]'
  - '(?m)^[a-zA-Z0-9_-]+\s*=\s*(?:"[0-9^~>=<]|\{[^}]*\b(?:version|git)\s*=)'
---

你正在修改 `Cargo.toml` 的依赖声明。FluxLink 对依赖治理执行严格准入门禁：

## 准入前必做（缺一不可）
1. **先确认再引入**：新增任何未获本会话用户明确批准的第三方 crate 前，必须先向用户说明用途、候选对比、版本与 feature 裁剪方案，等待确认后再写入 `Cargo.toml`。
2. **核验维护活跃度**：确认该 crate 持续维护（近期有发布/提交、非归档、无 RUSTSEC `unmaintained`/`unsound` 公告），拒绝无人维护的旧 crate（如 `lazy_static`、`once_cell`、`serde_yaml`、`atty`、`failure` 等）。
3. **核验功能完整度**：确认其完整覆盖 FluxLink 目标平台（Linux / macOS / Windows、IPv4/IPv6、Tokio 异步）与核心能力，不引入半成品玩具库或单函数微依赖。
4. **严格遵守许可红线（ADR D1）**：仅允许 `Apache-2.0 / MIT / BSD / ISC / Zlib / CC0` 等宽松许可；严禁 GPL/LGPL/AGPL/MPL/SSPL。
5. **集中管理与精简 feature**：在根 `[workspace.dependencies]` 声明版本，子 crate 使用 `{ workspace = true }`；关闭不需要的默认 feature，避免引入 OpenSSL 或违禁 HTTP 客户端。
6. **变更后必跑**：执行 `cargo deny check` 验证 advisories / licenses / bans / sources 全绿。

若本次改动已获用户明确确认且完成上述核验，可直接继续并随后运行 `cargo deny check`。
