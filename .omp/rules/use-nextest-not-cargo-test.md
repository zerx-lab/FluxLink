---
description: "禁止使用 cargo test 跑单元/集成测试，统一使用 cargo nextest run"
scope: "tool:bash"
interruptMode: always
repeatMode: always
condition:
  - '\bcargo\s+(?:t|test)(?:\s|$)(?![^\n;&|]*--doc(?:\s|$))'
---

FluxLink 强制使用 `cargo nextest run` 运行所有单元测试与集成测试，禁止使用 `cargo test` / `cargo t`。

## 必须这样做
- 单 crate / 定向测试：`cargo nextest run -p <crate> <filter>`
- 全仓终验：`cargo nextest run --workspace`
- 唯一允许 `cargo test` 的场景：显式验证文档测试 `cargo test --doc`（nextest 不支持 doctest）。
- 禁止通过过滤掉失败用例来制造“假通过”。
