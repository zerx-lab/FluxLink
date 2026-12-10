---
description: "禁止测试造假、跳过失败测试或为过测试在生产代码开后门"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: always
repeatMode: always
condition:
  - '#\[ignore(?:\s*[\(=]|\s*\])'
  - '\bassert!\s*\(\s*true\s*(?:,|\))'
  - '\bcfg!\s*\(\s*test\s*\)'
  - '#\[cfg\s*\(\s*not\s*\(\s*test\s*\)\s*\)\]'
---

检测到疑似绕过或弱化测试的写法（`#[ignore]`、`assert!(true)`、`cfg!(test)`、`#[cfg(not(test))]`）。

## FluxLink 测试完整性红线
- **禁止 `#[ignore]` 跳过失败或不便运行的测试**：测试失败必须修根因；若确需外部环境（如 Linux netns 仿真），须按专门的 integration harness/feature 显式组织并获用户同意，不得随手 `#[ignore]` 糊弄通过。
- **禁止在生产代码里用 `cfg!(test)` / `#[cfg(not(test))]` 分叉逻辑或开后门**：生产路径与测试路径必须运行同一套真实逻辑，通过显式 trait/依赖注入隔离 I/O，而非条件编译作弊。
- **禁止空断言、弱化断言或篡改预期值迎合错误实现**：每条测试必须断言可观察的真实状态、字节输出或错误变体。
- 请修正根因或重写为真实有效的测试后再继续。
