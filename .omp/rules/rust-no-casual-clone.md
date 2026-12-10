---
description: "审计每一处 .clone()，禁止随意克隆与热路径堆拷贝"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
repeatMode: always
astCondition:
  - '$E.clone()'
---

刚刚写入了 `.clone()` 调用。FluxLink 严禁为应付借用检查器而随意 `.clone()`，请立刻核对刚才的每一处 `.clone()`：

## 核对清单
1. **能否改为借用或移动所有权？** 函数入参优先接受 `&T`、`&[u8]`、`&str`、`impl AsRef<[u8]>` 或直接转移所有权，而不是克隆传值。
2. **是否为 `Copy` 类型？** 若类型实现 `Copy`（如 `SocketAddr`、整数、小标量），直接按值复制或用 `.copied()`，禁止 `.clone()`。
3. **是否为 `Arc` / `Rc` / `bytes::Bytes`？** 引用计数句柄请改用显式 `Arc::clone(&x)` / `Bytes::clone(&x)`，明确区分 O(1) 引用计数递增与深拷贝（`clippy::clone_on_ref_ptr = "deny"`）。
4. **是否在数据面 / 收发热路径？** `fluxlink-sock`、`fluxlink-relay`、`fluxlink-path`、`fluxlink-xfer` 的收包、转发、编解码与校验热路径禁止对 `Vec`、`String`、`HashMap` 做堆拷贝 `.clone()`；改用切片借用、`Cow<'_, T>`、预分配缓冲区复用或 `bytes::Bytes` 零拷贝。
5. 若该处 `.clone()` 经核查确不可避免且不在热路径，保持简洁即可；否则请立即重构消除。
