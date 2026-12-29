---
area: docs
type: preference
status: active
summary: 中文文档里的技术术语不要过度翻译,与代码和 API 字段用同一个英文写法
created: 2026-12-29
verified: 2026-12-29
anchors:
  - docs/10-protocol-specification.md### 2. 角色与术语
---
有代码标识或业界通用英文的概念写英文:ticket、session、peer、Relay、Rendezvous、Origin、range、policy、receipt、announce、helper、claims、scope、datagram。中文里本来就自然的词保留:宿主、控制面、端点、打洞、吊销、错误码、握手、代取。
**Why**:用户指出“票据、中继、会合、对端、撮合”这类译法过度翻译,读者要在中文词和代码标识之间来回换算。
**How to apply**:写或 review 任何中文描述时检查;新术语先登记到 docs/10 第 2 节。`docs/10`、`docs/11` 登记表的表头、状态词和级别词由 `registry.rs` 逐字核对,不要改。
