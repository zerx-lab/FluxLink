---
description: "改动 wire format、编号、ticket claims、协议上限或公开 session 规则时，规范、向量、要求与测试必须同步变更"
scope: "tool:edit(**/crates/fluxlink-proto/src/**), tool:write(**/crates/fluxlink-proto/src/**), tool:edit(**/crates/fluxlink-path/src/**), tool:write(**/crates/fluxlink-path/src/**), tool:edit(**/crates/fluxlink-xfer/src/**), tool:write(**/crates/fluxlink-xfer/src/**)"
interruptMode: never
repeatMode: after-gap
condition:
  - 'b"fluxlink-[a-z-]+-v\d+"'
  - '=\s*0x464C_[0-9A-Fa-f]{4}\b'
  - '(?m)^\s*[A-Z]\w*\s*=\s*0x[0-9A-Fa-f]{2},'
  - '\bpub const [A-Z0-9_]+:\s*Self\s*=\s*Self\('
  - '\bpub const (?:HOST_SPEC_VERSION|PROTOCOL_VERSION|TERMINAL_[A-Z_]+|(?:MAX|MIN)_[A-Z_]+|[A-Z_]+_WIRE_LEN)\s*:'
  - '\.put_(?:u8|u16|u32|u64|i64|slice)\s*\('
  - '\btake_(?:u8|u16|u32|u64|i64|array|str|domain|len_prefixed)\b'
  - '\bfn (?:encode|decode|transcript|canonical_sign_bytes|validate_window|responder_app_id|reconcile|admit_resource)\b'
  - '\bpub (?:async )?fn (?:open_bi|accept_bi|send_datagram|read_datagram|content|renew|finish)\b'
---

本次改动可能触及其他软件依赖的协议面。先判断是否真的改变了对外行为：wire format、编号、ticket claims、上限、接受或拒绝的条件、公开 session 方法的约束。纯重构、注释和内部变量不受此门禁约束，继续即可。

## 改变了对外行为时，同一次变更必须包含

1. **登记表**：编号、名称或状态变化写入 `docs/10-protocol-specification.md` 中对应的 `<!-- registry:… -->` 表。已分配的编号永不改义、改名或复用；退役后标为 `保留`。
2. **Conformance 测试向量**：新的编码或拒绝条件在 `crates/fluxlink-proto/tests/conformance/cases.rs`（range 请求与响应、可用性 datagram 和续期消息在 `crates/fluxlink-xfer/tests/conformance/cases.rs`）增加样例，再依次运行两个生成器。已发布的字节不得修改：新格式使用新目录和新的 domain prefix。
3. **要求条目**：宿主可观察的规则在 `docs/10` 或 `docs/11` 的 `<!-- requirements -->` 表中有编号，并写明谁能强制。做不到强制的，不得写成“协议保证”。
4. **测试**：每条由库强制的规则有一个去掉实现就会失败的测试，并在“验证”列写出函数名。
5. **未决问题**：解决了 `docs/10` 未决问题表中的条目就更新它；引入了新的限制或未覆盖的攻击就登记它。
6. **版本**：旧端点会误解新行为时，提高 `HOST_SPEC_VERSION`，并说明控制面 `minSpec` 如何过渡。只增加旧端点能安全拒绝的编号时，不必提高。

## 不变的底线

- 授权相关输入（ticket、scope、claims、policy）遇到未知值必须拒绝；扩展点（流类型、错误码、JSON 字段）遇到未知值必须容忍，不得断开 session 或惩罚 peer。
- ticket、policy envelope、receipt 与 Relay 帧的 wire format 被已部署的 Relay 使用，不得就地修改。
- 控制面有对应规则时，指出 FluxCloud 中需要同步修改的位置。

核对命令：`cargo nextest run -p fluxlink-proto --test registry --test conformance` 与 `cargo nextest run -p fluxlink-xfer --test conformance`。系统性复查使用 `/protocol-review`。
