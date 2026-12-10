---
description: "FluxLink 默认严禁任何 unsafe 代码；确有不可替代系统边界须先获用户书面豁免"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: always
repeatMode: always
condition:
  - '\bunsafe\s*\{'
  - '\bunsafe\s+(?:fn|impl|trait|extern)\b'
  - '\bunsafe\s*\('
  - '#!?\[(?:allow|warn)\s*\([^)]*\bunsafe_code\b'
---

FluxLink 根 `Cargo.toml` 将 `unsafe_code = "forbid"` 设为全仓默认编译期门禁，所有核心 crate（`proto`/`sock`/`relay`/`path`/`xfer`/`rv`）必须保持 100% 零 `unsafe`。

## 必须这样做
1. 先排查标准库与已批准安全依赖（`socket2`、`noq-udp`、`netdev`、`bytes` 等）的语义等价安全接口，不得在纯 Rust 数据处理或可用安全 API 解决的场景使用 `unsafe`。
2. 禁止自行添加 `#[allow(unsafe_code)]`、降级 `unsafe_code` 或绕过 `unsafe_op_in_unsafe_fn` / `clippy::undocumented_unsafe_blocks`。
3. **如确存在无语义等价安全替代的极特殊 OS/FFI 边界**：
   - 必须先停止编辑并向用户说明原因、范围与替代方案调研，**取得用户明确书面批准后**方可实施；
   - 获批后须隔离到最小独立模块，局部覆写为 `deny(unsafe_code)` + 单点 `#[allow(unsafe_code, reason = "...")]` + 紧邻的完整 `// SAFETY:` 论证 + 平台 `#[cfg(...)]` + RAII 所有权；
   - 同步把豁免坐标登记到 `.omp/RULES.md` 的「已批准 `unsafe` 豁免表」。
