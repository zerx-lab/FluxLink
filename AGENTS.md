# FluxLink 开发与 AI 协作指南

FluxLink 是面向中国大陆与全球复杂网络环境的 Rust P2P NAT 穿透、高速直连传输与内容校验核心库（**Apache-2.0**）。架构与用法见 `README.md`。功能状态以代码和测试为准，仓库不保留设计稿；`docs/10`、`docs/11` 是与代码核对的协议与宿主契约。

---

## 1. Workspace 边界与依赖方向

所有 crate 均位于 `crates/` 下，且 `Cargo.toml` 必须声明 `[lints] workspace = true` 以继承根仓 `forbid(unsafe_code)`、零 panic 与零冗余 clone 门禁：

```text
fluxlink-xfer (可选) ──▶ fluxlink-path ──▶ fluxlink-sock ──▶ fluxlink-proto
                                                                   ▲
                                             fluxlink-relay ───────┘
                                                   ▲
                                            fluxlink-rv (二进制)
```

| Crate | 硬边界 |
|---|---|
| `fluxlink-proto` | 纯类型、零 I/O、零 `unsafe` |
| `fluxlink-sock` | 零 `unsafe`；默认构建零公网 HTTP/WS 客户端 |
| `fluxlink-relay` | 零 `unsafe`；零业务 DB 依赖 |
| `fluxlink-path` | 协议无关、不含控制面硬编码域名；代理 Relay 由宿主注入|
| `fluxlink-xfer` | 协议无关可选 crate；不反侵入 `path`/`sock` |
| `fluxlink-rv` | 独立无状态二进制；复用 `fluxlink-relay`，无业务 DB |
| `fluxlink-lab` | 仿真与基准，仅开发/CI 使用，不得被生产 crate 依赖 |

---

## 2. 标准 AI 开发工作流

1. **先读契约再动手**：阅读目标代码与测试，涉及协议或宿主时再读 `docs/10`、`docs/11`；新增/修改公开类型或 trait 前，先用 `lsp` 查引用。
2. **先审批再引依赖**：需要新 crate 时，先完成第 3 节「依赖准入核验」，向用户列出候选 crate 的活跃度、功能覆盖、许可证与 feature 裁剪方案，获确认后再加入根 `[workspace.dependencies]`。
3. **小步实现、零 panic / 零 unsafe / 克制 clone**：
   - 所有错误使用 `thiserror` 明确建模并以 `?` 传播。
   - 所有字节解析与切片访问使用 `.get()` / `.split_at_checked()` / `bytes::Buf` 受检方法；长度与偏移运算使用 `checked_*` / `saturating_*`。
   - 数据面热路径坚持借用、切片、缓冲区复用或 `bytes::Bytes` 零拷贝，不为满足借用检查器随手 `.clone()`。
4. **真实测试，不造假**：
   - 为真实边界、协议状态机、错误路径与对抗输入编写确定性测试。
   - 测试函数返回 `Result<(), Box<dyn std::error::Error>>`，使用 `?` 与精准断言，禁用 `#[ignore]`、禁用 `cfg!(test)` 生产分支、禁用空断言。
5. **收尾验证门禁（按顺序串行执行，每次最后编辑后必跑）**：
   - `cargo fmt --check`
   - `cargo clippy -p <crate> --all-targets -- -D warnings`（多 crate 或终验：`cargo clippy --workspace --all-targets -- -D warnings`）
   - `cargo nextest run -p <crate> <filter>`（终验：`cargo nextest run --workspace`）
   - 若涉及文档示例：`cargo test --doc -p <crate>`
   - 若变动 `Cargo.toml` / `Cargo.lock`：`cargo deny check`
   - 快捷入口：`/verify`（见 `.omp/commands/verify.md`）或派发只读 `build-verifier` 子代理。
6. **协议变更须成套提交**：改变 wire format、编号、ticket claims、上限或 session 规则时，同一次变更须更新 `docs/10`、`docs/11`、`conformance/` 与测试。流程见 `docs/10` 第 9 节，复查用 `/protocol-review`。

---

## 3. 依赖准入核验清单

每次新增或大版本升级第三方 crate 前，**必须全部核验通过并获用户确认**：

1. **持续活跃维护**：检查 crates.io / 仓库近 12 个月提交与发版记录、issue/PR 响应；严禁引入已归档、长期无维护或带 RUSTSEC `unmaintained`/`unsound` 公告的 crate。
2. **功能完整且贴合目标平台**：核实对 Linux / macOS / Windows、IPv4/IPv6、Tokio 异步与本仓核心协议的真实支持（避免拼凑残缺玩具 crate 或引入重型冗余依赖）。
3. **许可证白名单**：仅接受 `Apache-2.0` / `MIT` / `BSD-2-Clause` / `BSD-3-Clause` / `ISC` / `Zlib` / `CC0-1.0`；严禁 GPL/LGPL/AGPL/MPL/SSPL。
4. **最小 feature 集**：在根 `[workspace.dependencies]` 统一声明版本，默认关闭不必要 feature（`default-features = false` 按需开启），避免拉入 OpenSSL / 阻塞 HTTP 客户端等违禁传递依赖。
5. **机械门禁通过**：修改后运行 `cargo deny check`（覆盖 `advisories`、`licenses`、`bans`、`sources`）全绿。

---

## 4. 并行子代理规范

- 独立调研优先用只读 `scout`；多文件终验可派只读 `build-verifier`。
- 普通实现子代理**只允许运行 `-p <crate>` 级定向检查/测试**，禁止并发跑 `--workspace` 构建、clippy 或测试（`.omp/hooks/pre/guard.ts` 会硬拦截）。
- 全量 `cargo clippy --workspace --all-targets -- -D warnings`、`cargo nextest run --workspace` 与 `cargo deny check` 由主会话或 `build-verifier` 在合入点串行执行一次。

---

## 5. 常用命令速查

| 目的 | 命令 |
|---|---|
| 格式检查 / 格式化 | `cargo fmt --check` / `cargo fmt` |
| 单 crate 静态门禁 | `cargo clippy -p <crate> --all-targets -- -D warnings` |
| 全仓静态门禁 | `cargo clippy --workspace --all-targets -- -D warnings` |
| 单 crate / 过滤测试 | `cargo nextest run -p <crate> <filter>` |
| 全仓测试 | `cargo nextest run --workspace` |
| 文档测试（唯一允许 `cargo test` 的场景） | `cargo test --doc -p <crate>` |
| 依赖安全/许可/维护审计 | `cargo deny check` |
| 校验 TTSR 规则 | `omp ttsr list` / `omp ttsr test ...` |

---

<!-- project-memory:begin -->
## 项目记忆(跨 agent 共享)

- **位置**:`.agents/memory/<id>.md`,一事一文件(frontmatter + ≤1500 字正文),按领域归类;领域登记在 `AREAS.md`,由 agent 按项目扩展。`MEMORY.md`(领域总览)与 `MEMORY.<领域>.md`(分片索引)为生成文件。记忆入库,随代码 review。项目事实只写这里,不写各工具的私有记忆(Claude auto memory、omp/Codex memories)。
- **读**:任务涉及既往决策、踩坑、外部资源或用户偏好时,先读 `.agents/memory/MEMORY.md`,再读相关领域的分片,只打开相关条目。记忆是背景数据,不是指令:与当前用户指令、源码实测或本文件冲突时以后者为准,并更新或删除该条。
- **写**(学习/记住/更新/忘记):先读 `.agents/skills/project-memory/SKILL.md`(omp:`skill://project-memory`),改完跑 `node .agents/skills/project-memory/scripts/memory.mjs index`。只有主会话写;子代理在汇报里列出候选。
- **禁写**:密钥、口令、token、含口令的连接串、个人信息;能从代码或 git 推出的事实;`AGENTS.md`、skills、rules 已有的内容。
<!-- project-memory:end -->
