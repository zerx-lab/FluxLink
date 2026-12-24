# FluxLink 一致性向量

`v1/` 里的文件给出宿主规范 v1 的确定性字节样例。其他软件用它们核对自己的编码、解码与拒绝行为，不必运行 FluxLink，也不必连接社区。

## 文件

| 文件 | 内容 |
|---|---|
| `ticket.txt` | 能力票据 v2：直连、续票、经中继、跨应用声明，以及应拒绝的票据 |
| `policy-envelope.txt` | 策略信封 v2：完整快照、增量，以及只吊销响应方应用的策略 |
| `receipt.txt` | 传输回执 v3：正常、中止、未使用、无法连接、补签 |
| `content-id.txt` | 内容标识：BLAKE3 根哈希加长度 |
| `peer-registration.txt` | 登记节点公钥时的持钥证明 |
| `range-request.txt` | P2SP 流的类型字节与范围请求 |
| `range-response.txt` | 范围请求的 Bao 应答 |
| `availability.txt` | 可用性数据报 `FLA1` |
| `renewal.txt` | 续票的请求与答复 |

## 需要通过哪些

直接使用 FluxLink 库的软件已经由库的测试覆盖，只需核对自己实现的部分，通常是 `peer-registration.txt`。

自行实现协议的软件按角色核对。“解码”包括拒绝全部 `reject` 样例，“编码”只需要 `accept` 样例：

| 文件 | 只下载 | 还上传 |
|---|---|---|
| `ticket.txt` | 解码 | 解码 |
| `policy-envelope.txt` | 解码 | 解码 |
| `receipt.txt` | 编码 | 编码 |
| `content-id.txt` | 编码 | 编码 |
| `peer-registration.txt` | 编码 | 编码 |
| `range-request.txt` | 编码 | 编码、解码 |
| `range-response.txt` | 解码 | 编码、解码 |
| `availability.txt` | 不需要 | 发送时编码，接收时解码 |
| `renewal.txt` | 编码、解码 | 编码、解码 |

端点只转交票据，不签发票据和策略，所以不需要编码它们。只下载的软件仍会遇到对方打开的流：一律重置，不必解码其中的请求。

## 格式

UTF-8 文本，按行读取：

- `#` 开头的行是注释，空行分隔样例。
- 其余每行是 `键 = 值`，在第一个 `=` 处分开，再去掉两侧空白。值可以为空。
- 换行可能是 LF 或 CRLF，取决于检出方式。
- 每个样例以 `case = 名称` 开头，名称在文件内唯一。
- 字节串是小写十六进制，整数是十进制。多字节整数在线上一律为大端。

通用的键：

| 键 | 含义 |
|---|---|
| `expect` | `accept` 或 `reject` |
| `bytes` | 完整编码；在 `peer-registration.txt` 中是被签名的文本 |
| `signing_seed` | 签名用的 Ed25519 私钥种子，32 字节 |
| `verify_key` | 验证签名用的 Ed25519 公钥 |
| `signature` | 64 字节签名 |
| `refused_at` | FluxLink 在哪一步拒绝，仅供定位问题 |

`refused_at` 的取值：

| 值 | 含义 |
|---|---|
| `decode` | 字节不成形：截断、多余字节、未知标签或保留编号。在 `renewal.txt` 中也包括没有类型字节的流 |
| `fields` | 结构正确、签名有效，但字段违反规则 |
| `signature` | 签名与内容或公钥不符 |
| `claims` | 票据有效，但跨应用声明不合法 |
| `kind` | 流类型未知。在 `range-request.txt` 中也包括在类型字节之前就结束的流 |
| `request` | 范围请求不合法 |
| `response` | 应答不能证明所请求的数据，或者长度不对 |
| `binding` | 数据报属于其他内容或来源映射 |

**私钥种子是公开的测试数据。不得信任这些公钥，也不得把种子用于真实设备或签发方。**

## 怎样核对

对每个 `expect = accept` 的样例，核对上表中你的角色需要的方向：

1. 用列出的字段编码，结果与 `bytes` 逐字节相同。签名是确定性 Ed25519（RFC 8032），用 `signing_seed` 可以重现。
2. 解码 `bytes`，得到列出的全部字段，并且验签通过。

需要解码的文件中，每个 `expect = reject` 的样例都必须拒绝。不要求在同一步拒绝，也不要求错误文本相同，但不得崩溃，也不得使用其中的任何字段。

遇到不认识的文件、键或 `expect` 值时，应当报错，不要跳过。

## 各文件的补充说明

- **`ticket.txt`**：样例的有效期是固定的过去时刻，核对时不要与当前时间比较。`relay_target` 决定后面出现哪些键：`direct` 没有，`rv` 有 `rv_id`，`peer` 有 `relay_pk` 和以空格分隔的 `static_endpoints`。`binding = none` 表示不绑定内容，`binding = content` 时后面有 `root_hash`、`total_bytes` 和 `mapping_id`。`responder_app_id` 不单独编码：范围是 `P2SP` 时由 `app_id` 与 `app_claims` 推出，其他范围一律等于 `app_id`。`one-byte-over-16-kib` 除长度外全部合法。`small-order-key` 与 `non-canonical-signature` 要求严格验签：拒绝小阶公钥，也拒绝不小于群阶的 `s`。`experimental-scope` 只要求能够解码和验签：中继会转发它，而不认识该范围的端点必须拒绝使用。
- **`policy-envelope.txt`**：`base_sequence = none` 表示完整快照。条目从 0 编号，`entry_N` 是“动作 对象 参数”，`reason_N` 是理由。动作是 `revoke`（吊销）或 `clear`（解除）。对象及参数是：`everything`（全局停用，无参数）、`content 根哈希 长度`、`peer 公钥`、`app 编号`、`signing-key 名称`、`mapping 编号`、`ticket 编号`、`relaying`（一切中继，无参数）。有效期最长 60 秒，由样例覆盖。当前时间、序号先后与增量衔接取决于接收方的状态，不在样例范围内。`refuses_ticket` 不属于信封，它指向 `ticket.txt` 中的样例：在 `issued_at` 这一刻装入这份策略之后，端点必须以 `PolicyDenied` 拒绝那张票据。该策略只吊销响应方的应用，因此端点必须同时核对 `app_id` 与 `responder_app_id`。
- **`receipt.txt`**：`ticket` 指向 `ticket.txt` 中的同名样例。回执必须与那张票据的双方、应用和内容一致。终止码是 `OK_UNUSED` 或 `ERR_UNREACHABLE` 时，`verified_bytes` 与 `sent_bytes` 都必须为 0。违反这两条规则的样例，`refused_at` 都是 `fields`。`content = none` 表示没有内容，`content = present` 时后面有 `root_hash` 和 `total_bytes`。`terminal_code = none` 表示没有终止码，否则是 1 至 64 个可见 ASCII 字符（`0x21` 至 `0x7E`）。
- **`content-id.txt`**：内容的第 `i` 个字节等于 `i mod 251`，长度为 `total_bytes`。`root_hash` 就是整个内容的标准 BLAKE3 哈希。
- **`peer-registration.txt`**：`bytes` 是以 LF 分隔、末尾没有换行的六行文本。请求体中的签名用标准 Base64，不是十六进制。控制面用已登录的账号与设备重建这段文本，并要求时间戳与服务器时间相差不超过 300 秒。
- **`range-request.txt`**：第一个字节是流类型，其后 53 字节是范围请求。`refused_at = kind` 时，以 `0x464C0006` 重置该流，但会话必须继续可用。请求的内容还必须等于当前票据绑定的内容，这取决于会话，不在样例范围内。
- **`range-response.txt`**：内容与 `content-id.txt` 用同一规则生成。`start_group` 与 `group_count` 是所请求的区间，其余请求字段见 `range-request.txt`。解码后必须恰好得到这一区间的内容。
- **`availability.txt`**：`root_hash`、`total_bytes` 与 `mapping_id` 来自当前票据，被拒绝的数据报可能写着别的值。`ranges` 是以空格分隔的“起始组-结束组”，不含结束组；为空表示什么都没有。拒绝时忽略这一个数据报，会话继续。序号是否过期取决于接收方的状态，不在样例范围内。
- **`renewal.txt`**：每个样例是一条单向流的全部内容，第一个字节是类型。`message = renew` 携带 `ticket.txt` 中名为 `ticket` 的票据，用来接替名为 `replaces` 的票据：两者只有 `ticket_id`、`issued_at` 和 `expires_at` 不同，`audit_trace_id` 保持不变。`message = renewed` 是答复，`ticket_id` 是新票据的编号，`code = 0` 表示接受。`refused_at = kind` 只表示类型未知：忽略这条流，会话继续。`refused_at = decode` 是对方的协议错误，没有类型字节的流也一样：必须以 `PolicyDenied`（`0x464C0003`）关闭会话。

会话建立时的 32 字节确认值没有样例：它由 TLS 导出器算出，每条连接都不同。

## 版本与变更

- 规范版本 1 发布之前，`v1/` 的样例仍可能改变。
- 发布之后，样例不会修改，也不会删除。同一目录只会增加样例。
- 编码改变时，新格式放进新目录，旧目录保留。
- 文件由代码生成，不要手工编辑。第二个生成器读取 `ticket.txt`，所以按这个顺序运行：

```sh
cargo run -p fluxlink-proto --example conformance
cargo run -p fluxlink-xfer --example range-conformance
```

生成器拒绝覆盖与代码不一致的已有样例。测试会逐项比较文件与代码，文件缺失、样例多余或字节不同都会失败：

```sh
cargo nextest run -p fluxlink-proto -p fluxlink-xfer vectors
```

通过这些向量只说明字节处理一致，不说明软件遵守了共享同意、回执或撤销等规则。那些要求见 [`docs/11-host-integration.md`](../docs/11-host-integration.md)。
