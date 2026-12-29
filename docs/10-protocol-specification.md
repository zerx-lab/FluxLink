# 10 · 协议规范：编号、消息格式与版本规则

本文规定 FluxLink 社区里所有端点共同遵守的规则：ticket 授权什么、每个编号的含义、消息的 wire format、遇到未知值怎么办，以及协议怎样变更。读者是准备让自己的软件加入社区的开发者，不需要事先了解本仓库。

- 接入步骤、控制面接口和宿主的义务见 [11 · 宿主接入规范](11-host-integration.md)。
- 可以直接核对的字节样例见 [`conformance/`](../conformance/README.md)。
- 本文描述**宿主规范版本 1**，对应库常量 `fluxlink_proto::registry::HOST_SPEC_VERSION`。

直接使用 FluxLink 库的软件不必自己实现第 5 节的格式，但仍要遵守其余各节。不使用库的软件必须实现第 5 节，它能支持哪些功能见第 11 篇。

---

## 1. 约定

- **用词**：“必须”“不得”“应当”“可以”按 RFC 2119 与 RFC 8174 解释。
- **数字**：不带前缀的是十进制，`0x` 开头的是十六进制。“B” 指字节。
- **不在本文范围内**：Relay 帧、Rendezvous 控制消息和协同穿透信令。它们由库处理，宿主看不到。因此不使用库的端点只能建立直连。
- **本文与代码**：第 4 节带标记的编号表由测试与代码双向核对。wire format 以 `conformance/v1/` 的样例为准。如果发现本文、样例与代码不一致，请当作缺陷报告，不要自行挑选一种解释。

---

## 2. 角色与术语

| 角色 | 做什么 |
|---|---|
| 宿主 | 集成 FluxLink 的软件，例如下载器。用`app_id` 区分 |
| 端点 | 宿主在一台设备上的运行实例。它用一对 Ed25519 密钥证明身份，32 B 公钥就是 peer ID |
| 控制面 | 管理账号、内容目录、policy 与匹配的服务。公共社区的控制面是 FluxCloud |
| 签发方 | 控制面中持有签名密钥的部分。它签发 ticket 和 policy |
| Rendezvous / Relay 节点 | 帮助两个端点找到对方，必要时转发加密的数据包。它看不到文件的字节，但会收到完整的 ticket，因此知道文件的哈希、长度和 mapping，以及双方的 peer ID 和应用 |
| 运营者 | 管理控制面的人。他审核目录、发布吊销、关联应用 |

术语与代码和 API 字段使用同一个英文写法，例如 ticket 对应 `ticketId`，mapping 对应 `mappingId`。

| 术语 | 含义 |
|---|---|
| 内容 | 不可变的文件，由 BLAKE3 根哈希与总长度标识 |
| mapping | 目录中“某个公开 Origin 提供的就是某个内容”这一关系，编号为 16 B。同一内容可以有多条 mapping，它们分别审核、分别吊销 |
| ticket | 签发方签名的短期许可，只对两个指定的公钥有效 |
| policy | 签发方签名的吊销清单。它很快过期，使用社区期间必须持续更新 |
| session | 两个端点之间通过 ticket 校验的一条 QUIC 连接。续期之后仍是同一个 session |
| 匹配（match） | 控制面把一个发起方与一个响应方配成一对，并签发 ticket。每一对都有自己的`audit_trace_id`，续期时不变 |
| 传输 | 凭一次匹配进行的一次内容交换。续期之后仍是同一次传输 |
| 发起方（initiator）、响应方（responder） | ticket 中的两个角色。发起方请求匹配并发起连接，响应方接受连接 |
| receipt | 端点签名的陈述：它凭一张 ticket 收到并验证了多少字节，发出了多少字节。ticket 没有用上时，两个数都是 0 |
| 关联应用 | 运营者已关联的两个不同应用。双方端点都声明接受之后，它们的用户才会互相协助 |
| peer | 对某个端点而言，session 另一端的端点。peer ID 就是它的 32 B 公钥 |
| Origin | 公开提供文件的原始服务器或地址，例如 HTTP 下载站 |
| range | 内容中的一段连续字节，在 `P2SP` 中以 16 KiB 的 group 为单位 |
| announce | 端点向控制面上报自己在线、持有哪些内容和愿意提供多少带宽 |
| 代取（assist） | 另一台设备替请求方访问 Origin，边收边转交。请求方（requester）是发起方，提供帮助的设备叫 helper，是响应方 |
| claims | ticket 中随 scope 变化的附加字段 `app_claims` |

---

## 3. ticket 授权什么

每张 ticket 都只授权**两个指定的公钥**在**最多 300 秒**之内使用。一张 `P2SP` 或 `ASSIST` ticket 连同它续期后的 ticket，合计只能用于**一次传输**（3.1 节）。ticket 还规定最多使用哪一个 Relay、可以转发多少字节，以及打洞的探测预算。ticket 里的“app scope”决定这个 session 能做什么：

| scope | 授权的事情 | session 里可以出现的数据 | 内容绑定 | `app_claims` |
|---|---|---|---|---|
| `P2SP` | 社区中的两个端点交换 ticket 写明的那一份内容 | 只有 4.2 节登记给 `P2SP` 的流，以及 5.8 节的可用性 datagram | 必须有 | 空，或响应方的 app ID（5.3 节） |
| `DEVICE_LINK` | 同一用户的两台设备互相通信。传什么由宿主决定 | 宿主自定义的双向流与 datagram（3.2 节） | 不得有 | 库不解释，由宿主校验。社区签发的最长 256 B |
| `MESH` | 私有网络中的两个节点互相通信 | 同上 | 可选 | 同上 |
| `PRIVATE_DIST` | 在私有群组内分发 | 同上 | 可选 | 同上 |
| `ASSIST` | 响应方替发起方向 Origin 读取 ticket 写明的那一个资源，边收边转交 | 只有 4.2 节登记给 `ASSIST` 的流，没有 datagram | 不得有 | Assist claims（5.3 节） |

`P2SP` ticket**不**授权以下事情：

- 传输其他内容，或者以另一条 mapping 的名义传输同一内容。
- 传输宿主自己的消息。库的通用流与 datagram 接口在 `P2SP` session 上直接报错。
- 把内容标为“已验证”。ticket 只说明目录允许分发，不说明文件安全。
- 把许可转给别人。换一个公钥，ticket 就无效。

`ASSIST` ticket 另外**不**授权以下事情：

- 读取另一个资源。ticket 只含资源的哈希，由 helper 的宿主核对，见 [11 第 3.12 节](11-host-integration.md)。
- 让响应方向发起方要数据。
- 经 Relay 传输文件。Relay 只用于握手和协调打洞。
- 证明数据正确。代取的数据来自 peer，ticket 里没有可以核对它的哈希。

### 3.1 一次匹配，一次传输

以下规则适用于 `P2SP` 与 `ASSIST` ticket，按 audit trace ID 计算，不按 ticket ID：

- 端点第一次使用 session 的内容时，就**占用**了 audit trace ID。打开或接受第一条 4.2 节的流、收发可用性 datagram，都算使用内容。用来出示 ticket 的那条流（5.6 节）不算。
- 占用之前，可以用同一张 ticket 重新连接，例如换一个地址，或者重新接入 Relay。
- 占用之后，双方都必须拒绝用同一 audit trace ID 建立另一个 session，无论对方出示哪一张 ticket。此前已经建立的其他 session 也不得再使用内容。接入 Relay 不受影响。
- 双方都必须记住占用过的 audit trace ID，直到其中最晚的一张 ticket 到期。进程重启之后也不例外。
- 传输中断后，不能用原来的 ticket 继续。宿主先交 receipt，再请求新的匹配。

没有这些规则，修改过的端点可以先用同一次匹配留下几份空 receipt，再用它下载整个文件。真正的 receipt 就无法入账。

### 3.2 自己的设备之间的通用通道

**协议只负责打洞和提供经过认证、加密的通道，上面传什么由宿主决定。** 聊天、文件或其他用途都不需要登记。`P2SP` 与 `ASSIST` 是受审计的特例：它们限定 session 里能出现的数据，并要求 receipt。

`DEVICE_LINK` session 按以下规则使用：

- 双方可以随时打开双向流、发送 datagram。流的开头没有 4.2 节的类型字节，格式由宿主定义。`P2SP` 与 `ASSIST` 的内容接口在这种 session 上报错。
- session 经 Relay 时同样可以使用，受 ticket 的 Relay 配额限制。
- 一张 ticket 可以先后建立多个 session。3.1 节的“占用”不适用。
- 没有 receipt，控制面也不催交。
- 双方必须是同一个应用。端点仍然检查签名、有效期、双方公钥和 policy。节点、应用、ticket 公钥或 ticket 被吊销时，session 立即结束。

社区只在同一账号的设备之间签发 `DEVICE_LINK` ticket，不签给陌生人：陌生人之间不受限制的通道无法审计。

---

## 4. 编号登记

已分配的编号永远保持原来的名称和含义。停用的编号改为“保留”，不会改作他用。分配方法见第 9 节。

### 4.1 app scope

ticket 中的 `u16` 字段 `app_scope`。

<!-- registry:app-scope -->
| 编号 | 名称 | 状态 | 说明 |
|---|---|---|---|
| 0 | – | 保留 | 无效，解码时拒绝 |
| 1 | `P2SP` | 已分配 | 社区成员交换 ticket 写明的内容 |
| 2 | `DEVICE_LINK` | 已分配 | 同一用户的两台设备之间的通用通道，见 3.2 节 |
| 3 | `MESH` | 已分配 | 私有网络节点之间的 session |
| 4 | `PRIVATE_DIST` | 已分配 | 私有群组内的分发 |
| 5 | `ASSIST` | 已分配 | 代取：响应方替发起方向 Origin 读取一个资源。双方是同一账号的设备，或是不同账号的社区成员，由 claims 中的种类区分。协议不限制谁可以请求，资格由控制面决定 |
| 6–0xFEFF | – | 未分配 | 端点必须拒绝 |
| 0xFF00–0xFFFE | – | 实验 | 只用于自己控制的封闭环境，在公共社区永远无效 |
| 0xFFFF | – | 保留 | 无效，解码时拒绝 |

### 4.2 流类型

`P2SP` 与 `ASSIST` session 中每条双向流的第一个字节。它告诉接收方怎样读后面的内容。每种类型只在一种 scope 中有效：

| 类型 | `P2SP` session | `ASSIST` session |
|---|---|---|
| `Range` | 有效 | 按未知类型处理 |
| `Fetch` | 按未知类型处理 | 有效，只能由发起方打开 |

<!-- registry:stream-kind -->
| 编号 | 名称 | 状态 | 说明 |
|---|---|---|---|
| 0x00 | – | 保留 | 永不分配，按未知类型处理 |
| 0x01 | `Range` | 已分配 | 请求 ticket 所写内容的一个 range，响应附带 proof。格式见 5.7 节 |
| 0x02 | `Fetch` | 已分配 | 请求 helper 读取连续的若干 block。格式见 5.9 节 |
| 0x03–0xDF | – | 未分配 | 按未知类型处理 |
| 0xE0–0xFE | – | 保留 | 永不分配。测试用它们检查接收方怎样对待未知类型 |
| 0xFF | – | 保留 | 永不分配，按未知类型处理 |

### 4.3 应用错误码

错误码是 `u32`，随 QUIC 的 RESET_STREAM、STOP_SENDING 或 CONNECTION_CLOSE 发出。所有编号都在 `0x464C0000`–`0x464CFFFF` 之间（`0x464C` 是 “FL” 的 ASCII 码），不会与其他协议冲突。错误码是**peer 的说法**，不是证据。

<!-- registry:error-code -->
| 编号 | 名称 | 状态 | 说明 |
|---|---|---|---|
| 0x464C0000 | – | 保留 | 不分配 |
| 0x464C0001 | `LocalDataChanged` | 已分配 | `ERR_LOCAL_DATA_CHANGED`：发送方发现自己的文件变了，因此停止提供。接收方放弃这条流，不得因此惩罚 peer |
| 0x464C0002 | `ContentRevoked` | 已分配 | `ERR_CONTENT_REVOKED`：policy 吊销了该内容，或者全局停用 |
| 0x464C0003 | `PolicyDenied` | 已分配 | `ERR_POLICY_DENIED`：没有授权，或者 policy epoch 过旧，或者应用、节点、ticket、密钥被吊销 |
| 0x464C0004 | `MappingRevoked` | 已分配 | `ERR_MAPPING_REVOKED`：ticket 中的 mapping 被吊销。同一内容的其他 mapping 不受影响 |
| 0x464C0005 | `Unavailable` | 已分配 | `ERR_UNAVAILABLE`：peer 没有这个 range，或者上传内存不足。请换一个来源 |
| 0x464C0006 | `Unsupported` | 已分配 | `ERR_UNSUPPORTED`：peer 没有实现这种流类型。只结束这条流，session 继续，不惩罚任何一方。本 session 内不再使用这种类型 |
| 0x464C0007–0x464C00FF | – | 未分配 | 按未知错误码处理 |
| 0x464C0100 | `OBSERVER_TIMEOUT` | 保留 | Rendezvous 节点关闭注册连接时使用，表示操作超时，不是 policy 拒绝。端点之间的 session 里不会出现 |
| 0x464C0101–0x464CFFFF | – | 未分配 | 按未知错误码处理 |

收到错误码后按下表处理。内容和 ticket 是否有效，始终以自己持有的 policy 为准。任何错误码都不得成为惩罚 peer 的理由。把它排到后面、稍后再试，不算惩罚。控制面判断一台设备是否真的提供数据时，也不看错误码，只看数据有没有送到，见 [11 第 3.11 节](11-host-integration.md)。

| 收到 | 处理 |
|---|---|
| `LocalDataChanged`、`Unavailable` | 放弃这条流，换一个来源。以后可以再试 |
| `Unsupported` | 放弃这条流。本 session 内不再使用这种类型 |
| `ContentRevoked`、`MappingRevoked`、`PolicyDenied` | 放弃这条流或这个 session，并取得最新 policy。policy 没有吊销相关对象时，可以重新匹配 |
| 未知错误码 | 与 `Unavailable` 相同 |

### 4.4 ticket flag

ticket 中的 `u16` 字段 `flags`。编号是位序号，0 是最低位。每一位都**增加**一项许可，因此出现未分配的位时必须拒绝整张 ticket。

<!-- registry:ticket-flag -->
| 编号 | 名称 | 状态 | 说明 |
|---|---|---|---|
| 0 | `ALLOW_RELAY_DATA` | 已分配 | 允许 Relay 转发 session 数据。没有它，Relay 只处理控制请求 |
| 1 | `ALLOW_REFRESH` | 已分配 | 允许在 session 进行中续期 ticket |
| 2 | `ALLOW_BIRTHDAY` | 已分配 | 允许为 Symmetric NAT 大量试探端口。公共社区目前不设置这一位 |
| 3 | `ALLOW_TCP_FALLBACK` | 已分配 | 允许受控地回退到 TCP 或企业代理 |
| 4 | `ALLOW_PEER_RELAY` | 已分配 | 允许经 Peer Relay 转发 |
| 5 | `ALLOW_ROLE_REVERSAL` | 已分配 | 允许由响应方发起连接。公共社区目前不设置这一位 |
| 6–15 | – | 未分配 | 置位即拒绝 ticket |

### 4.5 receipt terminal code

receipt 中的可选文本，说明一张 ticket 的结果。编号栏就是写入 receipt 的文本。命名规则：

- 没有 terminal code：传输正常结束。
- `OK_` 开头：没有出错。
- `ERR_` 开头：写明一种失败。

terminal code 是 1–64 个可见 ASCII 字符（`0x21`–`0x7E`），不符合时整份 receipt 无效。除下表之外，也可以写 4.3 节错误码的标签，例如 `ERR_POLICY_DENIED`。都不合适时写 `ERR_ABORTED`。

以后会增加新的 terminal code。不认识的 terminal code 只能保存和显示，不得解释。已分配的名称永远不会改名。

<!-- registry:terminal-code -->
| 编号 | 名称 | 状态 | 说明 |
|---|---|---|---|
| `OK_UNUSED` | `TERMINAL_UNUSED` | 已分配 | 本端在这张 ticket 下没有要过也没有发过数据，例如从未尝试连接，或者连上之后没有向 peer 要数据。没有人来连的响应方也写它。字节数和时长都是 0 |
| `OK_SENT_ONLY` | `TERMINAL_SENT_ONLY` | 已分配 | 发起方没有向响应方要过数据，但是向它发过。双方同时下载同一个文件时会出现。字节数仍是实际值 |
| `ERR_UNREACHABLE` | `TERMINAL_UNREACHABLE` | 已分配 | 本端尝试过连接，但没有建立 session，或者 peer 在传输开始之前就结束了 session。字节数和时长都是 0 |
| `ERR_ABORTED` | `TERMINAL_ABORTED` | 已分配 | 传输没有正常结束，例如任务被取消或连接断开。字节数仍是实际值 |
| `ERR_RECOVERED` | `TERMINAL_RECOVERED` | 已分配 | 进程丢失了状态，重启后补签。字节数只是下限，没有存过就写 0 |
| `ERR_STALLED` | `TERMINAL_STALLED` | 已分配 | peer 仍然在线，但是到时限为止没有回应本端的请求，之后也没有再送到数据。字节数仍是实际值 |
| `ERR_BAD_BLOCK` | `TERMINAL_BAD_BLOCK` | 已分配 | peer 的回复不完整，或者没有通过校验。此后送到正确的数据也仍写它。字节数只含通过校验的部分 |

### 4.6 代取 refusal code

helper 不能提供数据时，响应的第一个字节（5.9 节）。它只结束这一个请求，session 继续。它是**peer 的说法**，不得成为惩罚 peer 的理由。本表没有自动核对，修改时须对照 `fluxlink_proto::assist::RefusalCode`。

| 编号 | 名称 | 状态 | 说明 | 请求方的处理 |
|---|---|---|---|---|
| 0 | – | 保留 | 不是拒绝：后面是各 block 的数据 | 接收数据 |
| 1 | `NotDivisible` | 已分配 | Origin 不能只给出文件的一部分 | 本任务不再请这台设备 |
| 2 | `Changed` | 已分配 | Origin 给出的长度或版本与请求不同 | 本任务不再请这台设备。本机也发现 Origin 变化时，结束整个快照 |
| 3 | `OriginDenied` | 已分配 | Origin 拒绝这台设备访问 | 本任务不再请这台设备。其他 Origin 不受影响：链接可能绑定了 IP 地址 |
| 4 | `OriginBusy` | 已分配 | Origin 正在限流 | 按给出的时间等待，并降低整个任务对 Origin 的并发 |
| 5 | `OriginUnreachable` | 已分配 | 这台设备连不上 Origin | 稍后再试 |
| 6 | `Busy` | 已分配 | 这台设备没有内存接受新的请求 | 稍后再试 |
| 7 | `Policy` | 已分配 | 这台设备的规则或设置不允许，例如资源与 ticket 不符、地址不是公网地址 | 本任务不再请这台设备 |
| 8 | `Quota` | 已分配 | 用户允许的流量已经用完 | 按给出的时间等待。没有给出时，本任务不再请这台设备 |
| 9–255 | – | 未分配 | 仍然是拒绝，原因未知 | 与 `Busy` 相同 |

---

## 5. 消息格式

### 5.1 通用编码

- 整数一律为大端。`i64` 时间是 Unix 秒。
- `str` 是 `u32` 字节数加 UTF-8 文本，`bytes` 是 `u32` 字节数加原始字节。不合法的 UTF-8 是解码错误。
- 列表是 `u32` 个数加各项。解码时必须先用剩余长度核对个数，不得按声明的个数预先分配内存。
- tag 字节只能取列出的值，其他值无效。
- 消息必须恰好用完全部字节。截断和多余的字节都是错误。
- 签名消息由三部分依次组成：domain prefix、各字段、64 B 的 Ed25519 签名。被签名的正是签名之前的全部字节。domain prefix 是不带长度的 ASCII 文本，它防止一种消息的签名被拿去冒充另一种。
- 验签使用 Ed25519 的严格规则：拒绝 small-order 公钥，也拒绝不小于群阶的 `s`。空的 `key_id` 能够解码，但不对应任何公钥，因此验签失败。
- 接收方按自己的时钟检查生效与失效时间，接纳时不另加容差。接纳之后，库容忍本机时钟最多回拨 5 秒，但从不延后失效时间。FluxCloud 签发 ticket 和 policy 时，把生效时间写早 5 秒，以容忍略慢的时钟。
- 解码成功不代表可信。验签之前，除了用 `key_id` 挑选公钥，不得使用任何字段。

### 5.2 content ID

固定 40 B：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 32 | 整个文件的标准 BLAKE3 哈希 |
| 32 | 8 | 文件总长度，`u64` |

传输以 16 KiB 为一个 chunk group。group 从 0 编号，最后一个 group 可以不满。

### 5.3 capability ticket（版本 2）

| 顺序 | 字段 | 类型 | 含义 |
|---|---|---|---|
| 1 | domain prefix | 18 B | `fluxlink-ticket-v2` |
| 2 | `key_id` | `str` | 签发密钥的名称 |
| 3 | `version` | `u8` | 固定为 2 |
| 4 | `ticket_id` | 16 B | ticket ID |
| 5 | `audit_trace_id` | 16 B | audit trace ID。每次匹配一个新值，续期沿用原值。它关联签发记录、Relay 日志与 receipt |
| 6 | `app_id` | `u32` | **发起方**的 app ID，不得为 0 |
| 7 | `policy_epoch` | `u64` | 签发时的 policy epoch |
| 8 | `flags` | `u16` | 4.4 节的 flag |
| 9 | `initiator_pk` | 32 B | 发起方公钥 |
| 10 | `responder_pk` | 32 B | 响应方公钥，不得与发起方相同 |
| 11 | `relay_target` | tag 加内容 | `0`：Rendezvous / Relay 节点，后接 `str` 名称。`1`：Peer Relay，后接 32 B 公钥和地址列表。`2`：只允许直连，后面没有内容 |
| 12 | `relay_instance` | 16 B | Relay instance ID |
| 13 | `binding` | tag 加内容 | `0`：没有。`1`：后接 40 B content ID 和 16 B mapping ID |
| 14 | `relay_quota_bytes` | `u64` | Relay 最多转发的字节数 |
| 15 | `punch_budget` | `u16` | 打洞最多探测的目标数 |
| 16 | `issued_at` | `i64` | 生效时间 |
| 17 | `expires_at` | `i64` | 失效时间。到这一秒时 ticket 已经无效 |
| 18 | `app_scope` | `u16` | 4.1 节的 app scope |
| 19 | `app_claims` | `bytes` | 见下文 |
| 20 | 签名 | 64 B | 对第 1 至 19 项的签名 |

Peer Relay 地址列表的每一项是：tag `4` 加 4 B 地址，或 tag `6` 加 16 B 地址，再加 `u16` 端口。

**Relay 和端点**都必须拒绝以下 ticket：

- 版本不是 2，或者 app ID 为 0。
- `expires_at` 不晚于 `issued_at`，或者两者相差超过 300 秒。
- 双方公钥相同。
- 只允许直连，但 Relay instance ID 或 Relay 配额不为零，或者设置了 flag 0、3、4 中的任何一个。
- 允许 Relay，但 Relay instance ID 全为零。
- scope 是 `P2SP` 却没有内容绑定，或者任何 scope 的内容绑定中 mapping ID 全为零。
- scope 是 `P2SP`，而内容长度为 0 或超过 2^62 B。

**以下检查只由端点做**，Relay 不看 claims，也不解释 scope。`P2SP` ticket 的 claims 只有两种合法形式：

| claims | 含义 |
|---|---|
| 空 | 双方是同一个应用 |
| 5 B：`0x01`，再加 `u32` app ID | 响应方属于另一个应用。编号不得为 0，也不得等于 `app_id` |

`ASSIST` ticket 的 claims 固定为 34 B：

| 偏移 | 长度 | 字段 | 约束 |
|---|---|---|---|
| 0 | 1 | 版本 | `0x01` |
| 1 | 1 | 种类 | `1`：双方是同一账号的设备。`2`：双方是不同账号的社区成员。其他值必须拒绝 |
| 2 | 32 | 资源哈希 | 不得全为零。它怎样得出由宿主规定，见 [11 第 3.13 节](11-host-integration.md)。库不解释它 |

`ASSIST` 与 `DEVICE_LINK` ticket**不得带有内容绑定**，双方也总是同一个应用。端点必须拒绝带有内容绑定的，以及 `app_id` 与本端 app ID 不同的 ticket。

端点还必须拒绝允许 Relay、而 Relay 配额超过 64 KiB 的 `ASSIST` ticket。这个配额只够握手和协调打洞。

对于 `P2SP` 与 `ASSIST`，端点必须拒绝 claims 的任何其他形式。对于 `DEVICE_LINK`、`MESH` 与 `PRIVATE_DIST`，claims 的含义由宿主决定。

端点还必须拒绝 4.1 节中未分配或保留的 app scope。

### 5.4 policy envelope（版本 2）

| 顺序 | 字段 | 类型 | 含义 |
|---|---|---|---|
| 1 | domain prefix | 27 B | `fluxlink-policy-envelope-v2` |
| 2 | `key_id` | `str` | policy 密钥的名称 |
| 3 | `sequence` | `u64` | 序号，每次发布都增大 |
| 4 | `base_sequence` | tag 加内容 | `0`：完整快照。`1`：增量，后接 `u64` 前一个序号 |
| 5 | `min_policy_epoch` | `u64` | policy epoch 更低的 ticket 一律无效 |
| 6 | `issued_at` | `i64` | 生效时间 |
| 7 | `expires_at` | `i64` | 失效时间。到这一秒时 policy 已经无效。必须晚于生效时间，最多晚 60 秒 |
| 8 | 条目 | 列表 | 每一条依次是：对象、动作 `u8`、理由 `str` |
| 9 | 签名 | 64 B | 对第 1 至 8 项的签名 |

动作 `1` 是吊销，`2` 是解除。对象由 tag 开头：

| tag | 对象 | tag 之后的内容 | 命中时的错误码 |
|---|---|---|---|
| `0` | 全局停用 | 无 | `ContentRevoked`。ticket 没有内容绑定时用 `PolicyDenied` |
| `1` | 内容 | 40 B content ID | `ContentRevoked` |
| `2` | 节点 | 32 B 公钥 | `PolicyDenied` |
| `3` | 应用 | `u32` app ID | `PolicyDenied`。端点核对 `app_id` 和 claims 里的响应方应用（5.3 节），Relay 只核对 `app_id` |
| `4` | ticket 签发密钥 | `str` 密钥名称 | `PolicyDenied` |
| `5` | mapping | 16 B 编号 | `MappingRevoked` |
| `6` | ticket | 16 B ticket ID | `PolicyDenied` |
| `7` | 一切 Relay | 无 | `PolicyDenied`。直连 ticket 不受影响 |

一张 ticket 同时命中几项时，错误码取先检查到的一项。检查顺序是：全局停用、内容、mapping、policy epoch、应用、签发密钥、ticket、节点、Relay。policy epoch 过低时用 `PolicyDenied`。

端点和 Relay 按以下规则使用 policy：

1. 没有生效中的 policy，就没有授权。启动时、断档后和过期后，端点必须结束一切由社区签发 ticket 的 session，包括 `P2SP`、`ASSIST` 与 `DEVICE_LINK`，也不得建立新的 session，直到装入完整快照。
2. 增量只能接在紧邻的前一个序号之后，并且前一份 policy 必须仍在有效期内。否则就是断档。
3. 序号不大于当前值的 envelope，以及尚未到生效时间的 envelope，都不改变任何状态。
4. envelope 通过了验签，却因为断档、已经过期或 epoch 倒退而不能使用时，端点必须丢弃现有状态。它证明手里的快照已经过时。
5. 状态被丢弃或 policy 过期之后，只有完整快照能恢复授权。它的序号不得低于已经见过的 envelope。
6. 条目按顺序生效，整份 envelope 要么全部生效，要么全部不生效。
7. 每处理完一条，就数一次当时仍被吊销的对象，签发密钥也算在内。超过 16384 个时丢弃全部状态，等待完整快照，不得只丢弃其中几条。这是第 6 条的例外。
8. ticket 的 policy epoch 大于本机当前的 policy 序号时，不接受这张 ticket，直到装入序号不低于它的 policy。

### 5.5 传输 receipt（版本 3）

| 顺序 | 字段 | 类型 | 含义 |
|---|---|---|---|
| 1 | domain prefix | 19 B | `fluxlink-receipt-v3` |
| 2 | `audit_trace_id` | 16 B | 与 ticket 相同 |
| 3 | `ticket_id` | 16 B | 建立 session 时使用的那张 ticket。续期后也不改变 |
| 4 | `app_id` | `u32` | 与 ticket 相同。响应方也写**发起方**的 app ID |
| 5 | `local_peer` | 32 B | 报告方的公钥 |
| 6 | `remote_peer` | 32 B | 对方的公钥 |
| 7 | 内容 | tag 加内容 | `0`：没有，`ASSIST` ticket 总是如此。`1`：后接 40 B content ID，与 ticket 相同 |
| 8 | `verified_bytes` | `u64` | 从对方收到、已经验证并提交的文件字节数。`ASSIST` 的含义见下文 |
| 9 | `sent_bytes` | `u64` | 发往对方、已经交给 QUIC 的文件字节数。它不说明对方已经收到 |
| 10 | `duration_ms` | `u64` | 传输时长，毫秒 |
| 11 | terminal code | tag 加内容 | `0`：正常结束。`1`：后接 4.5 节的 terminal code。它**没有长度**，一直到签名之前为止 |
| 12 | 签名 | 64 B | 报告方用自己的节点私钥签署第 1 至 11 项 |

- 两个字节数都只计文件内容，不计 proof、类型字节、请求和状态字节。
- `ASSIST` receipt 的 `verified_bytes` 是请求方采用的**完整 block**的字节数。没有收齐的 block、重复的 block 和核对不符的 block 都不计。它不说明数据与 Origin 一致，因为 ticket 里没有可以核对的哈希。
- `ASSIST` receipt 没有 content ID。控制面用 `ticket_id` 找到它签发时记下的资源。
- `DEVICE_LINK` session 没有 receipt。
- 每一端最多为一次匹配写一份 receipt。没有传输时，terminal code 写 `OK_UNUSED` 或 `ERR_UNREACHABLE`（4.5 节），字节数和时长都写 0。带这两种 terminal code 而字节数不为 0 的 receipt 无效。
- 哪些 ticket 必须交 receipt，中断或崩溃之后写哪一种，见 [11 · 宿主接入规范](11-host-integration.md)。

控制面用签发时留存的 ticket 核对 receipt，再比较双方的字节数：

- 任何一方声称收到的多于对方声称发出的，这一对 receipt 就记为有争议。
- 一方写 `OK_UNUSED` 或 `ERR_UNREACHABLE`，另一方却报告了任何收到或发出的字节，也记为有争议。另一方写 `ERR_RECOVERED` 时也一样。
- 带 `ERR_RECOVERED` 的 receipt 只给出下限。对方的数字超过它时，只按单方报告处理，不算争议。它自己声称收到的多于对方声称发出的，仍然算争议。
- 除此之外，双方的 terminal code 可以不同，这不算争议。

### 5.6 建立与延续 session

session 是一条 QUIC 版本 1 的连接。自行实现时，QUIC 与 TLS 库必须支持 Ed25519 raw public key、TLS exporter，以及在连接建立之后再给出流额度。

| 握手参数 | 取值 |
|---|---|
| ALPN | `fluxlink/2` |
| 身份 | 双方都出示 Ed25519 raw public key（RFC 7250）。公钥就是 peer ID，没有 X.509 证书 |
| SNI | 连接方可以写任意名称，接受方忽略它。FluxLink 库写 `<peer ID 前 16 B 的十六进制>.rpk.fluxlink.invalid` |
| 0-RTT、session resumption | 不得使用 |
| session 建立之前的流额度 | 连接方可以打开 1 条双向流。其他额度都是 0 |
| session 建立之后的流额度 | 双方都给出双向流的额度，只下载的端点也一样。双方还要给出单向流的额度，否则对方无法续期 |

建立 session 的步骤：

1. 双方完成 TLS 1.3 握手。
2. 连接方检查 ticket，然后打开第一条双向流（流编号 0），写入完整的 ticket 编码，再结束写入。在 session 建立之前，双方不得发送其他任何流或 datagram。
3. 接受方检查 ticket。通过之后，它在同一条流上写入 32 B 确认值，然后结束写入。
4. 连接方核对确认值，然后才允许对方打开流。对方得到打开流的额度，就知道 session 已经就绪。

双方做同样的检查：签名、时间窗、policy、应用、scope 和内容，并确认 ticket 中的两个公钥就是这条连接的两端。对方属于另一个应用时，本机必须已经同意与这个应用互助。

确认值由 TLS exporter（RFC 8446 第 7.5 节）生成。label 是 `EXPORTER-FluxLink-v2-ticket-ack`，上下文是 ticket 的 64 B 签名。它证明对方在这一条连接上接受了这一张 ticket。

正常结束或用户取消时，以错误码 0 关闭连接。ticket 被吊销或没有通过检查时，以 4.3 节的错误码关闭。ticket 到期、policy 失效和验签失败都用 `PolicyDenied`，不透露具体原因。

ticket 到期或被吊销时，session 随之结束。需要更长时间时必须**续期 ticket**：由**发起方**向控制面取得新 ticket，再在 session 中发给响应方。控制面可以拒绝响应方的续期请求，因此不得依赖响应方续期。

请求和响应各用一条单向流，内容是 1 B 类型加正文：

| 类型 | 正文 | 含义 |
|---|---|---|
| `1` | 新 ticket 的完整编码 | 请求用新 ticket 继续 session |
| `2` | 16 B ticket ID，再加 `u32` 结果 | 响应。0 表示接受，其他值是 4.3 节的错误码 |
| `3`–`7` | 不在本文范围内 | 协同穿透信令，由库处理 |

- 当前 ticket 必须带有 `ALLOW_REFRESH`。
- 新 ticket 必须有新的 ticket ID 和更晚的失效时间，并且沿用原来的 `audit_trace_id`。生效时间和 policy epoch 不得倒退。
- 双方公钥、应用、scope、内容绑定和 claims 都不得改变。session 使用 Relay 时，Relay 目标和 Relay instance ID 也不得改变。
- 对方送来的就是当前 ticket 时，响应 0。
- 新 ticket 不符合这些要求时，发起方不发出请求。响应方以 4.3 节的错误码拒绝，没有更具体的就用 `PolicyDenied`。
- 续期被拒绝时，session 继续使用原 ticket，直到它到期。
- 正文最长 16 KiB。
- 流里没有类型字节，或者类型 `1`、`2` 的正文超长或无法解码，是对方的协议错误，必须以 `PolicyDenied` 关闭 session。
- 遇到不认识的类型，读到类型字节之后就停止接收这条流，session 继续。

自行实现的端点必须处理类型 `1` 和 `2`。它可以拒绝每一个续期请求，也可以把 `3`–`7` 当作不认识的类型。

### 5.7 P2SP 流

流由需要数据的一方打开。双方在同一 session 里都可以打开流，因此**只下载的端点也必须处理对方打开的流**：`Range` 一律以 `Unavailable` 重置，未知类型以 `Unsupported` 重置。

“重置”指用所述错误码重置响应方向。请求还没有读完时，同时停止接收请求方向。说明原因的是响应方向的错误码。

| 方向 | 依次写入 | 结束方式 |
|---|---|---|
| 请求 | 类型字节 `0x01`，再加 53 B 请求 | FIN |
| 响应 | 带 proof 的数据，**没有**类型字节 | FIN |

请求的 53 B：

| 偏移 | 长度 | 字段 | 约束 |
|---|---|---|---|
| 0 | 40 | content ID | 必须等于 ticket 绑定的内容 |
| 40 | 8 | 起始 group，`u64` | 从 0 开始 |
| 48 | 4 | group 数，`u32` | 1–256，并且不得越过文件末尾 |
| 52 | 1 | `omit_proof` | 必须为 0。1 是保留值，接收方拒绝 |

接收方按以下顺序处理一条新的流：

1. 只适用于提供上传的端点：上传内存不足时，以 `Unavailable` 重置。
2. 读取类型字节。类型未知，或者流在类型字节之前就结束时，以 `Unsupported` 重置。**session 必须保持可用。**
3. 读取请求。长度不对、取值越界，或内容与 ticket 不符时，以 `PolicyDenied` 重置。
4. 自己没有所请求的整个 range 时，以 `Unavailable` 重置，不得只回答一部分。
5. 确认 ticket 与 policy 仍然有效，再读取文件并发送响应。发现文件已经改变时，以 `LocalDataChanged` 重置。
6. 响应没有发完就要停止时，必须重置这条流，不得以 FIN 结束。以 FIN 结束的不完整响应是坏数据，peer 会写成 `ERR_BAD_BLOCK`。

一条流出错只影响这条流，session 继续。

响应是所请求 range 的 Bao 编码。它从树根开始先序遍历，只写与 range 有关的节点：

- 内部节点：左、右子树的哈希，共 64 B。
- 叶子：一个 group 的原始数据。文件的最后一个 group 可以不满 16 KiB。

响应没有长度、头部或结束标记，因为文件长度已经在 content ID 里。不超过 16 KiB 的文件只有一个叶子，没有哈希。它与 Bao 规范中的 combined 编码有两点不同：叶子是 16 KiB 而不是 1 KiB，开头没有 8 B 长度。

请求方必须限制响应的长度：最多为 range 字节数加上（group 数 + 128）× 64 B。请求方必须用 content ID 中的根哈希逐 group 验证响应，不得使用没有通过验证的数据。只有验证通过并且已经提交的字节才能计入 receipt。

proof 或数据不符说明 peer 发送了错误的内容。请求方应当在本次任务中不再使用该端点。

### 5.8 可用性 datagram

端点可以用 QUIC datagram 告诉对方自己有哪些 range。这是可选功能：端点可以从不发送，也可以忽略收到的 datagram。datagram 会丢失，也可能乱序。`P2SP` session 的 datagram 只有这一种格式，因此没有类型字节。它靠开头的 4 B 标识自己：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 4 | ASCII `FLA1` |
| 4 | 40 | content ID，必须等于 ticket 绑定的内容 |
| 44 | 16 | mapping ID，必须等于 ticket 绑定的 mapping |
| 60 | 8 | 序号，`u64` |
| 68 | 1 | range 个数 n，0–64 |
| 69 | 12 × n | 每个 range：起始 group `u64`，再加 group 数 `u32` |

- range 按起始 group 升序排列，互不重叠，不越过文件末尾，每个 range 为 1–256 个 group。
- 序号从 0 开始，在 session 内只增不减。序号用尽时须新建 session，不得回绕。
- 无法解码的 datagram，以及序号不大于已收到最大值的 datagram，都直接丢弃。session 和后续 datagram 不受影响。
- 每个 datagram 都**替换**之前的全部信息。空列表表示现在什么都没有。
- range 太多、一个 datagram 装不下时，用连续的序号轮流发送各页。接收方不得合并多页，也不得等待缺失的页。

可用性只是调度提示。它不授权上传，不证明进度，也不能代替对数据的验证。

### 5.9 `Fetch` 流

`ASSIST` session 的发起方是**请求方**，响应方是**helper**。只有请求方可以打开流；helper 打开的流一律被重置。双方都不得发送 datagram。

**session 经 Relay 时不传输文件。** 双方等到路由变为直连，才打开或接受流。session 先结束时，等待以失败告终。

**Block。** 文件按长度切成 block，双方各自算出同样的边界：

- block 长度是 1 MiB。block 数超过 65536 时 block 长度加倍，直到不超过为止，最长 16 MiB。
- 只有最后一个 block 可以较短。
- 文件长度是 1 B 至 1 TiB。其他长度不能代取。

| 方向 | 依次写入 | 结束方式 |
|---|---|---|
| 请求 | 类型字节 `0x02`，再加下表的请求 | FIN |
| 响应，提供数据 | 状态字节 `0x00`，再加各 block 的原始字节，按 block 序号升序，**没有**分隔、长度和 proof | FIN |
| 响应，拒绝 | 4.6 节的编号 `u8`，再加等待秒数 `u32`，共 5 B | FIN |

请求依次是：

| 顺序 | 字段 | 类型 | 约束 |
|---|---|---|---|
| 1 | 文件长度 | `u64` | 1 至 2^40 |
| 2 | 起始 block | `u32` | 从 0 开始 |
| 3 | block 数 | `u32` | 至少 1，并且不得越过文件末尾 |
| 4 | 版本 | `u16` 字节数加内容 | 0 至 512 B。Origin 没有给出版本时为空 |
| 5 | 资源 | `u16` 字节数加内容 | 1 至 8192 B |

- 请求最长 8724 B，不含类型字节。版本与资源的长度前缀是 `u16`，与 5.1 节的 `bytes` 不同。
- 库不解释版本与资源。它们的写法见 [11 第 3.13 节](11-host-integration.md)。
- 等待秒数为 0 表示没有建议的时间。
- 分块、请求和 refusal 响应的样例见 [`conformance/`](../conformance/README.md) 的 `file-blocks.txt`、`fetch-request.txt` 和 `fetch-refusal.txt`。

helper 按以下顺序处理一条新流：

1. 读取类型字节。类型未知、属于其他 scope，或者流在类型字节之前就结束时，以 `Unsupported` 重置。**session 必须保持可用。**
2. 读取请求。请求不合法时，重置这条流。
3. 宿主核对资源的哈希等于 ticket claims 中的资源哈希，并执行自己的全部检查，然后才访问 Origin。
4. Origin 给出相符的数据之后，才写状态字节 `0`。在此之前发现的问题都用 4.6 节的编号回答。
5. 一边从 Origin 读取，一边发送。

响应可以提前结束：

- **helper**可以在任意 block 边界以 FIN 结束，例如 Origin 中断时。这是合法的部分响应，已经送到的 block 照常使用。
- 在 block 的中间以 FIN 结束，或者数据多于所请求的 block，是 peer 的错误，请求方写 `ERR_BAD_BLOCK`。因此 helper 不能送完当前的 block 时，必须重置这条流。
- **请求方**可以随时停止接收，例如其余的 block 已经由更快的来源取得。helper 随即停止读取 Origin，不把没有发出的字节计入 receipt。这不是任何一方的错误。

一条流可以请求很多 block，数量没有另外的上限。这样，Origin 的首字节延迟每段只等一次。

请求方收到的数据没有 proof。它怎样抽查和标注，见 [11 第 3.12 节](11-host-integration.md)。

---

## 6. 遇到未知值

原则是**授权从严，扩展从宽**。看不懂的授权信息一律视为没有授权。看不懂的扩展只影响它自己：session 继续，也不惩罚 peer。

| 位置 | 遇到未知值时 | 原因 |
|---|---|---|
| ticket 的版本、flag、tag | 拒绝 ticket | 看不懂的部分可能是一项限制，忽略它会放宽授权 |
| ticket 的 app scope | Relay 照常转发。端点拒绝自己没有实现的 scope | Relay 不解释 scope，因此增加 scope 不需要升级 Relay |
| `P2SP` ticket 的 claims | 端点拒绝，Relay 不检查 | claims 决定对方属于哪个应用 |
| `ASSIST` ticket claims 的版本或种类 | 端点拒绝 ticket，Relay 不检查 | 种类决定谁替谁访问 Origin |
| policy 的版本、对象、动作 | 拒绝整份 envelope。原 policy 最多用到它过期，之后停止传输 | 忽略一条看不懂的吊销，就会继续传输已被禁止的内容 |
| 流类型，包括属于其他 scope 的类型 | 以 `Unsupported` 重置这条流，session 继续 | 新类型可以逐步推广，不会让旧端点断开 |
| 代取 refusal code | 当作原因未知的拒绝，按给出的时间等待。session 继续 | 新编号不会被误认为数据，因为只有 `0` 表示数据 |
| 应用错误码 | 当作一次普通失败：换一个来源，或者稍后再试。不得惩罚 peer，也不得据此判断授权或文件是否完好 | 错误码只是 peer 的说法 |
| 单向控制流的类型 | 停止接收这条流，session 继续 | 新类型可以逐步推广 |
| 可用性 datagram 的标识或内容 | 丢弃这个 datagram，继续接收 | 它只是调度提示 |
| receipt 的版本、tag | 控制面拒绝这份 receipt | 无法核对的陈述没有用处 |
| receipt 的 terminal code | 控制面原样保存。格式不合法时拒绝 receipt | 影响核对的几种见 5.5 节。控制面还用 terminal code 判断共享检查。其余只供人查看 |
| 控制面响应中的 JSON 字段 | 忽略 | 控制面可以随时增加字段 |
| 控制面响应中的 JSON 取值 | 按最严格的已知含义处理。例如把未知的 `trust` 当作 `community` | 不认识的取值不得放宽任何限制 |
| 请求中的 JSON 字段 | 控制面忽略。`resource` 对象是例外：出现未知字段或未知 `kind` 时拒绝请求 | 忽略资源的限定条件，会把不同的文件当作同一个 |
| `/config` 的 `protocolVersion` | 与自己支持的 ticket 版本不同时，不得使用社区 | 之后的 ticket 都无法验证 |
| `/config` 的 `spec` | `min` 大于自己的版本时停止 announce、匹配和续期，并提示升级。`current` 更大时可以继续使用 | 见第 8 节 |

---

## 7. 上限

以下上限是协议的一部分，所有实现都必须遵守：

| 项目 | 上限 | 超出时 |
|---|---|---|
| ticket 有效期 | 300 秒 | 拒绝 ticket |
| ticket 编码 | 16 KiB | 拒绝 ticket |
| policy 有效期 | 60 秒 | 拒绝 envelope |
| 吊销对象总数 | 16384 | 丢弃全部状态，等待完整快照 |
| `P2SP` 内容的长度 | 2^62 B | 拒绝 ticket |
| 一次请求 | 256 个 group，即 4 MiB | 拒绝请求 |
| 一次响应 | range 字节数 +（group 数 + 128）× 64 B | 停止接收 |
| 代取的文件长度 | 1 TiB，即最多 65536 个 block | 拒绝请求 |
| 代取请求 | 8724 B，不含类型字节 | 拒绝请求 |
| 代取的响应 | 所请求的 block 的总长，加 1 B 状态 | 停止接收，按坏数据处理 |
| `ASSIST` ticket 的 Relay 配额 | 64 KiB | 端点拒绝 ticket |
| 一个可用性 datagram | 64 个 range | 丢弃 datagram |
| receipt terminal code | 64 个字符 | 拒绝 receipt |
| 一条单向控制流的正文 | 16 KiB | 关闭 session。类型未知的流不读正文 |

**helper、并行请求和上传的数量不是协议的一部分，也没有固定的小上限。** 数量跟随实测的带宽。下表中的常数只用来保护内存或防止滥用。它们足够大，在 1 Gbit/s、RTT 200 ms 的线路上（in-flight 25 MB）不会成为瓶颈。

以下是 FluxLink 库自己的取值。其他实现可以选用不同的值，也不得依赖对方采用这些值：

| 项目 | 取值 |
|---|---|
| QUIC 握手时限 | 10 秒 |
| 同一来源网络（IPv4 地址或 IPv6 /64）同时进行的握手 | 4 个 |
| ticket 续期时限 | 10 秒 |
| `ASSIST` session 直连之后，收不到对方任何包 | 约 5 秒后结束 session。期间每秒发一次 PING |
| 对方可以同时打开的双向流 | 256 条，用来防止滥用 |
| session 建立之后的接收窗口 | 从 16 MiB 开始，跟随实测 BDP 的 2 倍，每个 session 最多 128 MiB。单条流的窗口不会比 session 的更小 |
| session 建立之后的发送窗口 | 从 1 MiB 开始，跟随拥塞窗口的 2 倍，每个 session 最多 128 MiB |
| 整个进程的窗口中，超出接收 16 MiB 和发送 1 MiB 的部分合计 | 512 MiB，由全部 session 共用，宿主可以调整。不够时，需要少的 session 全部得到满足，其余 session 平分剩下的部分 |
| 等待一条新流，以及处理一条流 | 各 30 秒 |
| 接受一条流之后，收齐类型字节和请求 | 5 秒，超出时以 `Unavailable` 重置 |
| 对方取走响应中的每 64 KiB | 10 秒，超出时以 `Unavailable` 重置 |
| 整个进程同时上传和下载 | 不限制个数，由内存的字节预算决定：上传和下载各 256 MiB，宿主可以调整。上传在各 peer 之间、下载在各任务之间公平分配。得不到上传预算的 `Range` 请求以 `Unavailable` 重置 |
| 每个任务使用的 peer | 从 8 个开始，跟随下行的目标或实测增益，最多 256 个，用来保护内存 |
| 对每个 peer 的并行请求 | 不设固定的个数，跟随 BDP。一个任务同时进行的 range 最多 256 个，用来保护内存 |
| 每个任务对 Origin 的并行请求 | 默认 4 个，宿主可以设为 1–64 个，用来保护 Origin 和内存 |
| 可用性提示的有效时间 | 10 秒 |
| helper 为全部 session 缓冲的数据 | 256 MiB，宿主可以调整。一半用于响应，用完时以 `Busy` 拒绝；另一半用于 Origin 预读，用完时停止预读，不拒绝请求 |
| `Fetch` 流：收齐请求 | 5 秒 |
| `Fetch` 流：peer 在线，但是没有进展 | 10 秒，超出时写 `ERR_STALLED` |
| `Fetch` 流：等待写入，或等待对方收完响应 | 整个 session 在 30 秒内发出的数据不到 16 KiB 时，放弃响应并重置这条流。session 仍在发送时不限时 |
| 代取 session 没有任何 `Fetch` 流 | 不限时。请求方关闭 session，或者 ticket 到期而没有续期时结束 |
| 一台设备对 Origin 的并行连接 | 从 2 条开始，按实测增益增减，最多 64 条，用来保护 Origin |

控制面接口的上限见 [11 · 宿主接入规范](11-host-integration.md)。

---

## 8. 版本

| 版本 | 当前值 | 写在哪里 | 谁检查 |
|---|---|---|---|
| 宿主规范 | 1 | 请求头 `X-Fluxlink-Spec` | 控制面 |
| ticket 格式 | 2 | domain prefix 与 `version` 字段。`/config` 的 `protocolVersion` 是同一个数 | 端点与 Relay |
| policy envelope 格式 | 2 | domain prefix | 端点与 Relay |
| receipt 格式 | 3 | domain prefix | 控制面 |
| 连接 | `fluxlink/2` | ALPN | 端点与 Relay |

### 8.1 什么变更需要新版本

判断标准只有一条：**旧端点遇到新行为时，会安全拒绝，还是会误解？** 能安全拒绝就只登记编号。会误解就必须提高宿主规范版本。

| 变更 | 需要做的事 |
|---|---|
| 新增流类型 | 登记编号，写明格式，增加向量。不提高版本，因为旧端点会回答 `Unsupported` |
| 新增错误码、terminal code 或代取 refusal code | 登记编号。不提高版本 |
| 新增 app scope，或新的 `ASSIST` 种类 | 登记编号。不提高版本，因为旧端点会拒绝，Relay 照常转发 |
| 新增 JSON 可选字段 | 写进第 11 篇。不提高版本，前提是忽略它的客户端仍然正确 |
| 新增 ticket flag，或新的 `P2SP` claims 形式 | 提高宿主规范版本，并且只签发给声明了新版本的端点。新增 flag 还要求先升级所有 Relay |
| 新增 policy 对象或动作 | 使用新的 envelope 版本。policy 发给所有端点，看不懂它的端点会全部停止传输，因此旧版本仍受支持时不得直接发布 |
| 改变已有消息的字节 | 使用新的格式版本和新的 domain prefix，新建向量目录，提高宿主规范版本 |
| 改变已有流的行为，或增加旧宿主不知道的义务 | 提高宿主规范版本 |

### 8.2 控制面怎样隔开不同版本

- 客户端用请求头声明自己实现的规范版本。没有这个请求头就是版本 0，即本规范之前的端点。它们的流没有类型字节。
- 控制面**只把版本相同的端点配对**。因此版本 1 的端点不会遇到版本 0 的端点。
- announce、匹配和续期要求版本不低于最低值。最低值由运营者设置（`minSpec`）。第三方应用至少是 1。版本过低时返回 `fluxlink_upgrade_required`。
- 读取配置与 policy、提交 receipt、投诉和撤回 announce 不检查版本。旧端点总能收到吊销、补交 receipt 并退出社区。
- 版本是端点自己声明的，控制面无法核实。最低版本为 1 时，错误的声明只会让自己的传输失败。最低版本为 0 时见第 11 节。

### 8.3 旧版本支持多久

这是对社区运营者的要求，不是协议的保证。控制面只检查当时设置的最低版本。

- 新版本随库正式发布之后，社区的运营者**应当**让前一个版本继续可用至少 **180 天**。在此期间，不把最低版本提高到新版本。
- 前一个版本存在安全问题时，可以缩短这段时间。这时运营者必须公布原因。
- 版本 0 没有这项承诺。它只供本规范之前的内置应用过渡，不接受第三方应用。
- 不同版本互不配对，因此新版本发布后，社区会暂时分成两组。宿主应当尽快升级。

### 8.4 与版本 0 的兼容性

- ticket、policy envelope 和 receipt 的 wire format 与版本 0 相同。版本 0 的库（FluxLink 修订版 `d93ca8a` 与 `0b3556b`）能解码、验签并逐字节重新编码它们。这一点已用 `conformance/v1/` 中全部应当接受的 ticket、policy 和 receipt 样例核对，其中包括两个关联应用之间的 ticket。
- 因此，已经部署的 Relay 不需要同步升级。
- `P2SP` 流的格式不同：版本 1 在每条流的开头增加了类型字节。8.2 节的配对规则使两种端点不会相遇。

---

## 9. 变更流程

### 9.1 步骤

任何人都可以在 FluxLink 仓库提出变更。改变对外行为的变更必须在**同一次合并**中包含第 2 至 6 项：

1. **提案**：说明要解决的问题、谁会受影响、旧端点遇到它时怎么做、对安全和隐私的影响，以及不改协议的替代办法。
2. **编号登记**：在第 4 节登记。只有代码已经实现的编号才能写“已分配”，否则写“保留”。
3. **规范文字**：在本文写明 wire format、上限和未知值的处理。宿主的新义务写进 [11 · 宿主接入规范](11-host-integration.md) 并编号，同时如实写明由谁强制。
4. **Conformance 测试向量**：同时提供应当接受和应当拒绝的样例。版本正式发布之后，它的样例不得修改。
5. **测试**：由库强制的每条规则都有一个测试，去掉实现时它必须失败。
6. **未决问题**：更新第 11 节。解决了的条目移除，新引入的缺口加入。
7. **独立复查**：由没有参与编写的人对照代码和文字逐项复查。清单在 `.omp/commands/protocol-review.md`。没有完成复查的变更不得发布。
8. **发布顺序**：先发布库，再升级 Relay 和控制面，最后才可以按 8.3 节提高最低版本。

以下命令核对编号表、要求编号和向量：

```sh
cargo nextest run -p fluxlink-proto --test registry --test conformance
cargo nextest run -p fluxlink-xfer --test conformance
```

### 9.2 编号由谁分配

| 编号 | 谁决定 | 条件 |
|---|---|---|
| 第 4 节的全部编号 | FluxLink 仓库的维护者，以合并变更的方式决定 | 完成 9.1 节的步骤 |
| 1000 及以上的 app ID | 社区的运营者，在注册应用时决定 | 见第 11 篇的接入步骤 |
| 1–999 的 app ID | FluxLink 仓库的维护者 | 只用于内置应用。`1` 是 FluxDown，`2` 是 fluxlink-node |
| 实验 scope `0xFF00`–`0xFFFE` | 使用者自己，不需要登记 | 只能用于自己的控制面和自己的端点 |

- 分配时取最小的空闲编号。
- 不得在公共社区使用未分配的编号，临时使用也不行。
- 流类型没有实验号段。试验新消息时，请用实验 scope 的 ticket 和自己的控制面。

---

## 10. 协议无法强制的事

端点运行在用户自己的设备上，任何人都可以修改它。以下各项只能靠宿主自律、接入验收、投诉和事后处理，**不是**协议的保证：

- **说真话。** 修改过的客户端可以谎报 receipt、可用性、规范版本和错误码。签名只证明是谁说的，不证明说的是真的。
- **软件的身份。** 控制面不能证明请求来自哪个软件。app key 随客户端分发，可以被取出。内置应用的编号不需要凭据，任何软件都可以自称是内置应用，从而绕过应用关联和相关的同意说明。
- **peer 和 Relay 看到的信息。** 两个端点一旦连接，就知道对方的网络地址、peer ID 和正在交换的内容。Rendezvous / Relay 节点知道 ticket 写明的一切。没有任何规则能让它们忘记，或者不作记录。
- **内容的安全与合法。** 哈希只证明收到的就是目录中的那个文件，不证明文件无害。`community` 只说明有多个成员报告了同一个文件。
- **代取的数据正确。** helper 可以发送任意字节。只有发布者给出的整文件强摘要能完整核对它；没有时，请求方只能抽查。
- **helper 访问什么。** ticket 只绑定资源的哈希。地址检查、`Range` 请求和转发规则都由宿主执行，修改过的宿主可以不遵守。
- **成员互相独立。** 两个账号和两个网络可能属于同一个人。这个门槛只提高作假的成本。
- **宿主的行为。** 是否征得同意、是否正确显示信任级别、隐私检查是否有效，协议都看不到。
- **立即生效的吊销。** 端点收到新 policy 后立即执行。收不到时，旧 policy 最多再用 60 秒。已经送达的数据无法收回。
- **公平。** 端点可以只下载不上传，也可以拒绝任何请求。

---

## 11. 未决问题

下表列出已经核实、目前还没有解决的缺口。它不是承诺，也不是排期。解决其中一项时，按第 9 节的流程变更，并移除该条目。

| 问题 | 风险 | 建议的方向 |
|---|---|---|
| **第三方软件没有安全的登录方式。** 社区接口要求整个账号的 access token，而取得它需要账号密码 | 第三方软件会接触用户的密码。token 泄露后，整个账号都受影响 | 改为在浏览器中登录，并签发只能用于社区的 token。**在此之前，运营者不接受第三方应用加入公共社区** |
| **app key 不能证明软件的身份。** 第三方应用的凭据随客户端分发，任何人都可以取出它。内置应用的编号不需要凭据 | 其他软件可以冒充某个应用，消耗它的额度，或以它的名义违规 | 不把凭据当作身份证明。按应用限额，可疑时轮换凭据。平台能提供可靠的软件证明时再评估 |
| **Rendezvous / Relay 节点知道谁在交换哪个文件。** 它们会收到完整的 ticket | 节点的运营者可以按 peer ID 积累下载记录 | 设计新的 ticket 格式，只向它们出示路由和计量需要的字段 |
| **peer ID 长期不变。** 端点对所有人出示同一个公钥 | peer、关联应用和 Relay 可以把同一台设备在不同时间、不同网络的活动联系起来 | 定期更换密钥，更换之前交清 receipt |
| **注册证明没有写明控制面。** 在 300 秒之内，收到它的控制面可以把它转交给另一个控制面 | 宿主对两个控制面使用同一把密钥时，恶意的一方可以在另一处冒名注册这个节点 | 目前由宿主为每个控制面使用不同的密钥。以后把控制面的名称写进证明，这需要新的格式 |
| **上传预算和直连入口可以被低成本占用。** 许多节点合起来能用完一个来源的上传预算，没有 ticket 的来源也能拖延握手 | 正常的请求得到 `Unavailable`，这个来源的排序也随之下降。与拖延者共用一个公网地址的人也连不上 | 现有的时限、各 peer 公平分配的预算和按来源网络的限制只能减轻它。下一步按账号分配预算 |
| **提前交 receipt 可以腾出名额。** 控制面接受发起方的 receipt 后，归还这一对节点的在途名额，而 session 可能还在传输。加速资格的设备数上限不受影响 | 修改过的端点可以同时使用更多 ticket | 用响应方的 receipt 核对时长，统计异常的节点 |
| **崩溃之后，已发送字节只是下限。** 最后存盘的数字可能落后于实际值 | 上传会被少计。修改过的端点也可以总是自称崩溃 | 统计每个节点使用 `ERR_RECOVERED` 的比例，异常时人工处理 |
| **轮换密钥需要更新软件。** 宿主内置 policy 公钥。一个 `CommunityGuard` 只接受一把 ticket 公钥和一把 policy 公钥 | 更换 policy 密钥之后，没有更新的宿主全部停止使用社区。更换 ticket 密钥期间，宿主要为每把公钥各建一个 guard | 宿主只内置一把离线根公钥，由它签发带有效期的密钥清单。guard 同时接受新旧两把密钥 |
| **Relay 不核对响应方的应用。** 它不读 ticket 的 claims | 该应用被吊销之后，双方都修改过的端点仍可以使用 Relay，直到 ticket 到期，最长 300 秒 | 让 Relay 也核对 claims |
| **`/config` 没有签名。** 它只受 HTTPS 保护 | 能够改写响应的一方可以替换 ticket 公钥，也可以改变开关、`verifiedOnlyClasses` 和共享规则 | 用内置的密钥签署配置，或者把影响信任的字段移入 policy envelope |
| **社区的根哈希得不到完整核对。** 端点只能用 Origin 自己送来的 range 核对它。其余 range 来自 peer，而 peer 决定提供哪些 | 社区给出的根哈希可能对应一个与官方文件略有不同的文件 | 不把这种核对当作验证。需要保证时，使用官方给出的强摘要 |
| **receipt 不能证明实际传输量。** 两个修改过的客户端可以都不交 receipt，或者报告相同的假数字。单独一个发起方也可以下载全部内容，然后写 0 字节和 `ERR_ABORTED`：诚实的端点丢弃全部数据时也这样写，所以核对仍然一致。响应方只有在发起方报告了字节时才欠 receipt | 审计看不到这次传输，贡献统计也不可信 | 经 Relay 的 session 可以与 Relay 的计量比较。直连 session 没有第三方见证，只能按节点统计发出与验证的差额，不能当作证据 |
| **没有 block 索引。** content ID 只有整个文件的根哈希。要逐 group 验证从 Origin 取得的数据，端点必须先有这个文件的 Bao 索引，而社区没有获取索引的消息 | 没有索引的端点在整个文件完成之前，不能验证也不能分享从 Origin 取得的部分 | 登记一种获取索引的流类型。索引可以逐节点核对到根哈希，因此不需要信任提供者 |
| **代取的数据没有逐 block 依据。** ticket 和响应都不含哈希。没有发布者的强摘要时，请求方只能抽查 | 自己的一台设备出错或被攻陷时，改动很少的坏数据可能不被发现 | 结果如实标为“仅由自己的设备提供”。平台不读取 Origin，因此不提供 block 哈希。以后可以登记一种交换 block 索引的流类型 |
| **社区代取的数据没有签名，也没有争议流程。** 请求方发现社区设备给错数据时，只能自己停用它，不能向控制面举证 | 恶意设备换一个请求方就可以再次作恶。没有发布者的强摘要时，只改动一个 block 的数据多半发现不了 | 为交付的 block 增加签名，再规定举报的条件与处理。在此之前，结果如实标为“未完整校验” |
| **policy 不能平滑扩展。** 端点拒绝含有未知对象或动作的整份 envelope | 新增一种吊销对象，会让旧端点全部停止传输 | 使用新的 envelope 版本，并按端点的规范版本分别提供 policy |
| **最低版本为 0 时，任何客户端都可以不交 receipt。** 版本由客户端自己声明，而版本 0 的 ticket 不计入逾期 receipt | 修改过的客户端声明版本 0，就能一直取得 ticket 而不交 receipt | 内置应用升级之后，把最低版本提高到 1。这应当在接受第三方应用之前完成 |

---

## 12. 参考资料

- 要求用词：[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)、[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
- QUIC：[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)、[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001)，datagram 扩展 [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221)
- TLS 1.3 与 exporter：[RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)，raw public key：[RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)
- Ed25519：[RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
- BLAKE3：[论文与规范](https://github.com/BLAKE3-team/BLAKE3-specs)
- 可验证的 range 传输：[Bao 规范](https://github.com/oconnor663/bao/blob/master/docs/spec.md)、[`bao-tree`](https://docs.rs/bao-tree/latest/bao_tree/)
