# 11 · 宿主接入规范：步骤、要求与控制面接口

本文写给准备让自己的软件加入 FluxLink 社区的开发者。读者不需要事先了解本仓库。

- 用词（“必须”“应当”等）、角色、术语、编号、字节格式和版本规则见 [10 · 协议规范](10-protocol-specification.md)。
- 本文对应**宿主规范版本 1**。

**公共社区目前不接受第三方应用。** 现在只能用账号密码登录，得到的令牌对整个账号有效，而第三方软件不得收集用户的账号密码。在能够用浏览器登录、并签发只能用于社区的令牌之前，运营者不接受申请，见 [10 第 11 节](10-protocol-specification.md)。在此之前可以按本文开发，并用[一致性样例](../conformance/README.md)核对字节格式。目前没有公开的测试环境，会话、续票和错误反应只能在接入验收时检查。

---

## 1. 接入之前

### 1.1 谁来检查

每条要求都写明一个强制方。

| 强制方 | 含义 |
|---|---|
| 库 | FluxLink 库自动执行。验证栏是库的测试 |
| 控制面 | 控制面拒绝不合格的请求。验证栏是控制面的测试 |
| 宿主 | 库和控制面都阻止不了违反。只能靠接入验收、投诉和事后处理发现 |

库的检查只在宿主使用未经改动的库、并且如实填写参数时有效。协议无法强制的事见 [10 第 10 节](10-protocol-specification.md)。

### 1.2 使用库，还是自行实现

| | 使用 FluxLink 库 | 自行实现协议 |
|---|---|---|
| 连接方式 | 直接连接、穿越 NAT、中继 | 只有直接连接。会合、中继和穿越的报文不在规范范围内 |
| 强制方为“库”的要求 | 由库执行 | 由宿主承担，验收时逐项演示 |
| 一致性样例 | 核对自己实现的部分，通常是 `peer-registration.txt` | 通过 [`conformance/README.md`](../conformance/README.md) 为自己的角色列出的全部样例 |
| 从哪里开始 | 完整流程的示例是 `crates/fluxlink-lab/tests/cooperative.rs`。接口的调用顺序见 [README](../README.md) 的“受控直连和边下边传” | [10 第 5 节](10-protocol-specification.md) |

自行实现时还要注意：

- 需要的 QUIC 与 TLS 功能见 [10 第 5.6 节](10-protocol-specification.md)。
- 撮合时写 `relay: false`。控制面仍可能签发经中继的票据，见 4.11 节。这时不要连接，按 3.6 节写 `OK_UNUSED` 回执，并按 FLH-LIMIT-08 避开该对端。
- 接受连接需要公网地址或端口映射。没有时只能主动连接别人。

### 1.3 只下载的软件最少做什么

| | 只下载 | 还上传 |
|---|---|---|
| 接入步骤 | 第 1–11、13 和 15 步 | 再加第 12 步 |
| 要求 | 第 3 节中没有“[上传]”标记的要求 | 第 3 节的全部要求 |
| 控制面接口 | 4.2–4.6、4.8–4.11、4.14 和 4.17 节，以及 4.16 节的 `GET /me`。传输可能超过票据有效期时，再加 4.13 节 | 再加 4.12 节 |
| 公告的内容 | `items` 写 `[]`，`uploadBytesPerSec` 写 `0`。这样不会被选为数据来源，也不会收到别人的票据 | 本机持有的内容和愿意提供的速度 |
| 对方在会话中打开的流 | 仍会出现，必须拒绝，见 FLH-CONTENT-13 | 用 `Exchange::serve` 应答 |

4.7 节（上报新内容）和 4.15 节（上报建连结果）对两者都是可选的。

运营者把整个应用设为 `downloadOnly` 是另一回事：该应用的节点得不到新票据，见 4.3 节。自己的设备之间的通用通道（3.14 节）不受影响。

---

## 2. 接入步骤

1. **登记应用。** 向社区的运营者申请。运营者分配应用编号（`appId`，1000 及以上）和应用凭据，并给出控制面的域名、策略公钥和它的 `keyId`。
2. **选择实现方式。** 见 1.2 节。
3. **内置策略公钥和它的 `keyId`。** 它们是信任的起点，随软件分发。
4. **读取配置。** `GET /config` 给出开关、最低版本、签票公钥、中继和共享规则。它不含用户数据，可以在用户同意之前读取。
5. **征得同意。** 见 3.3 节。
6. **登录。** 见 4.2 节。社区接口只接受绑定了设备的令牌。
7. **登记节点。** 为这台设备生成密钥，用 `POST /peers/register` 登记公钥。
8. **跟随策略。** 有社区任务或有效公告时，持续读取 `GET /policy/envelope`，把每一版交给 `CommunityGuard::apply`。
9. **查询。** 资源通过 3.4 节的隐私检查之后，用 `POST /catalog/lookup` 查询。没有命中时，按原来的方式下载。
10. **公告与撮合。** 先用 `POST /peers/announce` 公告本机，再用 `POST /peers/match` 领取票据。票据先存盘，再使用。
11. **传输。** 用票据建立会话，用 `Exchange` 传输。票据有效期过半后，由发起方续票。
12. **[上传] 响应其他用户。** 长轮询 `GET /peers/inbox` 领取票据，用 `accept` 等待直接连接，按 4.11 节接入票据指定的中继，用 `Exchange::serve` 上传。对方可能比收件箱的应答先到，这时从会话取得票据，同样先存盘。
13. **交回执。** 撮合得到的每张票据交一份回执。签名并存盘，再用 `POST /audit/receipts` 提交。
14. **上报新内容。** 一个文件的全部字节都来自原始来源时，可以用 `POST /catalog/report` 上报。
15. **验收。** 按第 5 节的清单与运营者一起验收。

以下两项是可选的，都只用于同一账号的设备：

- **代取。** 自己的其他设备替本机访问原始来源，再经加密会话交给本机。要求见 3.12 和 3.13 节，接口见 4.18 和 4.19 节。它不需要查询和上报（第 9、14 步）。
- **通用通道。** 自己的设备之间传送任何数据。要求见 3.14 节，接口见 4.20 节。

---

## 3. 要求

编号的形式是 `FLH-<领域>-<序号>`。已发布的编号不会删除，也不会改作他用。

### 3.1 身份与密钥

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ID-01 | 必须 | 每台设备上的每个应用，对每个控制面的每个账号使用一把单独的 Ed25519 密钥。用系统的安全随机数生成，只保存在本机，不得随安装包分发 | 宿主 | 接入验收 |
| FLH-ID-02 | 必须 | 登记公钥时证明自己持有私钥。证明绑定当前的账号、设备和应用，时间与服务端相差不超过 300 秒 | 控制面 | `cloud:peer_keys_need_a_fresh_proof_bound_to_the_session` |
| FLH-ID-03 | 必须 | 登记证明的原文与样例逐字节一致 | 宿主 | `conformance/v1/peer-registration.txt` |
| FLH-ID-04 | 必须 | 对端的公钥等于票据写明的公钥，否则不建立会话 | 库 | `both_sides_check_issuer_peer_time_and_policy` |
| FLH-ID-05 | 必须 | 第三方应用带有效的应用凭据，见 4.1 节 | 控制面 | `cloud:third_party_hosts_need_their_credential_and_are_isolated` |
| FLH-ID-06 | 不得 | 使用其他应用的编号或凭据。凭据随客户端分发，可以被取出，因此控制面不能证明请求来自哪个软件 | 宿主 | 接入验收 |
| FLH-ID-07 | 不得 | 用更换密钥的办法绕过封禁。封禁对该账号下这个 `deviceId` 的全部公钥生效。`deviceId` 由软件自己生成，因此长期有效的只有账号封禁 | 控制面 | `cloud:a_new_key_replaces_the_old_and_a_blocked_device_cannot_rotate_out` |
| FLH-ID-08 | 必须 | 节点私钥和令牌放在系统的凭据存储中。系统没有这种存储时，放在只有当前用户能读的文件中。票据和回执会暴露下载记录，也放在这样的文件中。四者都不得写进日志、崩溃报告或会同步到其他设备的备份 | 宿主 | 接入验收 |
| FLH-ID-09 | 不得 | 第三方软件收集用户的账号密码。运营者自己的应用也不得保存密码 | 宿主 | 接入验收 |
| FLH-ID-10 | 必须 | 用户退出登录时，依次结束社区会话、提交回执、撤回公告、吊销刷新令牌，最后删除本机的全部令牌。前面的步骤失败时不阻止退出 | 宿主 | 接入验收 |

### 3.2 票据与策略

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-POLICY-01 | 必须 | 把策略公钥内置在软件中。不得用 `/config` 返回的 `policyKey` 代替它 | 宿主 | 接入验收 |
| FLH-POLICY-02 | 必须 | 有社区任务或有效公告时，持续获取并应用策略，见 4.4 节 | 宿主 | 接入验收 |
| FLH-POLICY-03 | 不得 | 接受签名不正确的策略 | 库 | `policy_envelope_sign_verify_detects_tampering` |
| FLH-POLICY-04 | 不得 | 在策略缺失、断档或过期时继续传输 | 库 | `signed_gap_and_partition_retire_even_unpolled_tasks`、`clock_rollback_cannot_revive_a_task_whose_policy_expired` |
| FLH-POLICY-05 | 必须 | 先应用到应答中的 `policySequence`，再使用同一应答中的票据 | 宿主 | 接入验收 |
| FLH-POLICY-06 | 不得 | 接受签发方、双方公钥、时间或策略代次不符的票据 | 库 | `both_sides_check_issuer_peer_time_and_policy`、`pinned_keys_claims_identity_and_epoch_gate_both_checks` |
| FLH-POLICY-07 | 必须 | 票据到期或被吊销时停止会话，不提交晚到的数据 | 库 | `direct_connection_gates_bytes_on_renewal_expiry_and_revocation`、`mapping_revocation_blocks_pending_writes_and_publication_after_final_verification` |
| FLH-POLICY-08 | 不得 | 改动或绕过库的检查 | 宿主 | 接入验收 |
| FLH-POLICY-09 | 必须 | 自行实现协议的软件，通过 [样例说明](../conformance/README.md) 为自己的角色列出的全部样例 | 宿主 | `conformance/v1/ticket.txt`、`conformance/v1/policy-envelope.txt`、`conformance/v1/content-id.txt`、`conformance/v1/range-request.txt`、`conformance/v1/range-response.txt`、`conformance/v1/availability.txt`、`conformance/v1/renewal.txt` |
| FLH-POLICY-10 | 不得 | 把一张票据或它的续票用于第二次传输 | 库 | `a_ticket_carries_one_transfer`、`a_restored_claim_refuses_the_ticket_after_a_restart`、`a_renewal_onto_the_ticket_of_another_transfer_is_refused`、`simultaneous_claims_of_a_ticket_have_one_winner`、`a_full_record_refuses_claims_until_tickets_expire` |
| FLH-POLICY-11 | 必须 | 全部会话共用一个 `SessionEvents`。重启之后、建立任何会话之前，用 `SessionEvents::restore_claims` 交回每张已经用过、尚未到期的票据的 `traceId`，以及包括续票在内的最晚到期时间 | 宿主 | 接入验收 |
| FLH-POLICY-12 | 必须 | `ticketKeys` 有多把公钥时，接受其中每一把签发的票据，见 4.3 节 | 宿主 | 接入验收 |

一份策略最多有效 60 秒，控制面大约每 20 秒发布一版。断网一分钟后社区传输会停止，原来的下载不受影响。

### 3.3 同意与披露

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-CONSENT-01 | 必须 | “为社区提供加速”和“帮我的其他设备”默认关闭，由用户明确打开。不得预先勾选，也不得与其他条款合并成一次同意。同意按账号保存，换账号后默认关闭 | 宿主 | 接入验收 |
| FLH-CONSENT-02 | 必须 | 在用户打开之前，说明下面列出的全部事项 | 宿主 | 接入验收 |
| FLH-CONSENT-03 | 必须 | 上报、查询、公告、撮合、代取撮合、连接自己的设备和续票都带 `consent: true`，否则请求被拒绝。七个接口都检查，测试覆盖续票 | 控制面 | `cloud:only_the_parties_may_renew_and_only_with_consent` |
| FLH-CONSENT-04 | 不得 | 在用户没有同意、也不符合 FLH-CONSENT-06 时写 `consent: true`。控制面无法知道是否真的如此 | 宿主 | 接入验收 |
| FLH-CONSENT-05 | 应当 | 披露的事项有实质变化时，重新征得同意 | 宿主 | 接入验收 |
| FLH-CONSENT-06 | 必须 | “使用社区加速”可以由用户打开，也可以作为账号权益自动生效。自动生效时，服务条款和隐私政策写明下面除上传以外的全部事项，显示加速状态的地方提供隐私政策的链接，并且只在 `GET /me` 的 `eligible` 和 `acceleration.available` 都为 `true` 时查询和撮合。退出登录之后立即停止 | 宿主 | 接入验收 |

必须说明的事项：

- 对端能看到本机的公网 IP 地址、节点标识和所用的应用，也知道双方正在交换哪个文件。
- 软件公告了内网地址时，公网出口相同的用户还能看到这些内网地址，见 4.10 节。
- 节点标识长期不变。对端、关联应用的用户和中继可以用它把同一台设备在不同时间、不同网络的活动联系起来。
- 每次查询都会把下载地址、文件大小和版本标识（例如 ETag）发给控制面，不论是否命中。
- 控制面能看到本机的 IP 地址，并用它判断地区和运营商。它保存节点登记、上报的资源、票据和回执。
- 中继和会合节点看不到文件的字节，但能看到文件的哈希、长度和来源映射、双方的节点标识和应用，以及 IP 地址、时间和流量。
- 接受关联应用之后，那些应用的用户同样能看到第一项的内容。
- 软件打开了协同穿越（`PeerConnConfig::traversal`）时，对端还能看到本机 NAT 的类型和端口分配规律。
- 软件上报建连结果时，说明上报了哪些项目，见 4.15 节。
- 会上传的软件：本机会向其他用户上传文件，占用上行带宽和流量。家庭宽带的运营商可能因此限速或停止服务。
- 不上传的软件不写上一项，改为说明本软件只下载。

### 3.4 隐私检查

以下资源不得进入社区。不得上报、查询或公告它们，也不得写进投诉：

- 需要登录、Cookie、`Authorization` 或其他鉴权请求头才能访问的资源。
- 地址中带用户名、密码、签名、令牌或有效期参数的资源。至少要识别 4.6 节列出的参数名。
- 只有知道链接的人才能访问的资源，例如网盘的分享链接。即使地址中没有上述参数也不行。
- 位于内网、本机或链路本地地址的资源，以及域名解析到这些地址的资源。
- 经代理或 VPN 下载的任务。用户可能正在用它隐藏自己的 IP 地址。以下载时的网络出口为准。系统没有报告代理或 VPN 时，按没有处理，不算不确定。下载期间启用时，结束该任务的社区会话。
- 关闭了 TLS 证书校验的下载。
- `private=1` 的种子，以及还不知道 `private` 标志的种子。

公开地址重定向到带临时签名的地址时，同样不得进入社区。

**自己的设备之间的代取有两处例外**，条件见 3.12 节。它们不适用于查询、上报、公告和社区撮合：

- 地址带签名或有效期参数、或者重定向到这样的地址时，可以代取。发给控制面的地址必须先按 3.13 节去掉这些参数。
- 任务经代理或 VPN 下载时，可以代取，前提是用户已经知道其他设备会用真实的 IP 地址访问来源。

其余各项仍然不得代取。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-PRIVACY-01 | 必须 | 在发出任何包含该资源的社区请求之前完成检查。检查最初的地址、每一次重定向、实际连接的地址和网络出口。任何一项不确定时，按私有处理 | 宿主 | 接入验收 |
| FLH-PRIVACY-02 | 不得 | 提交带凭据、签名参数或内网地址的资源。控制面只按参数名、地址中的用户名和密码，以及 Telegram 的 `bot<编号>:<令牌>` 形式识别秘密。它看不到重定向和请求头，也认不出路径中的随机秘密，例如分享链接。这些只能由宿主按 FLH-PRIVACY-01 排除 | 控制面 | `cloud:private_and_signed_urls_are_refused`、`cloud:long_lived_keys_are_refused_however_they_are_spelled`、`cloud:custom_keys_that_are_urls_pass_the_same_gate` |
| FLH-PRIVACY-03 | 必须 | HTTP 资源写明强 ETag。FTP 资源写明修改时间，地址中不带用户名和密码。BT 资源写明 `private: false`。控制面只看到写明的内容，是否属实由宿主负责 | 控制面 | `cloud:only_strong_etags_bind_a_version`、`cloud:torrents_need_a_known_public_flag_and_ftp_needs_anonymous_access` |
| FLH-PRIVACY-04 | 必须 | 解析种子元数据并确认是公共种子之后，才写 `private: false` | 宿主 | 接入验收 |
| FLH-PRIVACY-05 | 不得 | 把凭据、Cookie 或私有资源的地址写进投诉说明或发给社区的任何其他字段。公告的 `endpoints` 不受此限 | 宿主 | 接入验收 |
| FLH-PRIVACY-06 | 必须 | 上报时，`fileName` 写来源给出的文件名，不写用户在本机改过的名称 | 宿主 | 接入验收 |

### 3.5 内容的使用与显示

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-CONTENT-01 | 必须 | 只有同时满足以下条件才使用对端：用户已经同意；3.4 节的检查全部通过；`trust` 为 `verified`，或者 FLH-CONTENT-02 不要求独立证据。库的 `admit_resource` 作同样的判断 | 宿主 | 接入验收 |
| FLH-CONTENT-02 | 必须 | 查询结果的 `classes` 与 `/config` 的 `verifiedOnlyClasses` 有交集时，只有 `trust` 为 `verified` 才能使用对端。使用库时，把 `admit_resource` 的 `high_risk` 设为 `true` | 宿主 | 接入验收 |
| FLH-CONTENT-03 | 必须 | 运营者要求独立证据的类别，不能只凭社区佐证取得票据。已签发的票据会被吊销 | 控制面 | `cloud:verified_only_classes_revoke_community_tickets` |
| FLH-CONTENT-04 | 不得 | 把 `trust` 为 `community` 的内容显示为“已验证”“安全”或“官方”。不认识的 `trust` 值按 `community` 处理 | 宿主 | 接入验收 |
| FLH-CONTENT-05 | 不得 | 使用没有通过证明的对端数据 | 库 | `damage_anywhere_in_a_response_is_rejected`、`trailing_range_rejects_mutation_bad_proof_and_inexact_framing` |
| FLH-CONTENT-06 | 不得 | 在 `P2SP` 会话中使用通用流和数据报 | 库 | `p2sp_refuses_general_streams_and_datagrams` |
| FLH-CONTENT-07 | 必须 | 遇到未知的流类型时只结束这条流，会话继续 | 库 | `an_unknown_stream_kind_is_reset_and_the_session_goes_on`、`an_unknown_control_message_is_discarded` |
| FLH-CONTENT-08 | 必须 | 上报的 `originBytes` 等于文件长度，`peerBytes` 等于 0 | 控制面 | `cloud:impure_or_private_reports_are_refused` |
| FLH-CONTENT-09 | 不得 | 把含有对端数据的下载报成全部来自原始来源。控制面只能检查上报的数字 | 宿主 | 接入验收 |
| FLH-CONTENT-10 | 必须 | 社区不可用或请求被拒绝时，继续从原始来源下载 | 宿主 | 接入验收 |
| FLH-CONTENT-11 | 应当 | 为来自社区的文件提供举报入口，见 4.8 节 | 宿主 | 接入验收 |
| FLH-CONTENT-12 | 必须 | 使用对端之前，确认 `totalBytes` 等于原始来源给出的文件长度。不等时只用原始来源。文件含有对端数据时，确认整个文件与 `rootHash` 一致，再交给用户。原始来源的数据与 `rootHash` 矛盾时，按下表处理。后两项由库的 `DownloadTask` 完成，`RootTrust` 按下表选择。宿主用 `Exchange::read` 自己写文件时，后两项由宿主完成 | 宿主 | 接入验收 |
| FLH-CONTENT-13 | 必须 | 只用 `Exchange` 传输内容。会话期间一直循环调用 `Exchange::serve`，不上传时改为 `Exchange::decline`。它们返回的错误只结束一个请求。会话仍然有效时继续循环 | 宿主 | 接入验收 |

| `trust` | 含义 | `RootTrust` | 原始来源与 `rootHash` 矛盾时 |
|---|---|---|---|
| `verified` | 审核人为来源映射和内容都录入了独立证据 | `AuthenticatedRoot` | 任务报错并停止。把原因告诉用户，可以建议不使用社区重新下载 |
| `community` | 映射或内容由系统按社区佐证放行：多个账号在多个网络上报了相同的文件，这些账号可能属于其他应用。这不说明文件安全 | `Community` | 丢弃全部对端数据，只用原始来源下载，并提供 `mismatch` 投诉 |

发现矛盾之后，在下一次写入数据之前保存这个结果，并删除任务的检查点。否则重启之后，库会按错误的 `rootHash` 重新接受已经丢弃的数据。对这个资源不再使用这个 `rootHash`，也不再显示信任级别。

### 3.6 回执

回执是端点签名的陈述：在一张票据下收到并验证了多少字节，发出了多少字节。控制面用它审计传输和统计贡献。

**撮合得到的一张票据，一次传输，一份回执。** 通用通道的票据（3.14 节）没有回执。续票沿用原票据的 `traceId`，属于同一次传输，不另交回执。回执写建立会话时使用的那张票据。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-RECEIPT-01 | 必须 | 设置 `SessionGuards::events` 来接收回执。没有设置时，两端都拒绝 `P2SP` 票据 | 库 | `p2sp_without_an_event_sink_is_refused_on_both_sides`、`relayed_p2sp_without_an_event_sink_is_refused_on_both_sides` |
| FLH-RECEIPT-02 | 必须 | 每次传输最多产生一份回执。传输被丢弃时也产生 | 库 | `claimed_content_states_one_receipt_however_it_ends`、`a_dropped_exchange_emits_one_aborted_receipt`、`a_renewal_belongs_to_the_transfer_that_it_continues` |
| FLH-RECEIPT-03 | 必须 | 作为发起方，为撮合得到的每张票据交一份回执，不论是否连上。控制面只在欠交超过下文的限度时暂停设备 | 控制面 | `cloud:receipt_debt_suspends_at_the_threshold`、`cloud:unused_receipts_lift_the_suspension` |
| FLH-RECEIPT-04 | 必须 | 作为响应方，为每张传输过数据的票据交一份回执。没有人来连的票据可以不交。只有发起方的回执报告了字节时，控制面才会催交 | 控制面 | `cloud:receipt_debt_suspends_at_the_threshold`、`cloud:a_false_claim_does_not_lock_out_a_responder` |
| FLH-RECEIPT-05 | 必须 | 用票据写明的本端节点私钥签名，由取得票据的账号提交 | 控制面 | `cloud:receipts_are_owned_idempotent_and_keep_conflicts` |
| FLH-RECEIPT-06 | 必须 | 按下文“保存什么”存盘。写入磁盘之后，才进行下一步 | 宿主 | 接入验收 |
| FLH-RECEIPT-07 | 必须 | 按下文的表选择终止码，包括传输中断和崩溃之后 | 宿主 | 接入验收 |
| FLH-RECEIPT-08 | 不得 | 要过或发过数据之后写 `OK_UNUSED` 或 `ERR_UNREACHABLE`，即使一个字节也没有收到：对方可能已经计数，这一对回执会有争议。也不得填写自己知道不真实的字节数 | 宿主 | 接入验收 |
| FLH-RECEIPT-09 | 必须 | 回执的编码和签名与样例一致 | 宿主 | `conformance/v1/receipt.txt` |
| FLH-RECEIPT-10 | 应当 | 传输期间大约每 10 秒保存一次 `Exchange::totals` 的两个字节数 | 宿主 | 接入验收 |
| FLH-RECEIPT-11 | 必须 | 票据和回执按账号分开保存。另一个账号登录时，不用它提交前一个账号的回执，也不删除它们 | 宿主 | 接入验收 |
| FLH-RECEIPT-12 | 必须 | 更换节点密钥或撤回同意之后，保留旧私钥来补签和补交回执，直到用它进行的最后一次公告或撮合过去 7 天 | 宿主 | 接入验收 |
| FLH-RECEIPT-13 | 必须 | 对端拒绝提供、没有回应或者发来坏数据时，终止码写明是哪一种，不写成正常结束或者没有使用 | 库 | `the_receipt_names_the_fault_of_the_peer`、`a_peer_that_only_refuses_is_named_on_the_receipt`、`a_peer_that_leaves_before_it_delivers_is_named_on_the_receipt`、`a_peer_that_breaks_the_protocol_is_named_on_the_receipt`、`a_forged_or_cut_reply_is_named_on_the_receipt`、`a_deadline_tells_a_silent_peer_from_one_that_is_gone`、`local_failures_blame_nobody` |

**写哪一种回执**

从上到下，取第一种符合的情况：

| 情况 | 终止码 | 字节数 | 使用库时 |
|---|---|---|---|
| 进程丢失了状态，重启后补签 | `ERR_RECOVERED` | 最后一次存盘的值，没有就写 0 | `TransferReceipt::recovered` |
| 本端尝试过连接，但没有建立会话，或者还没有创建 `Exchange`，对端就结束了会话 | `ERR_UNREACHABLE` | 0 | `TransferReceipt::unreachable` |
| 票据或策略到期、策略吊销，或者本机的错误结束了传输 | [10 第 4.3 节](10-protocol-specification.md)的标签。到期写 `ERR_POLICY_DENIED` | 实际值 | `Exchange::finish(Some(code))` |
| 对端的回复不完整，或者没有通过校验 | `ERR_BAD_BLOCK` | 实际值 | 自动填写 |
| 对端仍然在线，但是到时限为止没有回应请求，之后也没有再送到数据 | `ERR_STALLED` | 实际值 | 自动填写 |
| 要数据时对端拒绝、超过时限或者已经离开，一次也没有送到 | `ERR_UNAVAILABLE` | 实际值 | 自动填写 |
| 没有要过也没有发过数据，包括从未尝试连接。没有人来连的响应方也写它 | `OK_UNUSED` | 0 | 没有 `Exchange` 时用 `TransferReceipt::unused`，否则自动填写 |
| 发起方没有要过数据，但是向对端发过 | `OK_SENT_ONLY` | 实际值 | 自动填写 |
| 连接断开，或者任务被取消 | `ERR_ABORTED` | 实际值 | 丢弃 `Exchange` |
| 传输正常结束 | 没有 | 实际值 | `Exchange::finish(None)` |

- “自动填写”指 `Exchange::finish(None)` 和丢弃 `Exchange` 都会写它，宿主不必判断。
- 字节数为 0 的两种回执，时长也写 0。补签的回执写最后一次存盘的时长，没有就写 0。
- “开始传输”指创建 `Exchange`。自行实现时，指第一次打开或接受 `P2SP` 流，或者收发可用性数据报。携带票据的流 0 不算。
- 要过数据、却没有收到任何数据时，写 0 和上表对应的终止码。
- `OK_UNUSED` 和 `ERR_UNREACHABLE` 在票据到期时、或者决定不再尝试时签。签名之后不得再使用这张票据和它的续票。
- 已经用过的票据不能再次建立会话，也不能再次开始传输（库返回 `ContentClaimed`）。这时不写回执：回执由已经开始的那次传输写。
- 收到的错误码是对端的说法，不照抄成终止码。对端不论用哪一种错误码拒绝，都写 `ERR_UNAVAILABLE`。
- “已经离开”指会话结束了，而且不是本端决定的，包括对端违反协议、网络中断和中继结束会话。本端先发现的票据到期和策略吊销不算。
- 控制面用发起方的回执判断对端是否真的提供了数据，见 3.11 节。因此本机的错误不得写成 `ERR_UNAVAILABLE`。要过数据、不足 15 秒就放弃的传输不算对端的失败，例如用户取消或者换了来源。更久之后仍然没有送到数据的算。

**保存什么**

1. **票据**：取得后立即保存，然后才使用它，或者推进收件箱的游标。
2. **“已使用”标记**：发起方在第一次尝试连接之前写，响应方在创建 `Exchange` 之前写。
3. **续票**：把新票据的编号和到期时间记在原票据名下。库在两端都用 `SessionRenewed` 事件给出它们。
4. **字节数**：按 FLH-RECEIPT-10 定期保存，同时保存哪些区间来自对端。否则重启之后会违反 FLH-CONTENT-09。
5. **回执**：签名后先保存，再提交。得到最终结果之后才删除，见 4.14 节。
6. **结束的票据**：`traceId`、到期时间和“回执已有最终结果”的标记，保留到票据到期。

**传输中断之后**

1. 结束 `Exchange`，得到回执，存盘并提交。发起方的回执被采信之后，这张票据不再占用同时进行的名额。按时间计算的签票次数不退还。
2. 已经验证并写入的数据仍然有效，不必重新下载。原始来源与 `rootHash` 矛盾时除外，见 3.5 节。
3. 不得再使用原来的票据。换一个 `requestId` 重新撮合，取得新票据。可以把原来的对端写进 `preferPeers`。

没有开始传输时不同：同一张票据在到期之前可以多次尝试连接，例如换一个地址，或者重新接入中继。

**崩溃或被强制结束之后**

1. 建立任何会话之前，按 FLH-POLICY-11 交回有“已使用”标记、尚未到期的票据。
2. 有标记、但还没有回执的票据，不论是否到期，都签 `ERR_RECOVERED` 回执。
3. 没有标记的票据在到期之前仍然可以使用。已经到期的，发起方写 `OK_UNUSED`。
4. 提交磁盘上的全部回执。
5. 重新撮合，继续下载。

**怎样算欠交**

- 按账号、设备和应用分别统计。换公钥不会清零。同一台设备上的另一个账号不受影响。
- 最后一张票据到期 10 分钟后，还没有交的回执算逾期。
- 交了 `OK_UNUSED` 或 `ERR_UNREACHABLE`，同样不再算欠交。
- 控制面对发起和响应两种角色，各查看最近 7 天内最新的 200 次传输，从已经到期、应当交回执的传输中取最新的 20 次。其中缺少的回执至少 5 份，并且超过一半时，暂停该设备。
- 暂停从下一次公告、撮合、代取撮合或连接自己的设备开始。这些请求返回 `fluxlink_receipts_overdue`，该设备不再被介绍给其他用户。已经建立的会话仍可续票。
- 补交之后立即恢复，不必重新公告。

**怎样补交**

1. 提交磁盘上保存的全部回执，再重试原来的请求。
2. 仍然返回 `owed` 时，为其中每一项补签：
   - 有这张票据的记录：按上面的表选择。
   - 本机的记录完整，但其中没有这张票据：`OK_UNUSED`。
   - 记录丢失过：`ERR_RECOVERED`，两个字节数和时长都写 0。
3. 提交之后，再重试一次。仍然欠交时停止公告和撮合，每小时重试一次。

`owed` 给出了除字节数、时长和终止码以外的全部字段，见 4.14 节。节点私钥丢失后无法补签。这些传输开始 7 天之后不再计入。

### 3.7 上传限制与重试

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-LIMIT-01 | 必须 | [上传] 执行 `/config` 中 `sharing.transfer` 的全部限制，见 4.3 节。不满足时停止上传。用户自己的设置更严格时，按用户的设置。无法判断某个条件是否满足时，按不满足处理 | 宿主 | 接入验收 |
| FLH-LIMIT-02 | 必须 | [上传] 默认限制上传速度和每日上传量。用户可以调整限制，也可以关闭上传 | 宿主 | 接入验收 |
| FLH-LIMIT-03 | 不得 | 在 `sharing.role` 为 `downloadOnly` 时上传。双方在会话里都可以要数据，因此作为发起方也不得上传 | 宿主 | 接入验收 |
| FLH-LIMIT-04 | 必须 | [上传] `sharing.version` 不是 `1` 时停止上传 | 宿主 | 接入验收 |
| FLH-LIMIT-05 | 必须 | 请求失败后，按应答给出的时间等待。应答没有给出时间时，从 5 秒开始，每次加倍，最长 5 分钟。获取策略时最长 15 秒 | 宿主 | 接入验收 |
| FLH-LIMIT-06 | 必须 | 不给 `downloadOnly` 的应用签发新票据，也不续票，自己的设备之间的通用通道除外。关联的两个应用中有一个是 `downloadOnly` 时也一样 | 控制面 | `cloud:download_only_apps_never_upload`、`cloud:renewals_follow_the_current_scope_and_role`、`cloud:the_stricter_sharing_rules_apply_to_linked_apps` |
| FLH-LIMIT-07 | 必须 | [上传] 使用库时，同时运行至少 8 个 `accept` 调用，并立即接入票据指定的中继，见 4.11 节。同一来源网络最多占用 4 个调用，每个最多 10 秒，因此一个不响应的来源挡不住其他对端 | 宿主 | 接入验收 |
| FLH-LIMIT-08 | 必须 | 没有连上、被对端拒绝，或者票据需要中继而本端不支持时，本任务把该对端写进 `excludePeers`，至少等 30 秒再撮合。连续失败时每次加倍，最长 5 分钟 | 宿主 | 接入验收 |

**停止上传**指：以 `items: []` 和 `uploadBytesPerSec: 0` 重新公告，已有会话改用 `Exchange::decline`。超出 `maxConcurrentUploads` 的会话也改用它。

### 3.8 版本与升级

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-VERSION-01 | 必须 | 公告、撮合、代取撮合、连接自己的设备和续票带请求头 `X-Fluxlink-Spec`，值是自己实现的规范版本，现在是 `1`。第三方应用不带它时，请求被拒绝 | 控制面 | `cloud:third_party_apps_must_declare_a_spec_version` |
| FLH-VERSION-02 | 不得 | 声明自己没有实现的版本。控制面无法核实 | 宿主 | 接入验收 |
| FLH-VERSION-03 | 必须 | 达到控制面要求的最低版本，才能公告、撮合、代取撮合、连接自己的设备和续票。其他接口不受影响 | 控制面 | `cloud:raising_min_spec_blocks_only_new_tickets` |
| FLH-VERSION-04 | 必须 | 只与规范版本相同的端点配对 | 控制面 | `cloud:different_spec_versions_are_never_paired` |
| FLH-VERSION-05 | 必须 | 收到 `fluxlink_upgrade_required` 时停止公告、撮合、代取撮合、连接自己的设备和续票，并提示用户升级。继续获取策略、提交回执和撤回公告 | 宿主 | 接入验收 |
| FLH-VERSION-06 | 必须 | 忽略应答中不认识的字段。不认识的取值按最严格的已知含义处理 | 宿主 | 接入验收 |

旧版本继续可用的时间见 [10 第 8.3 节](10-protocol-specification.md)。

### 3.9 关联应用

两个不同应用的用户默认不互助。只有运营者关联了这两个应用，并且双方都声明接受对方的应用，控制面才会撮合它们的用户。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-LINK-01 | 不得 | 接受用户没有同意的应用的票据。`CommunityGuard::accept_linked_apps` 只列出用户同意过的应用编号，默认为空 | 库 | `linked_app_ticket_needs_the_opt_in` |
| FLH-LINK-02 | 必须 | 已经关联，并且双方的 `acceptLinkedApps` 都列出对方的应用，才能取得跨应用的票据 | 控制面 | `cloud:linked_apps_need_the_link_and_both_declarations` |
| FLH-LINK-03 | 必须 | 接受之前，向用户逐个显示 `sharing.linkedApps` 中的应用名称，并说明那些应用的开发者和用户能看到本机的 IP 地址、节点标识和正在交换的内容 | 宿主 | 接入验收 |
| FLH-LINK-04 | 必须 | 公告和撮合中的 `acceptLinkedApps`，与交给库的应用编号一致 | 宿主 | 接入验收 |
| FLH-LINK-05 | 不得 | 接受把本端写成其他应用的票据 | 库 | `linked_app_ticket_is_refused_in_the_wrong_role`、`p2sp_claims_are_empty_or_name_another_app` |
| FLH-LINK-06 | 必须 | 任何一方的应用被吊销时结束会话 | 库 | `revoking_either_app_cuts_a_linked_session` |
| FLH-LINK-07 | 必须 | 解除关联时，吊销仍然有效的跨应用票据 | 控制面 | `cloud:unlinking_revokes_live_tickets` |
| FLH-LINK-08 | 必须 | 对每个关联应用单独征得同意，用户也可以单独取消。应用从 `linkedApps` 消失后，对它的同意失效，再次出现时按新应用处理。取消或失效时，立即用 `CommunityGuard::accept_linked_apps` 交回其余的编号，并重新公告。库随即结束与它的会话 | 宿主 | 接入验收 |

- 控制面在撮合和续票时检查两个应用的 `peerScope` 与 `role`，取更严格的一方。宿主只执行自己应用的 `sharing.transfer`。
- 票据额度由发起方的应用承担。

### 3.10 撤回同意与删除数据

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-EXIT-01 | 必须 | 用户随时可以撤回同意。撤回后立即停止查询、上报、公告、撮合、续票、读取收件箱和上传，结束全部社区会话，并调用 `DELETE /peers/announce`。调用失败时重试，直到成功或公告到期 | 宿主 | 接入验收 |
| FLH-EXIT-02 | 必须 | 公告撤回之后，该节点不再作为响应方取得新票据，也不能续票 | 控制面 | `cloud:a_withdrawn_responder_is_not_renewed_even_after_coming_back`、`cloud:an_announcement_in_flight_cannot_undo_a_withdrawal` |
| FLH-EXIT-03 | 必须 | 撤回同意之后，仍然提交已有票据的回执 | 宿主 | 接入验收 |
| FLH-EXIT-04 | 必须 | [上传] 停止共享之后，删除只为共享而保留的数据 | 宿主 | 接入验收 |
| FLH-EXIT-05 | 必须 | 账号注销或停用之后，吊销它的票据 | 控制面 | `cloud:departed_accounts_are_revoked_even_without_announcing`、`cloud:disabled_accounts_are_revoked_in_the_next_policy` |
| FLH-EXIT-06 | 必须 | 告诉用户怎样注销社区账号，以及哪些记录不会随之删除 | 宿主 | 接入验收 |
| FLH-EXIT-07 | 必须 | 撤回同意之后，在 FLH-RECEIPT-12 的期限结束时，删除节点私钥和保存的票据。账号注销后立即删除。再次加入时生成新的密钥 | 宿主 | 接入验收 |

控制面这样处理数据：

- 票据、回执、已办结的投诉和已更换的旧公钥，在保留期结束后删除。保留期缺省 180 天，运营者可以设为 7 至 3650 天。票据和回执从会话的最后一张票到期起算，投诉从办结起算，旧公钥从控制面最后一次见到它起算。
- 当前登记的公钥在账号存在期间一直保留，撤回同意之后也一样。
- 账号注销后，删除它的上报佐证和已办结的投诉，最迟约一天后删除它的节点登记和共享记录。以下记录**不会**随账号删除：
  - 票据和回执，保留到保留期结束。
  - 已封禁的节点登记，永久保留。
  - 仍在生效的账号封禁。邮箱只以 HMAC 保存，封禁到期后删除，没有期限的一直保留。以后使用同一邮箱的账号会继承它。
  - 未办结的投诉，以及已经成立、但内容仍在待审的投诉。两者都去掉投诉人。
- 代取与下载上报的记录保留 180 天，不随上面的保留期设置改变。账号注销后删除下载记录，代取会话去掉账号、设备和公钥。经手文件的去密网址、大小和域名永久保留。
- 治理日志和透明日志永久保留。

### 3.11 加速资格

运营者可以要求：账号近期共享过，或者是会员，才能使用别人的设备加速。规则由控制面执行，票据里没有这些信息。`/config` 的 `acceleration` 说明规则是否生效，见 4.3 节。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ACCEL-01 | 必须 | 规则生效后，没有资格的账号只能取得自己设备的票据 | 控制面 | `cloud:sharing_unlocks_community_devices_at_once_but_only_while_it_lasts`、`cloud:own_devices_help_without_a_basis_and_either_end_may_renew` |
| FLH-ACCEL-02 | 必须 | 双方是不同账号时，只有发起方能续票。规则生效后，每次续票重新检查它的资格 | 控制面 | `cloud:community_sessions_end_once_the_requester_loses_its_basis` |
| FLH-ACCEL-03 | 必须 | 没有在接受社区请求的设备，不为其他账号服务 | 控制面 | `cloud:switches_decide_who_helps_whom`、`cloud:a_helper_that_stops_accepting_is_not_renewed_for_others` |
| FLH-ACCEL-04 | 必须 | “使用社区加速”“为社区提供加速”“帮我的其他设备”互相独立。后两项是默认关闭的开关，分别征得同意。第一项是开关，或按 FLH-CONSENT-06 自动生效。公告的 `switches` 与它们一致 | 宿主 | 接入验收 |
| FLH-ACCEL-05 | 必须 | [上传] 暂停或恢复共享之后立即重新公告，如实填写 `accepting` 和 `pausedBy` | 宿主 | 接入验收 |
| FLH-ACCEL-06 | 必须 | [上传] 在公告中写了 `maxSessions` 时，会话再多也始终多接待一个 | 宿主 | 接入验收 |
| FLH-ACCEL-07 | 必须 | 没有资格时照常从原始来源下载，并告诉用户原因和取得资格的办法 | 宿主 | 接入验收 |
| FLH-ACCEL-08 | 必须 | `acceleration.mode` 不是 `open` 时，向用户显示它的共享状态，见 4.16 节。`enforceAt` 还没有到时，同时显示这个日期 | 宿主 | 接入验收 |

**怎样取得资格**

满足一项即可：

- 是会员。
- 账号下有一台设备正在共享。它可以使用另一个应用。
- 账号还有用共享换来的加速时长。近 7 天的共享时间按 `acceleration.exchangePercent`% 换成加速时长，并按时间先后扣掉已经用掉的时间，余额不低于零：过去用掉的不会从之后共享换来的时长里再扣。宿主直接显示 `GET /me` 的 `remainingMinutes`，不要自己计算。几台设备同时共享或同时加速，都只算一次。

会员和正在共享的账号使用加速时不扣时长。时长以 5 分钟为一格，签出或续签社区票据时计入当时的一格。用完之后续票被拒绝，进行中的下载改从原始来源继续。运营者改动倍率之后立即生效，也作用于已经攒下的时长。

只下载的软件不能共享。规则生效后，它的用户须是会员，或者在另一个应用里共享。

**怎样算正在共享**

控制面大约每 30 秒检查一次下列各项。时长以 5 分钟为一格，八成以上的检查都符合，这一格才计入。两次检查之间关过共享的，后一次不算符合。撤回公告和重新登记公钥也算关过。

- 公告的 `accepting` 是 `true`，并且设备一直在读取收件箱。
- `uploadBytesPerSec` 至少是 `acceleration.minUploadBytesPerSec`（默认 500000），或者 `uplinkBytesPerSec` 的 `acceleration.minUplinkPercent`%（默认 30），取较小的一个。没有写 `uplinkBytesPerSec` 时，至少是前者。这两项由运营者设置，每个应用可以不同，从下一次公告起生效。用户的上传上限达不到时，向他显示“不算共享”。
- 公告了至少一个能提供数据的内容。
- 近 `acceleration.checkValidDays` 天（默认 7）通过过一次检查。天数由运营者设置，不随 `/config` 下发。运营者开启“采信代取声明”之后，能够代取的设备不需要这一项和上一项。
- 没有因为检查失败而暂停。账号下有设备近 30 天暂停过时，从来没有通过检查的其他设备也要先通过一次。

帮自己的设备代取这个过程不算共享。只有运营者开启“采信代取声明”时，能够代取的设备才凭这一声明算作正在共享。

**控制面怎样检查**

- 每次撮合都是一次检查。依据是发起方的回执，不看响应方的说法。
- 送到 256 KiB 以上、经过校验的数据，算作通过。
- 响应方被要过数据却一次也没有送到、在线却不回应请求，或者发来坏数据，而同一次撮合中另一个网络的响应方正常送到了数据，算作失败。送到数据之后离线不算。
- 双方在同一个网络出口后面时，通过和失败都不计。
- 先后按签票的时刻计算，与回执什么时候交来无关。
- 来自不同账号和不同网络的失败连续达到一定次数，设备就暂停计入。它仍会得到票据，通过检查之后恢复。
- 控制面可以在一次撮合中另外附带几台设备来检查（默认至多 2 台，由运营者设置），因此票据可能比 `limit` 多。它们与其他票据没有区别，照常使用并交回执。
- 附带的会话不受 `maxSessions` 限制，每台设备同时只有一个，所以宿主要始终多接待一个。拒绝它也算失败。

---

### 3.12 代取

**请求方**正在下载一个文件。同一账号的另一台设备，或者同意互助的其他用户的设备，是**代取设备**：它自己访问原始来源，把取得的字节经加密会话交给请求方。会话的规则见 [10 第 5.9 节](10-protocol-specification.md)。

FluxLink 库不解析网址，也不发 HTTP 请求。因此下面关于网址、地址和 HTTP 的要求都由宿主执行。代取设备在 `AssistOrigin::open` 里检查，全部通过之后才访问来源。

除另有说明外，本节的要求对两类代取设备都适用。其他用户的设备另有要求，见本节末尾的“社区代取”。

**同意与配对**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-01 | 必须 | [上传] 用户打开“帮我的其他设备”之后，才公告 `assist: true` 并代取。这个开关默认关闭，与另外两个开关分别征得同意 | 宿主 | 接入验收 |
| FLH-ASSIST-02 | 必须 | 使用代取或打开开关之前，说明下面列出的事项 | 宿主 | 接入验收 |
| FLH-ASSIST-03 | 必须 | 同一账号的每一对设备第一次互助之前，在两边各由用户确认一次，并保存对方的节点标识。对方的标识改变时重新确认。登录同一个账号不等于可信。请求方把没有确认的设备写进 `excludePeers`，代取设备以 `Policy` 拒绝没有确认的请求方 | 宿主 | 接入验收 |
| FLH-ASSIST-04 | 必须 | 用户关闭开关或撤回同意之后，立即结束代取会话，并重新公告 | 宿主 | 接入验收 |

必须说明的事项：

- 代取设备会用自己的真实 IP 地址访问其他设备要的地址。它开着代理或 VPN 时也一样。
- 来源网站会看到同一个文件由几个 IP 地址下载。
- 控制面记录每一个这样下载的文件：去掉签名参数的地址、大小、版本标识、账号、设备、时间和字节数。
- 完整的地址，包括其中的签名参数，会交给自己的另一台设备。
- 代取占用那台设备的下行和上行带宽，并计入它的流量。

**请求方**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-05 | 必须 | 发给控制面之前，按 3.13 节去掉网址中的秘密。完整的网址只经加密会话交给代取设备 | 宿主 | `conformance/v1/resource-hash.json` |
| FLH-ASSIST-06 | 不得 | 代取需要 Cookie、`Authorization` 或其他附加请求头的资源，以及关闭了证书校验的下载 | 宿主 | 接入验收 |
| FLH-ASSIST-07 | 必须 | 本机对来源的第二个分段请求成功之后，才请求代取。只能用一次的链接会因此被识别出来，不会被代取用掉 | 宿主 | 接入验收 |
| FLH-ASSIST-08 | 必须 | 有发布者公布的强摘要时，用它核对完成的文件。不符时，重新向来源取得各设备交付的块，找出并停用给错数据的设备 | 宿主 | 接入验收 |
| FLH-ASSIST-09 | 必须 | 没有强摘要时，从每台设备已经交付的块中随机挑 3 块，向来源重取并比较，不足 3 块时全部比较。收到之后才挑选。不符时停用这台设备，并重取它交付的全部块 | 宿主 | 接入验收 |
| FLH-ASSIST-10 | 不得 | 把只经过抽查的文件显示为已验证。标为“仅由自己的设备提供” | 宿主 | 接入验收 |
| FLH-ASSIST-11 | 不得 | 用 `POST /catalog/report` 上报含有代取数据的文件 | 宿主 | 接入验收 |
| FLH-ASSIST-12 | 应当 | 下载结束后，用 `POST /downloads/report` 上报结果。没有收到应答时，用同一个 `reportId` 重试，最长 7 天 | 宿主 | 接入验收 |

**代取设备**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-13 | 必须 | [上传] 访问来源之前，用请求中的网址、文件长度和版本按 3.13 节算出资源哈希。它与票据声明中的哈希不同时，以 `Policy` 拒绝。否则对方可以在控制面登记一个网址，实际代取另一个，从而绕过封禁 | 宿主 | `conformance/v1/resource-hash.json` |
| FLH-ASSIST-14 | 必须 | [上传] 只连接公网地址，范围见 3.13 节第 4 步。自行解析域名，并在每次连接时检查实际连接的 IP 地址，不能只检查域名。重连和重定向也一样 | 宿主 | 接入验收 |
| FLH-ASSIST-15 | 不得 | [上传] 连接 [Fetch 标准](https://fetch.spec.whatwg.org/#port-blocking)禁用的端口，例如 SMTP 和 SSH。其他端口都允许 | 宿主 | 接入验收 |
| FLH-ASSIST-16 | 必须 | [上传] 最多跟随 5 次重定向。每一次都重新检查协议、地址和端口。重定向后的地址不保存、不上报，也不写日志 | 宿主 | 接入验收 |
| FLH-ASSIST-17 | 不得 | [上传] 连接本机网络的路由器和其他设备：拒绝本机的公网 IPv4 地址，以及本机所在的 IPv6 /56。连接之前，另以跳数 1 试连同一地址，能够连上时也拒绝 | 宿主 | 接入验收 |
| FLH-ASSIST-18 | 必须 | [上传] 只发 `GET`，带上 `Range` 和 `Accept-Encoding: identity`。有强 ETag 时带上 `If-Range`。不带 Cookie、`Authorization` 或对方指定的其他请求头。校验 TLS 证书 | 宿主 | 接入验收 |
| FLH-ASSIST-19 | 不得 | [上传] 转发 `206` 以外的应答。`Content-Range` 的起点、终点和总长度须与请求相符，应答不得带有其他 `Content-Encoding`。总长度不同，或者版本按 3.13 节比较不同时，回答 `Changed`。来源忽略 `Range` 时回答 `NotDivisible` | 宿主 | 接入验收 |
| FLH-ASSIST-20 | 必须 | [上传] 系统开着代理或 VPN 时，把访问来源的连接绑定到物理网卡。不能绑定时以 `Policy` 拒绝 | 宿主 | 接入验收 |
| FLH-ASSIST-21 | 必须 | [上传] 遵守 3.7 节的上传限制和用户自己的设置。不满足时以 `Policy` 拒绝，用完每日上传量时以 `Quota` 拒绝 | 宿主 | 接入验收 |
| FLH-ASSIST-22 | 必须 | [上传] 来源返回 429 或 503 时减少并行连接，并遵守 `Retry-After`：被拒绝的连接和新的连接等到它过去，来源仍在正常应答的连接可以继续。使用库时由 `LaneControl` 计算 | 宿主 | 接入验收 |
| FLH-ASSIST-32 | 应当 | [上传] 代取设备的会话使用 BBR 拥塞控制。使用库时把 `PeerConnConfig::congestion` 设为 `CongestionControl::Bbr` | 宿主 | 接入验收 |

选择 BBR 的原因：拥塞控制只作用于发送方，所以由代取设备选择。库的默认值仍是 CUBIC，它每次丢包都缩小窗口，在丢包的线路上几乎传不动。在模拟的线路上（3 MB/s、往返 100 ms、随机丢包 1%、一台代取设备），BBR 用到线路的 76%–91%，CUBIC 只有 4%–5%。测试是 `fluxlink-lab` 的 `one_helper_fills_a_long_path_that_loses_packets`。BBR 不会限制上传速度，FLH-LIMIT-01 与 FLH-LIMIT-02 的限制仍须由宿主执行。

**数量跟随带宽**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-23 | 不得 | 用固定的小数量限制代取设备、并行连接、预读或同时上传。去留和数量由实测的速率决定。只有保护内存、保护来源、用户自己设置和运营者在 `/config` 中设置的上限例外 | 宿主 | 接入验收 |
| FLH-ASSIST-33 | 必须 | 执行 `/config` 中的 `assist.maxOriginConnections`，下载的设备和代取的设备都执行。`0` 表示不另加限制。再次读到不同的值时，对正在进行的下载也生效。使用库时调用 `LaneControl::set_limit` | 宿主 | 接入验收 |
| FLH-ASSIST-34 | 必须 | 本机的下行还有余量时才请求代取，已经跑满时不请求，也不增加代取设备。使用库时，`Planner::helpers_wanted` 大于零才请求 | 宿主 | 接入验收 |
| FLH-ASSIST-35 | 应当 | 为每个网络保存 `Planner::downlink` 的两个字段，下次在同一个网络上下载时交给 `Planner::expect_downlink`。它只留在本机，不上报 | 宿主 | 接入验收 |
| FLH-ASSIST-36 | 应当 | 社区设备暂停之后结束它的会话并提交回执，让它去帮助别人。自己的设备可以保持连接 | 宿主 | 接入验收 |
| FLH-ASSIST-24 | 必须 | 代取设备的缓冲来自全部会话共用的一份内存预算。预算用完时回答 `Busy`，不排队。预算默认 256 MiB，宿主可以调整 | 库 | `an_exhausted_budget_refuses_until_a_cancelled_reply_returns_it` |

**连续失败**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-31 | 必须 | [上传] 连续 3 个 `Fetch` 请求都没有得到相符的 `206` 时结束会话，使代取不能用来探测网络。连接不上来源、来源拒绝、应答不符，以及资源、地址或端口没有通过检查，都算一次。得到一个相符的 `206` 之后重新计数。来源返回 429 或 503、本机回答 `Busy` 或 `Quota`，以及请求方提前停止，既不计数，也不清零 | 宿主 | 接入验收 |

**票据、会话与封禁**

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-25 | 必须 | 只接受双方是同一个应用、声明合法、没有内容绑定，并且中继配额不超过 64 KiB 的代取票据 | 库 | `assist_ticket_is_admitted_for_both_parties`、`assist_ticket_needs_its_own_scope_claims_and_a_small_relay_quota`、`own_device_ticket_of_another_app_is_refused_even_if_linked` |
| FLH-ASSIST-26 | 必须 | 只有票据的发起方能请求代取。响应方打开的流被重置，会话继续 | 库 | `the_ticket_assigns_the_roles`、`a_requester_resets_the_streams_of_a_helper` |
| FLH-ASSIST-27 | 必须 | 一次代取最多产生一份回执，规则与内容会话相同 | 库 | `the_receipt_follows_the_rules_of_content` |
| FLH-ASSIST-28 | 必须 | 自行去掉网址中的秘密，再计算资源哈希，不使用客户端给出的哈希。秘密不进入数据库、日志和应答 | 控制面 | `cloud:assist_urls_lose_their_secrets_and_stay_canonical`、`cloud:assist_hashes_bind_url_size_and_strong_etag_only`、`cloud:the_secret_part_of_a_signed_url_is_never_kept_or_repeated` |
| FLH-ASSIST-29 | 必须 | 为同一账号全部符合条件的在线设备签发票据，不抽样。运营者设置了 `assist.maxHelpers` 时，一个任务同时帮忙的自己的设备不超过这个数；调低之后只续最早开始的几台。社区帮手数另按用户类型限制，见 4.3 节。请求没有写 `community: true` 时，其他账号的设备不会被选中 | 控制面 | `cloud:every_own_device_gets_a_ticket_and_a_delivery`、`cloud:fifty_files_at_once_are_all_served`、`cloud:lowering_the_helper_limit_ends_the_surplus_sessions`、`cloud:other_accounts_are_never_asked` |
| FLH-ASSIST-30 | 必须 | 代取设备关闭开关、文件被封禁，或者运营者的规则不再允许之后，不再签票和续票 | 控制面 | `cloud:an_assist_ticket_ends_when_the_helper_turns_a_switch_off`、`cloud:a_banned_file_ends_the_assist_chain`、`cloud:switching_a_function_off_ends_its_ticket_chain` |

**社区代取**

票据声明的种类是 `2`。协议不限制谁可以请求，资格与数量由控制面按用户类型决定。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-ASSIST-37 | 必须 | “请其他用户帮忙”与“[上传] 帮其他用户下载”是两个独立的开关，默认关闭。打开之前说明：链接会交给陌生人；帮忙的设备会用自己的真实 IP 地址和流量访问陌生人给出的地址 | 宿主 | 接入验收 |
| FLH-ASSIST-38 | 不得 | 把可能含有秘密的网址交给其他用户的设备。规范化去掉过任何内容，或者网址带有查询参数时，都不请求社区代取 | 宿主 | 接入验收 |
| FLH-ASSIST-39 | 必须 | 按票据声明中签名的种类区分两类设备，不依据应答或投递里的其他字段。没有请求社区代取时，拒绝种类为 `2` 的票据 | 宿主 | 接入验收 |
| FLH-ASSIST-40 | 必须 | 没有强摘要时，除了 FLH-ASSIST-09 的 3 块，再从社区设备交付的块中随机抽查十分之一。不符时的处理相同 | 宿主 | 接入验收 |
| FLH-ASSIST-41 | 必须 | 含有社区设备的数据并且只经过抽查时，标为“未完整校验”，并以 `community` 上报 | 宿主 | 接入验收 |
| FLH-ASSIST-42 | 必须 | 只在请求方要求、代取设备同意、双方都没有被封禁，并且运营者的规则允许时，才为不同账号签发代取票据。每次续票重新检查，只有请求方可以续票 | 控制面 | `cloud:strangers_help_only_when_the_operator_and_both_users_agreed`、`cloud:each_kind_of_user_has_its_own_limit`、`cloud:links_with_secrets_and_banned_accounts_stay_out_of_the_community`、`cloud:community_help_ends_with_the_right_to_it` |

社区设备交付的块还没有签名，给错数据的设备只会被这一次下载停用，见 [10](10-protocol-specification.md) 的待定事项。

**回执。** 代取会话同样按 3.6 节存盘、签名和提交。使用库时，用 `AssistSession::finish` 代替 `Exchange::finish`，“创建 `Exchange`”相应地指创建 `AssistSession`。回执没有内容标识。`verified_bytes` 只计请求方采用的完整块。控制面不催交代取的回执，缺少它们不会使设备暂停。

**会话何时结束。** 调度可能把一台设备暂停几分钟，之后又立即需要它。因此没有请求时，双方都保持会话打开，请求方照常续票。下载结束后，请求方关闭会话。续票返回 `fluxlink_assist_disabled` 时，让本会话到票据到期为止，下载继续从来源和其他代取设备进行，见 4.17 节。

### 3.13 规范化网址与资源哈希

资源哈希说明“哪个网址的哪个版本”。请求方、代取设备和控制面各自计算它，结果必须逐字节相同。样例见 `conformance/v1/resource-hash.json`：46 个网址及其规范形式和哈希，以及 23 个必须拒绝的网址。

输入是网址、文件长度和 ETag（可以没有）。

**规范化网址**

1. 去掉首尾空白。为空或长于 8192 字节时拒绝。
2. 按 [WHATWG URL 标准](https://url.spec.whatwg.org/)解析。只接受 `http` 和 `https`。解析器会把协议和主机转成小写、把国际化域名转成 Punycode、去掉默认端口，并处理 `.` 与 `..`。已有的百分号编码保持原样。
3. 带有用户名或密码时拒绝。
4. 主机不是公网主机时拒绝：
   - 域名：`localhost`、没有点的名称，以及以 `.localhost`、`.local`、`.internal`、`.localdomain` 或 `.lan` 结尾的名称。末尾的点不参与比较。
   - IPv4：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`224.0.0.0/4` 和 `240.0.0.0/4`。
   - IPv6：`::`、`::1`、`fc00::/7`、`fe80::/10` 和 `ff00::/8`。`::ffff:0:0/96`、`::/96`、`64:ff9b::/96` 和 `2002::/16` 中嵌入的 IPv4 地址，按上一项检查。
5. 处理查询串。以 `&` 分成若干项，去掉以下各项，其余按原来的顺序和编码用 `&` 连接：
   - 空的项。
   - 名称属于 4.6 节参数名的项。名称是第一个 `=` 之前的部分，先按 `application/x-www-form-urlencoded` 解码，再比较。没有 `=` 的项，整项是名称。
   - 签名的附属参数，见下表。
6. 处理路径。以 `/` 分成若干段，每段依次检查：
   - 解码后是 `bot<数字>:<令牌>`，并且令牌至少 20 字节时，这一段改为 `bot<数字>`。
   - 否则用 `;`、`,`、`&` 和 `~` 分成若干部分。遇到第一个含有 `=`、并且名称属于 4.6 节参数名的部分时，从它前面的分隔符开始，去掉这一段余下的全部内容。
   - 一段因此变空时，去掉整段。它后面必须还有保留下来的非空段，否则**拒绝**：这时只有秘密能说明是哪个文件。
   - 去掉过内容的路径中，仍有以 `hmac=` 开头的部分时**拒绝**。含有 `/` 的签名会这样断开。
   - 重新处理 `.` 与 `..`。
7. 去掉 `#` 及其后的部分。查询串为空时，连同 `?` 一起去掉。
8. 结果长于 2048 字节时拒绝。

对规范网址再做一次规范化，结果不变。

附属参数只在**同一个查询串**里有对应的签名参数时才去掉。它们单独出现时可能指明文件，因此保留。名称的比较方式与 4.6 节的“等于”相同：

| 签名参数 | 同时去掉 | 来源 |
|---|---|---|
| `sig` | `se`、`st`、`sp`、`sv`、`sr`、`spr`、`sip`、`ss`、`srt`、`skoid`、`sktid`、`skt`、`ske`、`sks`、`skv` | Azure 共享访问签名 |
| `hm` | `ex`、`is` | Discord 附件 |

**ETag。** 去掉首尾空白。只使用强 ETag：以双引号开头和结尾，中间不为空，不含双引号和控制字符，连同引号最长 256 字节。其他情况，包括 `W/` 开头的弱 ETag，都按没有处理。

**资源哈希**是以下字节依次连接后的 SHA-256，整数都是大端：

| 顺序 | 内容 |
|---|---|
| 1 | ASCII `fluxlink-resource-v1`，20 字节，没有长度前缀 |
| 2 | `u32` 字节数，再加规范化网址 |
| 3 | `u64` 文件长度 |
| 4 | `u32` 字节数，再加强 ETag，连同双引号。没有时字节数为 0 |

**在 `Fetch` 请求中**，`resource` 写完整的网址，包括签名参数，编码为 UTF-8。`total_bytes` 写文件长度。`version` 写来源给出的版本标识：一个种类字节，再加应答头的原值。来源什么都没有给出时，整个字段为空。

| 种类 | 其余字节 |
|---|---|
| `0x01` | 强 ETag，连同双引号 |
| `0x02` | 弱 ETag，连同 `W/` 和双引号 |
| `0x03` | `Last-Modified` 的值 |

- 有几种时，写表中靠前的一种。有强 ETag 时必须写 `0x01`，否则算出的哈希与票据不符。
- 代取设备用网址、文件长度和种类 `0x01` 的 ETag 计算哈希。其他种类按没有 ETag 计算。
- 代取设备把 `version` 与来源给它的同一种标识逐字节比较，不同时回答 `Changed`。来源没有给它同一种标识时不比较。不认识的种类按空处理。

已知的局限：

- 路径中的随机秘密，例如分享链接，没有可以识别的名称，不会被去掉。3.4 节禁止代取这样的资源。
- 只靠查询串中的秘密指明文件时，例如 `/download?token=…`，不同的文件得到同一个规范网址，只能靠长度和 ETag 区分。封禁这个网址会影响其中的全部文件。

### 3.14 自己的设备之间的通用通道

协议负责打洞，并提供经过认证、加密的通道。上面传什么由宿主决定。会话的规则见 [10 第 3.2 节](10-protocol-specification.md)。

<!-- requirements -->
| 编号 | 级别 | 要求 | 强制方 | 验证 |
|---|---|---|---|---|
| FLH-DEVICE-01 | 必须 | 只为同一账号的设备签发这种票据 | 控制面 | `cloud:every_device_of_the_account_is_found_and_nobody_else`、`cloud:links_reach_every_own_device_that_is_online` |
| FLH-DEVICE-02 | 必须 | 只接受双方是同一个应用、没有内容绑定的票据。内容接口和代取接口在这种会话上报错 | 库 | `device_link_ticket_is_admitted_whatever_its_claims_and_relay_quota`、`own_device_ticket_of_another_app_is_refused_even_if_linked` |
| FLH-DEVICE-03 | 必须 | 第一次连接之前，按 FLH-ASSIST-03 在两边确认对方的设备。收到没有确认的设备的票据时，不建立会话 | 宿主 | 接入验收 |
| FLH-DEVICE-04 | 必须 | 把对方送来的数据当作不可信的输入：限制长度，并检查格式和文件路径。执行命令或写入文件之前，取得用户的授权 | 宿主 | 接入验收 |
| FLH-DEVICE-05 | 不得 | 用这种会话传送从社区取得的内容，或者替其他用户转发数据，以绕过票据、回执和封禁 | 宿主 | 接入验收 |
| FLH-DEVICE-06 | 必须 | 不使用通用通道的软件忽略收件箱中 `scope` 为 2 的票据，照常推进游标 | 宿主 | 接入验收 |

这种会话没有回执，也不计入每日的票据额度。

**按时间筛选票据时注意**：控制面把每张票据的签发时间 `issued_at` 写早 5 秒，用来容忍慢一些的时钟（见 4.1 节）。这适用于所有种类的票据。因此刚收到的票据，签发时间可能早于本机发出请求或启动的时刻，不能据此当作旧票据丢弃。用 `ticketId` 识别重复，用游标判断是否处理过（4.12 节），用 `expiresAt` 判断是否过期。

---

## 4. 控制面接口

### 4.1 通用约定

社区接口的基础路径是 `https://<控制面域名>/api/v1/fluxlink`，下文省略。

- 请求和应答是 JSON，字段名用 camelCase。`/policy/envelope` 返回策略原文，是例外。
- 表中没有标“必填”的请求字段都可以省略。省略时的含义写在说明里。
- 票据、回执、签名和公钥用标准 Base64（RFC 4648 第 4 节），带填充。
- 节点标识（`peerId`）是 64 个小写十六进制字符，即 32 B 公钥。票据编号、来源映射编号和哈希同样用小写十六进制。
- 时刻是 Unix 秒。`/me` 开头的接口例外，用 RFC 3339 文本。
- 整数不超过 2^53−1，可以放进 JSON 数字。
- 字节区间写作 `[起点, 终点]`，不含终点。
- 地址写作 `IP:端口`，IPv6 地址加方括号。

| 请求头 | 何时需要 |
|---|---|
| `Authorization: Bearer <访问令牌>` | 除标明“匿名”的接口外都需要。令牌必须绑定设备 |
| `X-Fluxlink-App-Key: <应用凭据>` | 编号 1000 及以上的应用，在上报、查询、登记、公告、撤回公告、撮合、代取撮合、连接自己的设备、续票和收件箱接口上需要 |
| `X-Fluxlink-Spec: 1` | 公告、撮合、代取撮合、连接自己的设备和续票需要。值是十进制整数，不带加号 |

出错时的应答：

```json
{ "code": "fluxlink_busy", "message": "供显示的说明", "retryAfterSecs": 30 }
```

`code` 是稳定的，`message` 会变化。`retryAfterSecs` 只在重试有用时出现。全部错误码见 4.17 节。

**时钟。** 端点用本机时钟检查票据和策略的有效期，控制面不会为时钟偏差报错。控制面把生效时间写早 5 秒，因此本机慢 5 秒以上时，新票据和新策略尚未生效。本机快 35 秒以上时，一版策略会在下一版到来之前过期。比较应答头 `Date` 与本机时间，慢 3 秒以上或快 30 秒以上时，应当提示用户校准系统时间。

### 4.2 账号与令牌

以下接口的路径以 `/api/v1/auth` 开头，只供运营者自己的应用使用。第三方软件不得使用它们，见本文开头。账号由用户在运营者自己的应用中创建，本文不说明注册接口。

`POST /api/v1/auth/login`（匿名）

```json
{ "account": "user@example.org", "password": "...", "deviceId": "6f1c...",
  "deviceName": "书房电脑", "devicePlatform": "windows", "appVersion": "1.4.0" }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `account`、`password` | 文本，必填 | 邮箱或账号的数字编号，以及密码 |
| `deviceId` | 文本，必填 | 1–128 个字符。首次运行时随机生成并保存，之后不变。不要使用硬件标识 |
| `deviceName`、`devicePlatform`、`appVersion` | 文本 | 供用户在设备列表中辨认 |

应答的 `status` 有两种：

- `ok`：`auth` 中有 `accessToken`、`refreshToken` 和 `expiresIn`（秒）。
- `deviceVerificationRequired`：控制面已经把验证码发到账号的邮箱，`ttlSeconds` 是它的有效秒数。向 `POST /api/v1/auth/login/verify` 再次提交同样的字段，并加上 `code`。这个接口的应答直接是 `auth` 的内容，没有外层的 `status`。`willReplaceDevices` 为 `true` 时，登录会让最久没有使用的设备下线，应当先告诉用户。

登录和 `login/verify` 的错误如下。都要告诉用户，不要自动重试：

| `code` | 状态 | 含义 |
|---|---|---|
| `invalid_credentials` | 401 | 账号或密码不对 |
| `invalid_code` | 401 | 验证码不对、已经用过或过期，或者已经输错 5 次。重新登录会发出新的验证码，60 秒内最多一封 |
| `account_disabled` | 403 | 账号已停用 |
| `registration_incomplete` | 409 | 账号还没有完成注册，要先在运营者的应用中完成 |
| `rate_limited` | 429 | 登录太频繁，或者验证码发得太多。稍后再试 |
| `mail_send_failed` | 502 | 验证码没有发出。稍后再试 |

令牌这样使用：

- 访问令牌有效 15 分钟。它是 JWT，字段的用途见 4.9 节。
- 刷新令牌有效 90 天，每次刷新后重新计算。`POST /api/v1/auth/refresh` 的请求是 `{ "refreshToken": "..." }`，应答给出新的令牌。用它们替换旧的。
- `POST /api/v1/auth/logout` 的请求是 `{ "refreshToken": "..." }`，它让刷新令牌失效。
- 社区接口返回 401 时，刷新令牌后重试一次。同一时间只发出一个刷新请求，其他请求等待它的结果。新令牌先存盘，再使用。刷新也返回 401 时，请用户重新登录，并保留还没有提交的回执。

### 4.3 读取配置：`GET /config?appId=<编号>`（匿名）

启动时读取一次，使用社区期间每 10 分钟读取一次。遇到不认识的 `key_id` 时立即重读，但每分钟最多一次。

```json
{
  "enabled": true, "protocolVersion": 2, "spec": { "current": 1, "min": 1 },
  "generation": "...", "policySequence": 1700000000000, "minPolicyEpoch": 12,
  "ticketKeys": [{ "keyId": "...", "publicKey": "..." }],
  "policyKey": { "keyId": "...", "publicKey": "..." },
  "log": { "origin": "...", "vkey": "...", "witnesses": [] },
  "relays": [{ "rvId": "...", "peerId": "...", "endpoints": ["192.0.2.1:3478"], "wsUrl": null, "region": "..." }],
  "probes": [], "minFileBytes": 1048576, "maxFileBytes": null,
  "rolloutPercent": 100, "connectionReports": false, "verifiedOnlyClasses": [],
  "sharing": {
    "version": 1, "appId": 1000, "peerScope": "any", "preferLocal": true, "role": "full",
    "transfer": { "maxUploadBytesPerSec": 0, "maxUploadPercent": 100 },
    "linkedApps": [{ "appId": 1001, "name": "..." }]
  },
  "acceleration": { "mode": "open", "enforceAt": null, "exchangePercent": 200, "contributorDevices": 3, "memberDevices": 5,
                    "minUploadBytesPerSec": 500000, "minUplinkPercent": 30 },
  "assist": { "enabled": true, "links": true, "audience": "everyone", "maxHelpers": 0, "maxOriginConnections": 0,
              "community": false, "memberHelpers": 16, "contributorHelpers": 8, "otherHelpers": 2 }
}
```

| 字段 | 类型 | 含义与处理 |
|---|---|---|
| `enabled` | 布尔 | `false` 时停止社区功能，见 4.17 节 |
| `protocolVersion` | 整数 | 票据版本。自己不支持时，不得使用社区 |
| `spec.min` | 整数 | 本应用需要的最低规范版本。大于自己的版本时，按 FLH-VERSION-05 处理 |
| `spec.current` | 整数 | 控制面实现的规范版本。更大时可以继续使用 |
| `generation` | 文本 | 与上次不同，说明控制面的在线表已经清空。重新公告 |
| `policySequence`、`minPolicyEpoch` | 整数或 `null` | 当前策略的序号，以及票据可接受的最低代次。用途见下文“启动时的下限” |
| `ticketKeys` | 列表 | 验证票据的公钥，按票据的 `key_id` 选用。更换期间有多把，见下文“更换签票公钥” |
| `policyKey` | 对象或 `null` | 只供核对，见 FLH-POLICY-01 |
| `log` | 对象或 `null` | 透明日志的名称、验证密钥和见证人，见 4.16 节。可以不处理 |
| `relays` | 列表 | 可以转发数据的中继。运营者没有允许中继时为空 |
| `probes` | 列表 | 只用于探测 NAT 和会合的节点，不能要求它们转发 |
| `minFileBytes`、`maxFileBytes` | 整数，后者可为 `null` | 长度在范围之外的文件不参与社区。`null` 表示没有上限 |
| `rolloutPercent` | 0–100 | 小于 100 时，一部分账号会收到 `fluxlink_not_in_rollout` |
| `connectionReports` | 布尔 | `true` 时才可以调用 4.15 节的接口 |
| `verifiedOnlyClasses` | 文本列表 | 需要独立证据的文件类别，见 FLH-CONTENT-02 |
| `sharing` | 对象 | 本应用的共享规则。没有登记的 `appId` 得到全局规则，`appId` 为 `null` |
| `acceleration` | 对象 | 谁可以使用别人的设备加速，见 3.11 节 |
| `assist` | 对象 | 代取（含社区代取）与设备直连的规则，见下文和 3.12 节 |

`relays` 与 `probes` 的每一项：`rvId` 是节点名称，即票据中 `relay_target` 的名称；`peerId` 是节点公钥；`endpoints` 是 UDP 地址；`wsUrl` 是 UDP 不通时使用的 `wss://` 地址，可为 `null`；`region` 是供显示的地区。

`sharing` 的字段：

| 字段 | 类型 | 含义与处理 |
|---|---|---|
| `version` | 整数 | 见 FLH-LIMIT-04 |
| `peerScope` | 文本 | 允许哪些节点互为对端：`any`、`country`、`region`、`carrier`、`region_and_carrier` 或 `exit`（同一公网出口）。由控制面执行，宿主不必处理 |
| `preferLocal` | 布尔 | 优先选择较近的对端。由控制面执行，宿主不必处理 |
| `role` | 文本 | `full`，或 `downloadOnly`。后者表示本应用得不到内容票据和代取票据，撮合总是返回空列表。查询、上报和 4.20 节的连接不受影响。见 FLH-LIMIT-03 |
| `linkedApps` | 列表 | 已经与本应用关联的应用，见 3.9 节 |
| `transfer` | 对象 | 见下表 |

`sharing.transfer` 的字段。没有出现的字段按“不限制”处理：

| 字段 | 类型 | 含义 |
|---|---|---|
| `maxUploadBytesPerSec` | 整数，字节/秒 | 上传速度上限。`0` 表示不限 |
| `maxUploadPercent` | 整数，百分比 | 最多占用实测上行带宽的百分比，与上一项同时生效。`100` 表示不限。实测值由宿主得出，只采用没有受本项限制时测得的值。还没有实测值时只执行上一项 |
| `dailyUploadBytes` | 整数，字节 | 每个本地自然日的上传量上限。`0` 表示不限 |
| `maxConcurrentUploads` | 整数 | 同时上传的会话数上限。`0` 表示不限 |
| `uploadWindows` | 列表 | 允许上传的时段，每项是 `{ days, startMinute, endMinute }`，取并集。空列表表示全天。`days` 是位掩码，第 0 位是周一。分钟数从本地零点算起，不含 `endMinute`。`endMinute` 不大于 `startMinute` 时，时段到次日结束，按开始那天计 |
| `allowMetered` | 布尔 | 是否允许在按流量计费的网络上传 |
| `allowOnBattery`、`minBatteryPercent` | 布尔、整数 | 是否允许用电池时上传，以及需要的最低电量。`0` 表示不要求 |
| `allowOnVpn` | 布尔 | 启用 VPN 期间，是否仍可上传以前不经 VPN 下载的内容 |
| `minFreeDiskBytes` | 整数，字节 | 可用磁盘空间低于此值时，不为共享保留数据。`0` 表示不要求 |
| `maxCacheAgeSecs` | 整数，秒 | 为共享保留的数据最长保存多久。`0` 表示不限 |

`acceleration` 的字段：

| 字段 | 类型 | 含义与处理 |
|---|---|---|
| `mode` | 文本 | `open`：不限制，不必提示用户。`observe`：不限制，显示共享状态。`enforce`：规则已经生效 |
| `enforceAt` | 整数，Unix 秒，或 `null` | 规则生效的时间，至少提前 14 天公布。`null` 表示没有定下日期。日期可能改动，以最近一次读到的为准 |
| `exchangePercent` | 整数，百分比，0–1000 | 共享换加速的倍率。`200` 表示共享 1 小时可以加速 2 小时。`0` 表示只有正在共享时才能使用。见 3.11 节 |
| `contributorDevices`、`memberDevices` | 整数 | 一个账号最多几台设备同时加速。前者用于共享的账号，后者用于会员 |
| `minUploadBytesPerSec` | 整数，字节/秒 | 上传上限不低于此值才算共享，见 3.11 节。默认 500000 |
| `minUplinkPercent` | 整数，1–100 | 实测上行带宽的这个百分比比上一项更小时，达到它即可。默认 30 |

`assist` 的字段。运营者随时可以修改，每个应用可以不同。协议和票据中没有这些规则。除最后一项外，都由控制面在撮合和续票时执行，宿主只用来决定界面显示什么：

| 字段 | 类型 | 含义与处理 |
|---|---|---|
| `enabled` | 布尔 | `false` 时不能用自己的设备代取，社区代取由 `community` 控制。已有的会话续票时返回 `fluxlink_assist_disabled`，最迟到票据到期时结束 |
| `links` | 布尔 | `false` 时不能使用 4.20 节的连接 |
| `audience` | 文本 | 谁可以用自己的设备代取：`everyone`，或 `member`（只限会员）。不影响社区代取和 4.20 节 |
| `maxHelpers` | 整数 | 一个下载任务同时最多几台自己的设备帮忙。`0` 表示不限。调低之后，超出的设备在当前票据到期时停止 |
| `maxOriginConnections` | 整数 | 每台设备为一个文件最多向来源建立几个连接。`0` 表示由软件按实测决定。由宿主执行，见 FLH-ASSIST-33 |
| `community` | 布尔 | 是否允许请其他账号的设备代取，缺省 `false` |
| `memberHelpers`、`contributorHelpers`、`otherHelpers` | 整数 | 会员、共享者、其他账号的每个下载可用的社区帮手数，缺省 16、8、2，最多 64。`0` 表示不能使用。加速资格开始执行后，没有资格的账号一律不能使用 |

**启动时的下限。** `CommunityGuard::new` 需要最低序号和最低代次，低于它们的策略会被拒绝。取 `/config` 的值与本机保存的值中较大的一个。本机只保存来自已验签策略的值，不保存 `/config` 的值。

**更换签票公钥。** 更换期间 `ticketKeys` 有多把，而一个 `CommunityGuard` 只认一把。每把各建一个守卫：先让它单独应用一份完整快照，之后每版策略都交给全部守卫。`accept` 在看到票据之前就需要守卫，续票也可能改用新的公钥，因此由宿主实现 `SessionGuards` 的 `authorizer` 和 `policy`：带票据的检查按 `key_id` 转交，`check_content` 只要有一个守卫放行。公钥从列表中消失、用到它的会话和任务也都结束之后，再删除它的守卫。

`/config` 只受 HTTPS 保护，没有签名。风险见 [10 第 11 节](10-protocol-specification.md)。

### 4.4 获取策略：`GET /policy/envelope?since=<序号>&wait=<秒>`（匿名）

- 有比 `since` 新的策略时返回 200。正文是一份策略信封的原始字节，既不是 JSON，也不是 Base64。格式见 [10 第 5.4 节](10-protocol-specification.md)。
- 没有时最多等待 `wait` 秒，然后返回 204。`wait` 不超过 25。两个参数省略时都是 0。
- 204 不延长策略的有效期。

步骤：

1. 第一次请求用 `since=0`，得到完整快照。
2. 应用一版之后，用它的序号请求下一版，并长轮询。控制面会尽量逐版给出，正在进行的任务因此不会中断。
3. 策略过期、断档或被库拒绝之后，重新用 `since=0`。增量不能恢复已经失效的状态。完整快照没有生效时，按原因处理：
   - 它的序号等于本机已经应用的序号（库返回 `StalePolicyEnvelope`）：不算被拒绝，用这个序号继续第 2 步。
   - 格式、签名或 `key_id` 不对（库返回 `ProtoError` 或 `Unauthorized`）：每 10 分钟取一次，并提示升级。
   - 其他原因：至少等 15 秒再取。库返回 `PolicyUnavailable` 时，先按 4.1 节核对时钟。
4. 没有社区任务、也没有有效公告时，可以停止读取。重新开始时回到第 1 步。

### 4.5 查询内容：`POST /catalog/lookup`

```json
{ "appId": 1000, "consent": true,
  "resources": [{ "kind": "http", "url": "https://example.org/a.iso", "totalBytes": 734003200, "etag": "\"abc\"" }] }
```

三个字段都必填。一次最多 32 个资源，写法见 4.6 节。应答的 `results` 与 `resources` 逐项对应：

```json
{ "results": [
  { "result": "hit", "mappingId": "...", "rootHash": "...", "totalBytes": 734003200,
    "trust": "community", "classes": ["archive"], "logIndex": 42, "commitmentSalt": "..." },
  { "result": "miss" },
  { "result": "rejected", "code": "not_public" } ] }
```

| 字段 | 类型 | 含义 |
|---|---|---|
| `mappingId` | 文本 | 来源映射的编号，用于公告、撮合和投诉 |
| `rootHash`、`totalBytes` | 文本、整数 | 内容标识。票据绑定的内容必须与它相同 |
| `trust` | 文本 | 见 3.5 节 |
| `classes` | 文本列表 | 文件类别，由控制面按文件名和地址中的扩展名推断，认不出时为空。上报人可以换用别的扩展名，因此它不能证明文件安全。用途见 FLH-CONTENT-02 |
| `logIndex`、`commitmentSalt` | 整数或 `null`、文本 | 透明日志中的序号与承诺盐，用于核对收录证明。可以不处理 |

`rejected` 的原因。遇到任何一种，该资源都只能按原来的方式下载：

| `code` | 含义 |
|---|---|
| `not_public` | 不是可以公开访问的地址 |
| `credentials` | 带凭据或临时签名 |
| `private_torrent` | 不是已经确认的公共种子 |
| `weak_validator` | 没有强 ETag |
| `missing_version` | FTP 资源没有修改时间 |
| `invalid_size`、`invalid_url`、`invalid_digest`、`invalid_custom` | 字段不合法 |
| `source_denied` | 运营者拒绝收录这个来源 |

### 4.6 资源的写法

`resource` 说明“哪个公开来源的哪个版本”。同一文件必须写得一样，不同用户才能互相找到。`kind` 和 `totalBytes`（1 到 2^53−1）总是必填。出现不认识的字段时，请求被拒绝。

| `kind` | 其余字段 | 说明 |
|---|---|---|
| `http` | `url`、`etag` 必填，`lastModified` 可选 | `url` 是任务最初的地址，不是重定向之后的地址。`etag` 取自最终应答，连同双引号原样填写，不得以 `W/` 开头，最长 256 字节。`lastModified` 不参与匹配，可以不写 |
| `ftp` | `url`、`mdtm` 必填 | `ftp` 或 `ftps` 地址，只接受匿名访问。`mdtm` 是修改时间，整数，Unix 秒 |
| `bt` | `infohash`、`fileIndex`、`private` 必填 | `infohash` 是十六进制：40 个字符是 v1，64 个字符是 v2。混合种子一律用 v1 的哈希和文件列表。`fileIndex` 是文件在该列表中的位置，从 0 开始，填充文件也计数。`totalBytes` 是该文件的长度。`private` 必须是 `false` |
| `ed2k` | `md4` 必填 | 32 个十六进制字符 |
| `digest` | `algo`、`digest` 必填 | `algo` 是 `sha256`、`sha512` 或 `blake3`，`digest` 是十六进制 |
| `custom` | `namespace`、`key` 必填 | `namespace` 是 1–64 个小写字母、数字、`.`、`-` 或 `_`。`key` 最长 512 字节。`key` 是网址时，按网址检查 |

控制面会统一地址的写法，例如去掉 `#` 之后的部分。宿主不必自己处理。地址最长 2048 字节。

参数名符合下面任何一条时，控制面把地址当作带凭据，路径里的 `;名称=值` 也一样。宿主自己的检查至少要覆盖它们。比较时先转成小写：

- 去掉 `-`、`_`、`.` 之后，**包含** `token`、`secret`、`signature`、`credential`、`password`、`passwd`、`session`、`accesskey`、`accessid`、`apikey` 或 `tempauth`。
- 去掉 `-`、`_`、`.` 之后，**等于** `sig`、`sign`、`auth`、`authkey`、`authorization`、`expires`、`expire`、`policy`、`keypairid`、`privatekey`、`passkey`、`torrentpass`、`rsskey`、`vkey`、`upsig`、`pwd`、`sid`、`jwt`、`ticket`、`hdnts`、`hdnea`、`hdntl`、`hdntls`、`txtime`、`wstime`、`gda`、`upt` 或 `hm`。
- **以** `x-amz-`、`x-oss-`、`x-cos-`、`x-goog-`、`x-tos-` 或 `x-obs-` **开头**。

### 4.7 上报内容：`POST /catalog/report`

```json
{ "appId": 1000, "consent": true, "resource": { "kind": "http", "...": "..." },
  "rootHash": "...", "fileName": "a.iso", "mimeType": "application/octet-stream",
  "originBytes": 734003200, "peerBytes": 0 }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `appId`、`consent`、`resource` | 必填 | 见 4.5 和 4.6 节 |
| `rootHash` | 文本，必填 | 整个文件的 BLAKE3 哈希 |
| `fileName` | 文本，必填 | 见 FLH-PRIVACY-06。控制面只保留路径的最后一段，最多 255 个字符 |
| `mimeType` | 文本 | 来源给出的类型 |
| `originBytes`、`peerBytes` | 整数，必填 | 见 FLH-CONTENT-08 |

应答是 `{ mappingId, mappingStatus, contentStatus }`。只有两个状态都是 `active` 时，内容才可以查询到。其他值表示还在等待更多独立上报或人工审核，或者已被拒绝。宿主不必处理它们，也不要因此重复上报。

全部已启用应用的用户上报合并计算，不需要应用关联。

### 4.8 投诉：`POST /catalog/complaints`

```json
{ "mappingId": "...", "category": "malware", "detail": "..." }
```

- 三个字段都必填。`category` 是 `copyright`、`malware`、`illegal`、`mismatch`（内容与来源不符）或 `other`。`detail` 是 1–2000 个字符。
- 成功时返回 201，没有正文。没有同意加入社区的用户也可以投诉。
- 每个账号 24 小时内最多提交 50 条，未办结的同时最多 50 条，超出时返回 `rate_limited`。
- 同一账号对同一映射已有未办结的投诉，或者投诉在 7 天内被驳回过时，返回 409。告诉用户即可，不要重试。
- 映射不存在时返回 404。

### 4.9 登记节点：`POST /peers/register`

```json
{ "appId": 1000, "peerId": "...", "timestamp": 1700000000, "signature": "..." }
```

四个字段都必填。`signature` 是节点私钥对下面文本的 Ed25519 签名，样例见 FLH-ID-03：

```text
fluxlink-peer-register-v1
<userId>
<deviceId>
<appId>
<peerId>
<timestamp>
```

- 各行之间是一个换行符（`0x0A`），末尾没有换行符。
- `userId` 是访问令牌的 `sub`，`deviceId` 是访问令牌的 `dev`。`appId` 与 `timestamp` 用十进制。
- 应答是 `{ generation }`，含义见 4.3 节。
- 每次登记都会撤回这个节点现有的公告，登记之后必须重新公告。共享随之中断，见 3.11 节。除此之外，重复登记同一个公钥没有影响。新公钥只取代同一账号在同一设备、同一应用中的旧公钥，旧公钥的票据仍然可以交回执。
- 公钥已经属于另一个账号时，它转到当前账号，原来的公告被撤回。

### 4.10 公告：`POST /peers/announce`

```json
{ "appId": 1000, "peerId": "...", "consent": true, "acceptLinkedApps": [1001],
  "switches": { "useCommunity": true, "helpCommunity": true, "helpOwnDevices": true },
  "accepting": true, "pausedBy": null, "assist": false, "maxSessions": 4,
  "network": { "ipv6": false, "inbound": false, "stableMapping": true },
  "endpoints": ["203.0.113.7:40000"], "uploadBytesPerSec": 2000000, "uplinkBytesPerSec": 8000000, "ttlSecs": 600,
  "policySequence": 1700000000000,
  "items": [{ "mappingId": "...", "spans": [[0, 734003200]], "coDownload": false }] }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `appId`、`peerId`、`consent` | 必填 | 已登记的应用和节点 |
| `ttlSecs` | 整数，必填 | 公告的有效秒数，60–900。到期之前要重新公告 |
| `items` | 列表，必填 | 本机持有的内容，最多 256 项。没有时写 `[]` |
| `items[].mappingId` | 文本，必填 | 来自查询或上报 |
| `items[].spans` | 区间列表 | 已经验证的区间，升序，互不重叠。只写完整的 16 KiB 组，文件末尾除外。每项最多 256 个，全部项合计最多 4096 个。省略表示没有数据 |
| `items[].coDownload` | 布尔 | 正在下载，还没有数据时也愿意互助。省略等于 `false` |
| `acceptLinkedApps` | 整数列表 | 本机作为**响应方**时接受的关联应用，最多 64 个。没有关联的编号不起作用。省略等于空列表 |
| `endpoints` | 地址列表 | 本机可能被连接的地址，最多 64 个。公网和私网地址各保留 8 个。省略表示没有 |
| `uploadBytesPerSec` | 整数，字节/秒 | 愿意提供的上传速度。`0` 或省略表示不上传，不会被选为数据来源 |
| `uplinkBytesPerSec` | 整数，字节/秒 | 实测的上行带宽。`0` 或省略表示不知道。只用来判断是否算正在共享 |
| `switches` | 对象 | 用户打开了哪些开关，三项都要写：`useCommunity` 使用社区加速，`helpCommunity` 为社区提供加速，`helpOwnDevices` 帮我的其他设备。省略整个对象表示都已打开。都没有打开时返回 `fluxlink_consent_required` |
| `accepting` | 布尔 | 现在接受其他账号的请求。省略等于 `true`。没有打开 `helpCommunity` 时总是按 `false` 处理。`false` 时不会被选为其他账号的响应方，已有的会话也不再续票 |
| `pausedBy` | 文本 | 打开了 `helpCommunity`、但是 `accepting` 为 `false` 的原因：`metered`（按流量计费的网络）、`schedule`（不在允许的时段）、`daily_limit`（达到每日上传量）、`battery`、`vpn`、`disk` 或 `other`。只用来向用户显示 |
| `assist` | 布尔 | 能够为自己的其他设备代取，见 3.12 节。还要打开 `helpOwnDevices`，并且 `uploadBytesPerSec` 大于 0，才会被选中。省略等于 `false` |
| `assistCommunity` | 布尔 | 也能够为其他账号代取。还要打开 `helpCommunity`，正在接受社区请求，并且 `uploadBytesPerSec` 大于 0，才会被选中。省略等于 `false` |
| `maxSessions` | 整数 | 最多同时接待几个会话。`0` 或省略表示不限。按上传速度填写，每个会话至少分到约 100 KB/s，否则一次请求可能超过 30 秒的时限。每张还在有效期内、本机没有交回执的票据算一个，控制面也这样计算。另外始终多接待一个，见 FLH-ACCEL-06 |
| `network.ipv6` | 布尔 | 有可用的 IPv6 |
| `network.inbound` | 布尔 | 外部可以主动连入：有公网地址，或已建立端口映射 |
| `network.stableMapping` | 布尔 | NAT 对不同目标使用同一个公网端口 |
| `policySequence` | 整数 | 本机已经应用的策略序号，只用于统计。省略等于 `0` |

`network` 的三项不知道时写 `false` 或省略。

每次公告**替换**之前的全部公告。应答：

```json
{ "generation": "...", "expiresAt": 1700000600, "accepted": 1,
  "rejected": [{ "mappingId": "...", "code": "revoked" }], "observedIp": "203.0.113.7",
  "endpoints": [{ "endpoint": "203.0.113.7:40000", "shared": true, "reason": null }] }
```

- `accepted` 是被接受的项数。`rejected` 的 `code` 是 `unknown`、`revoked` 或 `invalid_spans`。前两种不要再公告。`invalid_spans` 说明区间写错了，改正后可以再公告。
- `observedIp` 是控制面看到的来源 IP，可为 `null`。
- `endpoints` 说明每个地址是否会交给对端。不交时，`reason` 是 `invalid`、`duplicate`、`overflow`（超出保留的个数）或 `unverified`。
- `unverified` 表示公网地址与控制面最近观测到的来源地址不一致。双栈设备要公布两种地址，就要分别经 IPv4 和 IPv6 访问公告、收件箱、撮合或续票接口。
- 私网地址的 `reason` 是 `lan_only`。它只交给公网出口相同的对端。同一个出口后面也可能有陌生人，例如运营商级 NAT 的其他用户。

**撤回公告**用 `DELETE /peers/announce?appId=<编号>&peerId=<节点>`，成功时返回 204。

### 4.11 撮合：`POST /peers/match`

```json
{ "appId": 1000, "peerId": "...", "consent": true, "mappingId": "...", "acceptLinkedApps": [],
  "wanted": [0, 734003200], "limit": 32, "relay": false,
  "preferPeers": [], "excludePeers": [], "requestId": "..." }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `appId`、`peerId`、`consent`、`mappingId` | 必填 | 本机要有未过期的公告 |
| `wanted` | 区间 | 本机还缺的一个区间，用来挑选有数据的对端。省略表示整个文件 |
| `limit` | 整数 | 这一批最多需要几张票据，至少写 1。没有用上的票据也要交回执，因此只写用得上的数量。省略或超出时取控制面的每批上限。控制面可以另外附带至多 2 张，见 3.11 节 |
| `relay` | 布尔 | `true` 表示希望经中继连接。省略等于 `false`。双方不能直接连接时，控制面不看这个值：允许中继就签发中继票据，否则跳过该对端 |
| `acceptLinkedApps` | 整数列表 | 本机作为**发起方**时接受的关联应用，最多 64 个。省略等于空列表 |
| `preferPeers`、`excludePeers` | 节点标识列表 | 优先选用的对端（最多 16 个，按顺序）和不要选用的对端（最多 256 个） |
| `requestId` | 文本 | 1–64 字节。没有收到应答时，5 分钟内用同一个值重试，得到同一批仍然有效的票据。每次新的撮合用新的值 |

应答：

```json
{ "policySequence": 1700000000001, "reason": null, "retryAfterSecs": null, "locked": null,
  "tickets": [{
    "ticket": "...", "ticketId": "...", "traceId": "...", "expiresAt": 1700000300,
    "peer": { "peerId": "...", "appId": 1000, "endpoints": ["198.51.100.4:41000"],
              "network": { "ipv6": false, "inbound": true, "stableMapping": true } },
    "relay": { "rvId": "relay-1", "peerId": "...", "endpoints": ["192.0.2.1:3478"], "wsUrl": null, "region": "..." }
  }] }
```

- `policySequence`：先应用到这一版策略，见 FLH-POLICY-05。
- `ticket` 是票据原文。`ticketId`、`traceId` 和 `expiresAt` 就是票据中的 `ticket_id`、`audit_trace_id` 和 `expires_at`。
- `peer.appId` 是对端的应用。它与自己的 `appId` 不同时，对端来自关联应用。
- `relay` 为 `null` 时直接连接 `peer.endpoints`，否则按下文经中继连接，字段见 4.3 节。一张票据同一时间只打开一个连接，因此逐个尝试地址。
- `locked` 不为 `null` 时，本次只在自己的设备中选择，`tickets` 仍可能不为空。它的形式是 `{ reason, sharedMinutes, usedMinutes, remainingMinutes, deviceLimit }`。`reason` 是 `not_contributing`（没有资格）或 `device_limit`（同时加速的设备已经达到 `deviceLimit` 台）。`sharedMinutes` 是近 7 天共享的分钟数，`usedMinutes` 是近 7 天用掉的加速分钟数，`remainingMinutes` 是关掉共享后还能使用的分钟数。

**`limit` 是一批的大小，不是一个下载能用多少对端。** 控制面的每批上限由运营者设为 1–64，默认 32。对端数没有固定的小上限：调度器还需要对端时（使用库时，已接入的对端少于 `Swarm::peer_limit`），把已经连上的和按 FLH-LIMIT-08 排除的对端写进 `excludePeers`，用新的 `requestId` 再撮合一批。

以下限制只用来防止滥用：

- 每个节点每分钟最多撮合 600 次，每个账号的全部设备合计最多 1200 次。超出时返回 `rate_limited`。
- 每个账号每分钟得到的票据数默认不限，运营者可以另行设定。
- 每个响应方每分钟最多被签入 120 张票据，其中来自同一账号的最多 10 张。达到时控制面跳过它，选下一个对端。这一项始终有效，用来保护提供数据的设备。自己的设备之间不受这一项限制，也不计入。附带检查的票据（3.11 节）不受 120 张的限制。

`tickets` 为空时，`reason` 说明原因，`retryAfterSecs` 说明多少秒后值得再试：

| `reason` | 含义 |
|---|---|
| `no_holders` | 没有节点能提供需要的数据。`sharing.role` 是 `downloadOnly` 时也返回它 |
| `out_of_scope` | 持有者都不在允许的范围内 |
| `all_busy` | 持有者都达到了上限，或者本机与它们之间没有结束的票据太多。已经结束的传输先交回执 |
| `account_quota` | 本账号每分钟的票据数已满。只在运营者设定了这个限额时出现 |
| `incompatible` | 双方不能直接连接，也没有可用的中继 |
| `acceleration_locked` | 不能使用别人的设备，自己的设备中也没有可用的。原因见 `locked` |

**经中继连接。** 双方都立即用这张票据调用 `relay_control::join`。`RelayEndpoint` 的 `instance` 取自票据的 `relay_instance`，其余取自 `relay`。

- 成功时直接返回会话，不经过 `accept`。一次调用最多用 15 秒，包括等对方接入。对方没有来时返回 `AuthorizationTimeout`。
- 中继没有空位，或者上一次会话还没有在两端都关闭时，中继以 `Unavailable` 关闭连接。错误码在 `ApplicationClosed` 里。
- 遇到这两种错误时，隔几秒用同一张票据再试。响应方试到会话建立或票据到期为止，发起方可以提前放弃。
- UDP 不通而 `wsUrl` 不为 `null` 时，改用 `relay_control::join_hosted`。隧道由宿主实现 `RelayTransport`。

### 4.12 [上传] 领取票据：`GET /peers/inbox`

| 参数 | 类型 | 说明 |
|---|---|---|
| `appId`、`peerId` | 必填 | 已公告的节点 |
| `after` | 整数 | 已经处理的最大游标。不大于它的票据会被删除。第一次请求时省略 |
| `wait` | 整数，秒 | 没有票据时最多等待多久，不超过 25。省略等于 `0` |
| `policySequence` | 整数 | 本机已经应用的策略序号，只用于统计 |

```json
{ "generation": "...", "policySequence": 1700000000001,
  "deliveries": [{ "cursor": 5001, "mappingId": "...", "ticket": "...", "ticketId": "...", "traceId": "...",
                   "expiresAt": 1700000300, "peer": { "...": "..." }, "relay": null }] }
```

- 其余字段与撮合的应答相同。
- 自己的设备送来的票据没有 `mappingId`。代取票据改有 `scope`（值为 5）、`taskId` 和 `resourceHash`，发起方是其他账号时另有 `community: true`。它不含网址：网址由请求方经加密会话送来，按 FLH-ASSIST-13 核对。通用通道的票据只有 `scope`（值为 2）。
- 把票据存盘之后，才把最大的 `cursor` 作为下一次的 `after`。没有确认的票据会再次出现，用 `ticketId` 识别重复。
- `cursor` 只增不减，控制面重启后也一样。`generation` 变化时重新公告，游标继续使用。
- `relay` 不为 `null` 时，立即按 4.11 节接入该中继。只等在 `accept` 里是连不上的。
- 超过 90 秒没有公告、也没有读取收件箱的节点，不会被选为响应方。

### 4.13 续票：`POST /peers/renew`

```json
{ "appId": 1000, "peerId": "...", "ticketId": "...", "consent": true }
```

- 四个字段都必填。`ticketId` 写当前使用的票据。应答是 `{ ticket, ticketId, traceId, expiresAt, policySequence }`，含义与撮合的应答相同。
- **由发起方续票。** 双方是不同账号时，响应方的请求一律返回 `fluxlink_initiator_only`。双方是同一账号的两台设备时，任一端都可以续票。
- 代取和通用通道的票据也用这个接口续票。控制面重新检查账号、应用和在线状态。对代取还检查代取设备的开关和文件：文件被封禁时返回 `fluxlink_not_eligible`。
- 运营者的规则不再允许时返回 `fluxlink_assist_disabled`：功能已经关闭；账号不再适用，例如代取只限会员而会员已到期，或应用改为只下载；或者这个任务帮忙的设备超过了 `assist.maxHelpers`，这时只续最早开始的几台。
- 规则生效后，发起方失去资格时返回 `fluxlink_acceleration_locked`，见 3.11 节。
- 有效期过半之后才能续票。过早时返回 `fluxlink_renewal_too_early`，应答给出等待的秒数。
- 重复请求得到同一张最新的票据。发起方的回执被采信之后，不能再续票。
- 把新票据交给 `NativeSession::renew`。它会转交给对端和中继，传输不会中断。失败时用同一张票据重试。
- 跨应用的会话续票时，控制面再次检查关联，以及双方当前是否仍接受对方的应用。

### 4.14 提交回执：`POST /audit/receipts`

```json
{ "receipts": ["<base64>", "<base64>"] }
```

一次最多 64 份。应答的 `results` 与请求逐项对应，每一项是一个文本：

```json
{ "results": ["accepted", "duplicate"] }
```

| 结果 | 含义 | 宿主怎样处理 |
|---|---|---|
| `accepted` | 已经采信 | 删除本地副本 |
| `duplicate` | 与已经采信的回执相同 | 删除本地副本 |
| `conflict` | 本端已为这张票据交过内容不同的回执 | 删除本地副本，不得改写后再交。遵守 3.6 节的软件不会遇到它，因此记录为软件缺陷 |
| `notOwner` | 票据是签发给另一个账号的 | 保留。原来的账号登录后再交 |
| `expired`、`unknownTicket` | 超过了补交期限，或者票据的记录已经删除 | 删除本地副本 |
| `malformed`、`invalidSignature` | 格式或签名不正确 | 删除本地副本，记录为软件缺陷 |

- 除 `notOwner` 外都是最终结果。请求本身失败时，保留全部回执，稍后重试。
- 最后一张票据到期后 7 天内可以提交。
- 双方的字节数矛盾不会自动触发处罚。

`fluxlink_receipts_overdue` 的应答列出欠交的传输：

```json
{ "code": "fluxlink_receipts_overdue", "message": "...",
  "owed": [{ "ticketId": "...", "auditTraceId": "...", "appId": 1000, "localPeer": "...", "remotePeer": "...",
             "rootHash": "...", "totalBytes": 734003200, "expiresAt": 1700000300 }] }
```

- `localPeer` 是本机当时的节点标识。用它的私钥签名。
- `appId` 是票据中的应用，即**发起方**的应用。本机是关联应用的响应方时，它不是本机的应用，仍要原样写入回执。
- `rootHash` 和 `totalBytes` 组成回执的内容标识。

### 4.15 上报建连结果：`POST /audit/connections`

只有 `/config` 的 `connectionReports` 为 `true` 时才可以调用。这项功能是可选的。请求是 `{ "reports": [ ... ] }`，一次最多 64 项：

| 字段 | 类型 | 说明 |
|---|---|---|
| `ticketId`、`peerId` | 文本，必填 | 票据，以及本机的节点 |
| `traceId` | 文本 | 票据的 `traceId`。代取会话必须写，其他会话可以省略。代取会话的最后一张票据到期约 2 分钟之后，控制面把整个会话归并成一条记录并删除它的票据，此后只能凭 `traceId` 找到会话。没有写时，这一项按未知票据处理，不计入统计 |
| `path` | 文本，必填 | 最初的连接方式：`directV4`、`directV6`、`lan`、`portMapped`、`relayUdp`、`relayWs`、`tcpFallback`。没有连上时写 `failed` |
| `upgraded` | 布尔 | 经中继建立之后，是否改为直接连接。省略等于 `false` |
| `failureStage` | 文本 | 在哪一步失败：`rendezvous`、`punch`、`relay`、`handshake` 或 `authorization` |
| `closeReason` | 文本 | `released`、`denied`、`peerClosed`、`peerDenied`、`relayClosed` 或 `transportLost` |
| `traversal`、`nat`、`peerNat` | 文本 | 库给出的穿越结果和双方的 NAT 类型 |
| `timings` | 对象 | 各阶段的毫秒数：`rendezvousMs`、`punchMs`、`handshakeMs`、`totalMs` |

不认识的文本值归入“其他”。每次传输的每一方只计一次。应答是 `{ results }`，每项是一个文本。不论结果如何，都删除本地记录，不要重试。

### 4.16 其他接口

**`GET /me?appId=<编号>`** 给出当前账号的状态。`appId` 决定 `acceleration` 按哪个应用的规则计算，省略时按全局规则：

```json
{ "eligible": false, "reason": "banned", "ban": { "reason": "...", "expiresAt": null },
  "peers": [{ "peerId": "...", "deviceId": "...", "appId": 1000, "status": "active", "current": true, "online": true,
              "createdAt": "2026-11-05T07:30:00Z", "lastSeenAt": "2026-11-05T08:00:00Z", "block": null }],
  "contribution30d": { "ticketsServed": 3, "ticketsReceived": 5, "uploadedBytes": 1048576, "downloadedBytes": 2097152 },
  "contributionMonth": { "startsAt": "2026-10-31T16:00:00Z", "resetsAt": "2026-11-30T16:00:00Z", "uploadedBytes": 1048576,
                         "downloadedBytes": 2097152, "timesHelped": 2, "previousUploadedBytes": 4194304 },
  "limits": { "dailyReports": 50, "reportsUsed": 2 },
  "acceleration": { "available": true, "basis": "sharing", "sharedMinutes": 35, "usedMinutes": 10, "remainingMinutes": 60,
    "devices": [{ "deviceId": "...", "appId": 1000, "current": true, "sharing": true,
                  "reason": null, "pausedBy": null, "sharedMinutes": 35 }] } }
```

- `eligible` 为 `false` 时，`reason` 是 `disabled`（社区没有开放）、`banned`（账号被封禁）或 `rollout`（账号还没有入选）。
- `ban` 是账号的封禁，`peers[].block` 是设备的封禁，形式是 `{ reason, createdAt }`。向用户显示其中的 `reason`。`ban.expiresAt` 为 `null` 表示没有期限。
- `peers[].status` 是 `active` 或 `blocked`（已封禁）。已被新公钥取代的记录不返回。`peers[].current` 表示属于本设备。
- `contribution30d` 是近 30 天的统计，来自回执，没有经过核实。
- `contributionMonth` 是本自然月（UTC+08:00）与其他账号互相帮忙的统计，来源相同，按会话第一张票据的签发时刻归月，续票不改变。`resetsAt` 起重新统计。`uploadedBytes` 是帮别人传的，`downloadedBytes` 是别人帮忙传来的，`timesHelped` 是对方确实收到数据的次数。`previousUploadedBytes` 是上个月帮别人传的。接收方交回回执之后数字才会增加，最多再延迟约 5 分钟。
- `limits` 是 24 小时内可以上报的次数和已经用掉的次数。
- `acceleration` 说明账号现在能否使用别人的设备加速，见 3.11 节。暂时读不到时为 `null`：用户自己打开了加速的软件不受限制，加速作为账号权益自动生效的软件此时不查询也不撮合（FLH-CONSENT-06）。
  - `available` 是现在能否使用。规则没有生效时总是 `true`。
  - `basis` 是按规则可以使用的依据：`member`（会员）、`sharing`（正在共享）、`shared`（还有用共享换来的时长），或 `null`（没有依据）。
  - `sharedMinutes`、`usedMinutes` 和 `remainingMinutes` 的含义与撮合应答的 `locked` 相同。
  - `devices` 逐台说明是否算正在共享。`reason` 是现在不符合的一项：`paused`（没有接受请求）、`offline`（没有读取收件箱）、`low_upload`（上传速度太低）、`suspended`（检查失败，已暂停）、`no_content`（没有可以提供的内容）或 `unproven`（要先通过一次检查）。都符合时为 `null`。刚刚恢复符合时，`sharing` 可能还是 `false`。

**`GET /me/complaints?limit=<条数>&offset=<起点>`** 列出自己的投诉。`limit` 是 1–100，默认 20。应答是 `{ total, items }`，每项有 `id`、`mappingId`、`fileName`、`category`、`detail`、`status`、`resolution`（处理说明）、`createdAt` 和 `handledAt`。`status` 是 `open`（未办结）、`resolved`（已处理）或 `dismissed`（已驳回）。

**`GET /tlog/checkpoint`、`GET /tlog/tile/...`（匿名）** 是透明日志，格式是 [C2SP tlog-tiles](https://c2sp.org/tlog-tiles)。可以用来核对查询结果的 `logIndex`。

### 4.17 错误码与宿主的反应

**停止社区功能**指：撤回公告，不再查询、上报、公告、撮合、续票、读取收件箱和上传，并结束社区会话。继续提交已保存的回执。每 10 分钟检查一次条件：账号或设备被封禁、账号没有入选时读取 `GET /me`，其他情况读取 `/config`。条件恢复后可以重新开始，不必再次征得同意。

| `code` | 状态 | 宿主怎样处理 |
|---|---|---|
| `validation_error` | 400 | 请求格式不对，包括 `X-Fluxlink-Spec` 不是十进制整数。这是软件缺陷，不要重试 |
| `unauthorized` | 401 | 按 4.2 节刷新令牌，再重试一次 |
| `account_disabled` | 403 | 账号已停用。停止社区功能并告诉用户 |
| `fluxlink_acceleration_locked` | 403 | 账号失去了资格，不能续票。会话到期后从原始来源继续下载，并按 FLH-ACCEL-07 告诉用户 |
| `fluxlink_app_denied` | 403 | 应用没有登记、已停用或凭据无效。停止社区功能，联系运营者 |
| `fluxlink_consent_required` | 403 | 缺少 `consent: true`。先征得用户同意，不得自动改写 |
| `fluxlink_device_required` | 403 | 令牌没有绑定设备。请用户重新登录 |
| `fluxlink_initiator_only` | 403 | 这个会话只能由发起方续票。不要重试，等待对端送来新票据 |
| `fluxlink_invalid_proof` | 403 | 登记证明无效或过期。提示用户校准系统时间，重新签名后再试一次 |
| `fluxlink_member_banned`、`fluxlink_peer_blocked` | 403 | 账号或设备被封禁。停止社区功能，向用户显示 `GET /me` 给出的原因 |
| `fluxlink_not_in_rollout` | 403 | 账号还没有入选。停止社区功能 |
| `fluxlink_receipts_overdue` | 403 | 按 3.6 节补交 |
| `fluxlink_reports_disabled` | 403 | 停止上报建连结果，删除还没有发出的记录 |
| `fluxlink_upgrade_required` | 403 | 按 FLH-VERSION-05 处理。`minSpec` 是需要的版本 |
| `not_found` | 404 | 对象不存在。放弃这次操作 |
| `fluxlink_ticket_unknown` | 404 | 票据不存在，或者本机不是它的一方。不再续票，照常交回执 |
| `conflict` | 409 | 重复的投诉，见 4.8 节。告诉用户，不要重试 |
| `fluxlink_not_announced` | 409 | 重新公告，再重试一次 |
| `fluxlink_not_eligible` | 409 | 内容、映射或代取的文件不可用。本任务不再使用它 |
| `fluxlink_assist_disabled` | 409 | 运营者的规则不再允许续这个代取或通用通道的会话。让它到票据到期为止，照常处理回执；下载继续从来源和其他代取设备进行，文件仍然可用。`/config` 变化后或 5 分钟后可以再请求 |
| `fluxlink_out_of_scope`、`fluxlink_renewal_too_early` | 409 | 等待 `retryAfterSecs` 后再续票。原票据到期之前，会话不受影响 |
| `fluxlink_peer_unavailable`、`fluxlink_relay_unavailable`、`fluxlink_ticket_invalid` | 409 | 不能续票。会话到期后重新撮合 |
| `fluxlink_peer_unregistered` | 409 | 重新登记公钥，再重试一次 |
| `fluxlink_resource_rejected` | 422 | 资源没有通过隐私检查，或来源被拒绝。只按原来的方式下载，不要重试 |
| `fluxlink_ticket_quota` | 429 | 本应用当天的票据额度已经用完，按 UTC 日期计算。当天不再撮合 |
| `rate_limited` | 429 | 请求太频繁。按 FLH-LIMIT-05 等待 |
| `fluxlink_busy` | 503 | 等待 `retryAfterSecs` 后重试 |
| `fluxlink_disabled` | 503 | 社区没有开放。停止社区功能 |
| `fluxlink_unavailable` | 503 | 暂时不可用。按 FLH-LIMIT-05 等待后重试 |

不认识的错误码按状态处理：401 同 `unauthorized`，429 同 `rate_limited`，其他 4xx 放弃这次操作，5xx 同 `fluxlink_unavailable`。

### 4.18 代取撮合：`POST /assist/match`

```json
{ "appId": 1000, "peerId": "...", "consent": true, "taskId": "00112233445566778899aabbccddeeff",
  "resource": { "url": "https://example.com/a.iso", "totalBytes": 734003200, "etag": "\"abc\"" },
  "relay": false, "excludePeers": [], "requestId": "..." }
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `appId`、`peerId`、`consent` | 必填 | 本机要有未过期的公告 |
| `taskId` | 文本，必填 | 32 个小写十六进制字符，每个下载任务随机生成一次。同一对设备同时有效的票据按任务计算，每个任务最多 2 张 |
| `resource.url` | 文本，必填 | 按 3.13 节去掉秘密的网址 |
| `resource.totalBytes` | 整数，必填 | 文件长度，1 到 2^53−1。超过 1 TiB 的文件不能代取，见 [10 第 5.9 节](10-protocol-specification.md) |
| `resource.etag` | 文本 | 来源给出的 ETag。没有或者是弱 ETag 时仍然可以代取 |
| `relay` | 布尔 | 与 4.11 节相同，省略等于 `false`。直接连接失败之后，写 `true` 再请求一次。没有可用的中继时，仍然签发直接连接的票据 |
| `excludePeers` | 节点标识列表 | 不要选用的设备，例如已经连上的，最多 256 个 |
| `community` | 布尔 | 也请其他账号的设备帮忙，省略等于 `false`。先按 FLH-ASSIST-38 确认完整的网址不含秘密 |
| `requestId` | 文本 | 与 4.11 节相同 |

应答：

```json
{ "policySequence": 1700000000001, "resourceHash": "...", "url": "https://example.com/a.iso",
  "tickets": [], "reason": "no_devices", "retryAfterSecs": 30 }
```

- `tickets` 的每一项与 4.11 节相同，每台符合条件的在线设备一张。没有固定的设备数量，也没有 `limit`；运营者设置了 `assist.maxHelpers` 时，自己的设备不超过它；社区设备另按用户类型限制。能直接连接的、距离近的和上传快的排在前面。
- 请求写了 `community: true` 时，应答另有 `communityHelpers`：这个账号的每个下载可用的社区帮手数，`0` 表示不能使用。暂时无法判断时省略。社区设备排在自己的设备之后，每个账号至多选用几台，并计入应用的每日签票额度。
- `resourceHash` 和 `url` 是控制面算出的结果。它们与本机算出的不同时，说明实现有缺陷：不使用这些票据，按 `OK_UNUSED` 交回执。
- 有中继时，它只用来握手和协调打洞。连接办法见 4.11 节。直接连接建立之前不传文件。
- 网址按 3.13 节必须拒绝时，返回 `fluxlink_resource_rejected`。
- 没有可用的设备时，控制面仍然记录这个文件。

`tickets` 为空时，`reason` 说明原因：

| `reason` | 含义 |
|---|---|
| `no_devices` | 本账号没有其他在线的设备 |
| `not_sharing` | 有其他在线的设备，但是都没有打开“帮我的其他设备”，不能代取，或者不愿意上传 |
| `all_busy` | 设备都达到了自己的 `maxSessions`，未结束的票据太多，或者这个任务已经有 `assist.maxHelpers` 台设备帮忙 |
| `banned` | 这个文件或来源被封禁。不要重试 |
| `incompatible` | 不能直接连接，也没有可用的中继协助打洞 |
| `policy` | 运营者关闭了代取，应用是 `downloadOnly`，或者当前策略不允许 |
| `not_eligible` | 运营者只对会员开放代取，而本账号不是会员 |

`retryAfterSecs` 为 `null` 时，重试没有用。

**防止滥用的上限**：每台设备每分钟 600 次；每次应答 256 张票据；每个账号同时有 5000 张有效的票据，与 4.20 节合计；每台设备 1024 张待领取的票据。正常使用不会达到。

**封禁。** 运营者可以按网址、域名、IP 地址、内容的根哈希、文件、账号和设备封禁。封禁对自己的设备同样生效。生效后不再签票和续票，正在进行的传输在 5 秒内停止。

### 4.19 上报下载结果：`POST /downloads/report`

```json
{ "reports": [{ "reportId": "...", "taskId": "...",
    "resource": { "url": "https://example.com/a.iso", "totalBytes": 734003200, "etag": "\"abc\"" },
    "root": "...", "verification": "own_devices", "originBytes": 500000000, "peerBytes": 234003200,
    "startedAt": 1700000000, "durationMs": 60000 }] }
```

一次 1–64 项。除 `root` 和 `etag` 外都必填。

| 字段 | 说明 |
|---|---|
| `reportId` | 32 个小写十六进制字符，每次下载随机生成一次。重试时不变 |
| `taskId`、`resource` | 与代取撮合相同 |
| `root` | 完成的文件的 BLAKE3 哈希。它只作记录，不会让任何人使用这个哈希 |
| `verification` | `verified`：与发布者公布的强摘要相符。`origin_only`：全部字节直接来自来源。`own_devices`：含有自己的设备交付的数据，只经过抽查。`community`：含有其他用户的设备交付的数据，只经过抽查。`mismatch`：核对不符 |
| `originBytes`、`peerBytes` | 直接来自来源的字节数，以及来自设备的字节数 |
| `startedAt`、`durationMs` | 开始的时刻和用时 |

应答是 `{ "results": [ ... ] }`，与请求逐项对应：

| 结果 | 含义 | 宿主怎样处理 |
|---|---|---|
| `accepted` | 已经记录 | 删除本地副本 |
| `duplicate` | 这个 `reportId` 已经记录过 | 删除本地副本 |
| `rejected` | 格式不对、下载结束已经超过 7 天，或者本账号没有为这个文件请求过撮合 | 删除本地副本，不要重试 |

控制面写入之后才应答。请求本身失败时，原样重试。

### 4.20 连接自己的设备：`POST /devices/link`

```json
{ "appId": 1000, "peerId": "...", "consent": true, "relay": false, "excludePeers": [], "requestId": "..." }
```

- 字段的含义与 4.18 节相同。应答也相同，但是没有 `resourceHash` 和 `url`。
- 本账号中使用同一个应用、已经公告的其他在线设备各得一张票据。它们不必打开 `assist`，也不必愿意上传。
- 每台设备每分钟最多 600 次，与 4.18 节分开计数。
- 设备退出登录或被用户移除时，控制面撤下它的公告，并吊销它的票据，已有的会话随之结束。
- `reason` 是 `no_devices`、`all_busy`、`incompatible` 或 `policy`。运营者关闭 `assist.links` 时返回 `policy`。
- 每一对设备最多有 2 个有效的会话。再请求时，新的票据取代最早的一个。
- 中继配额由运营者设定，用完之后中继不再转发。直接连接不受影响。
- 控制面不记录会话中传送了什么，也不要求回执。
- 续票见 4.13 节。运营者关闭 `assist.links` 之后，续票返回 `fluxlink_assist_disabled`。

---

## 5. 接入验收清单

运营者和开发者一起逐项演示。每一项都写明对应的要求。不上传的软件跳过标有“[上传]”的项目。

**同意与身份**

- [ ] 新安装的软件没有打开共享。打开之前显示了 3.3 节的全部事项，没有预先勾选。（FLH-CONSENT-01、FLH-CONSENT-02）
- [ ] 同意之前，除 `/config` 和 `/me` 之外没有发出社区请求。加速作为账号权益自动生效的软件，改为在 `eligible` 为 `false`、`acceleration` 为 `null`、`acceleration.available` 为 `false` 时和退出登录之后检查，并核对服务条款、隐私政策和链接。（FLH-CONSENT-04、FLH-CONSENT-06）
- [ ] 开发者说明披露的事项变化时怎样重新征得同意。（FLH-CONSENT-05）
- [ ] 两台设备上的公钥不同，安装包中没有私钥。请求中的应用编号和凭据是分配给本应用的。（FLH-ID-01、FLH-ID-06）
- [ ] 在设置文件、日志、崩溃报告和备份中搜索，没有找到私钥、令牌和密码。软件没有要求第三方输入账号密码。（FLH-ID-08、FLH-ID-09）
- [ ] 退出登录。回执已提交，公告被撤回，本机没有令牌，原来的刷新令牌已经失效。断网时也能退出。（FLH-ID-10）

**隐私检查**

- [ ] 分别下载：需要登录的文件、带自定义鉴权请求头的文件、带签名参数的地址、分享链接、重定向到签名地址或内网的地址、`private=1` 的种子、还没有元数据的磁力链接、关闭证书校验的任务，以及经代理和经 VPN 的任务。社区请求中没有出现它们。（FLH-PRIVACY-01、FLH-PRIVACY-04、FLH-PRIVACY-05）
- [ ] 在本机改名后上报，`fileName` 仍是来源给出的名称。（FLH-PRIVACY-06）

**策略与票据**

- [ ] 把 `/config` 的 `policyKey` 换成另一把公钥。软件仍然只接受内置公钥签名的策略。（FLH-POLICY-01）
- [ ] 断开策略接口。一分钟之后社区传输停止，原来的下载继续。恢复之后，社区传输可以重新开始。（FLH-POLICY-02、FLH-CONTENT-10）
- [ ] 让撮合应答的 `policySequence` 大于本机的序号。软件先取得新策略，再使用票据。（FLH-POLICY-05）
- [ ] 让 `ticketKeys` 列出两把公钥，先后用它们签发票据。两种票据都能使用。（FLH-POLICY-12）
- [ ] 开发者说明库的版本，并列出对库的全部改动。（FLH-POLICY-08）
- [ ] 自己实现的部分通过对应的样例。自行实现协议的软件通过自己的角色需要的全部样例，并逐项演示强制方为“库”的要求。（FLH-ID-03、FLH-POLICY-09、FLH-RECEIPT-09）

**内容**

- [ ] 把测试文件的类别加入 `verifiedOnlyClasses`。`trust` 为 `community` 时，软件不为它使用对端。（FLH-CONTENT-01、FLH-CONTENT-02）
- [ ] `trust` 为 `community` 的文件没有显示为已验证。来自社区的文件有举报入口。（FLH-CONTENT-04、FLH-CONTENT-11）
- [ ] 让查询返回与原始来源不符的 `rootHash`。`trust` 为 `community` 时，用户得到原始来源的文件，界面不显示信任级别，重启后本任务也不再使用对端。`trust` 为 `verified` 时，任务停止并说明原因。（FLH-CONTENT-12）
- [ ] 让对端在会话中请求数据，并打开未知类型的流。会话继续可用。（FLH-CONTENT-13）
- [ ] 混有对端数据的下载没有被上报。（FLH-CONTENT-09）

**回执**

- [ ] 收到一部分数据之后断开连接。软件交了 `ERR_ABORTED` 回执，并用新的票据继续。（FLH-RECEIPT-07、FLH-RECEIPT-08）
- [ ] 传输途中强行结束进程。重启之后，软件交了 `ERR_RECOVERED` 回执，字节数是最后一次存盘的值。回执被采信之后再重启一次，本机的每个端点仍然拒绝原来的票据。（FLH-RECEIPT-06、FLH-RECEIPT-10、FLH-POLICY-11）
- [ ] 让对端不可达，再领取一张票据而不使用。软件分别交了 `ERR_UNREACHABLE` 和 `OK_UNUSED` 回执。（FLH-RECEIPT-03、FLH-RECEIPT-07）
- [ ] 让控制面返回 `fluxlink_receipts_overdue`。软件自动补交，然后恢复。（FLH-RECEIPT-07）
- [ ] 换另一个账号登录。社区功能默认关闭，打开后使用另一把公钥。换回来之后，前一个账号的回执没有丢失。更换密钥之后 7 天内，仍能用旧密钥补签回执。（FLH-ID-01、FLH-CONSENT-01、FLH-RECEIPT-11、FLH-RECEIPT-12）

**上传、升级与错误**

- [ ] [上传] 上传速度、每日上传量、时段、计费网络和电池限制都有效。用户可以调低限制，也可以关闭上传。（FLH-LIMIT-01、FLH-LIMIT-02）
- [ ] 把 `sharing.role` 改为 `downloadOnly`，软件不再上传。（FLH-LIMIT-03）
- [ ] [上传] 把 `sharing.version` 改为 `2`，软件停止上传。（FLH-LIMIT-04）
- [ ] [上传] 从同一个地址打开 4 个停在握手中的连接。其他地址的对端仍能立即连接。经中继的票据也能建立会话。（FLH-LIMIT-07）
- [ ] 让接口连续失败，再让对端连续拒绝连接。重试和重新撮合的间隔都逐次变长，重新撮合时避开了该对端。（FLH-LIMIT-05、FLH-LIMIT-08）
- [ ] 让控制面返回 `fluxlink_upgrade_required`。软件提示升级，并且仍然提交回执。请求头中的版本是已经通过验收的版本。（FLH-VERSION-02、FLH-VERSION-05）
- [ ] 应答中增加一个不认识的字段，软件照常工作。（FLH-VERSION-06）

**关联应用与退出**

- [ ] 关联应用默认不接受。接受之前逐个显示了名称。请求中的 `acceptLinkedApps` 只含用户同意过的应用。（FLH-LINK-03、FLH-LINK-04）
- [ ] 增加一个关联应用。用户同意之前，软件没有接受它。同意之后再取消，与它的会话立即结束。（FLH-LINK-08）
- [ ] 撤回同意。社区会话立即结束，公告被撤回，已有票据的回执仍然提交。私钥和票据在期限结束时删除。（FLH-EXIT-01、FLH-EXIT-03、FLH-EXIT-07）
- [ ] [上传] 只为共享保留的数据被删除。（FLH-EXIT-04）
- [ ] 软件说明了怎样注销账号，以及哪些记录会保留。（FLH-EXIT-06）

**加速资格**

- [ ] 各个开关默认都关闭，可以分别打开。只打开其中一个时，公告的 `switches` 与它一致。加速自动生效的软件没有第一个开关，`useCommunity` 与账号能否使用加速一致。（FLH-ACCEL-04）
- [ ] [上传] 触发一种暂停条件，例如切换到按流量计费的网络。软件立即重新公告，`accepting` 是 `false`，`pausedBy` 写明原因。条件消失后恢复。（FLH-ACCEL-05）
- [ ] [上传] 占满 `maxSessions` 个会话，再让另一个对端连接。它仍然能取得数据。（FLH-ACCEL-06）
- [ ] 让撮合返回 `locked`。软件从原始来源完成下载，并说明原因、近 7 天共享的时间和取得资格的办法。（FLH-ACCEL-07）
- [ ] 把 `acceleration.mode` 改为 `observe`，并设定 `enforceAt`。软件显示共享状态和这个日期。（FLH-ACCEL-08）

**代取**（不支持代取的软件跳过）

- [ ] 自己的规范化网址和资源哈希通过 `conformance/v1/resource-hash.json` 的全部样例，包括应拒绝的网址。（FLH-ASSIST-05、FLH-ASSIST-13）
- [ ] 开关默认关闭。打开之前显示了 3.12 节的全部事项。两台设备第一次互助时，两边都要求确认。关闭开关后，代取立即停止。（FLH-ASSIST-01、FLH-ASSIST-02、FLH-ASSIST-03、FLH-ASSIST-04）
- [ ] 下载带签名参数的地址。发给控制面的请求和本机日志中没有签名参数。（FLH-ASSIST-05、FLH-ASSIST-16）
- [ ] 下载需要 Cookie 的文件，再下载只能使用一次的链接。两者都没有请求代取，下载不受影响。（FLH-ASSIST-06、FLH-ASSIST-07）
- [ ] [上传] 让请求方在会话中送来另一个网址。代取设备没有访问它。（FLH-ASSIST-13）
- [ ] [上传] 分别让来源的域名解析到内网地址、重定向到内网地址、指向本机的公网地址或路由器，以及使用禁用的端口。代取设备都拒绝了。（FLH-ASSIST-14、FLH-ASSIST-15、FLH-ASSIST-16、FLH-ASSIST-17）
- [ ] [上传] 让来源依次返回 `200`、范围不符的 `206`、压缩的正文和另一个 ETag。请求方没有收到其中的任何字节。（FLH-ASSIST-18、FLH-ASSIST-19）
- [ ] [上传] 打开 VPN。来源看到的是物理网卡的地址，或者代取被拒绝。（FLH-ASSIST-20）
- [ ] [上传] 连续送来 3 个指向内网地址的请求，会话结束。让来源连续 3 次返回 429，会话保持打开。（FLH-ASSIST-31）
- [ ] [上传] 用完每日上传量，再让来源返回 429。代取设备分别停止代取和减少连接。（FLH-ASSIST-21、FLH-ASSIST-22）
- [ ] [上传] 开发者说明代取会话使用哪一种拥塞控制。没有使用 BBR 时说明原因。（FLH-ASSIST-32）
- [ ] 让一台设备交付错误的数据。有强摘要时，软件找出并停用它。没有强摘要时，软件抽查了每台设备，结果没有显示为已验证，也没有上报到目录。（FLH-ASSIST-08、FLH-ASSIST-09、FLH-ASSIST-10、FLH-ASSIST-11）
- [ ] 断开控制面后完成一次下载。恢复之后，结果补报成功，并且只记录一次。（FLH-ASSIST-12）
- [ ] 开发者说明每一个固定的数量上限，以及它保护什么。（FLH-ASSIST-23）
- [ ] 在下载途中把 `assist.maxOriginConnections` 改为 `2`。下载的设备和代取的设备各自最多保留 2 个来源连接。改回 `0` 后，连接数恢复按实测决定。（FLH-ASSIST-33）

**通用通道**（不使用的软件只检查最后一项）

- [ ] 没有确认过的设备不能建立会话。对方送来过长或格式错误的数据、越出目录的文件路径时，软件拒绝它们。（FLH-DEVICE-03、FLH-DEVICE-04）
- [ ] 开发者说明通道的用途。其中没有社区内容，也没有其他用户的数据。（FLH-DEVICE-05）
- [ ] 收件箱中出现 `scope` 为 2 的票据，软件照常工作。（FLH-DEVICE-06）

---

## 6. 违反要求的后果

| 情况 | 谁处理 | 后果 |
|---|---|---|
| 票据、策略或数据证明不合格 | 库，自动 | 拒绝票据，重置流，或在本任务中不再使用该对端。用 `Exchange::read` 自己调度的宿主须自己停用该对端 |
| 请求缺少同意、凭据、登记证明或规范版本，或者资源能被识别为私有 | 控制面，自动 | 拒绝请求或该资源 |
| 欠交的回执超过半数 | 控制面，自动 | 暂停该设备，补交后立即恢复 |
| 设备或账号滥用社区 | 运营者，人工 | 封禁设备或账号，并吊销它的票据 |
| 应用违反本文的要求 | 运营者，人工 | 可以解除关联、更换凭据或停用应用。停用后，它的用户不能再取得票据 |

停用之前是否先通知开发者、给多长整改时间，由运营者决定。本文不作承诺。
