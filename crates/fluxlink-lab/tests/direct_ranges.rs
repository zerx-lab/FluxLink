use std::fs::{self, File};
use std::future::poll_fn;
use std::io::{self, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{Content, NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision,
    PolicyGuard, SessionAuthorizer, SessionEvents, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, ObservabilityEvent, TransferReceipt};
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::DefaultNetworkPolicy;
use fluxlink_xfer::stream::{PeerRange, PeerResponse, StreamError, Upload, set_upload_budget};
use fluxlink_xfer::swarm::Exchange;
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, DownloadPolicyGuard, DownloadSnapshot, DownloadTask, FileSeed,
    MAX_RANGE_GROUPS, RANGE_REQUEST_WIRE_LEN, RangeLease, RangeRequest, RootTrust, XferError,
    compute_outboard, encode_validated_range, import_outboard,
};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);
const DOWNLOADER: [u8; 32] = [6; 32];
/// As much of a reply as the library writes, and counts, at once.
const WRITE_BATCH: u64 = 64 * 1024;
/// Stream window of [`raw_peer`]. A reply that it does not read stalls in its second batch.
const RAW_WINDOW: u32 = 96 * 1024;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("fluxlink-direct-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to remove direct range test directory: {error}");
        }
    }
}

struct Trust {
    issuer: VerifyingKey,
    revoked: AtomicBool,
    receipts: Mutex<Vec<TransferReceipt>>,
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, peer: PeerId) -> AuthDecision {
        let payload = &ticket.payload;
        if ticket.key_id == "lab"
            && ticket.verify(&self.issuer).is_ok()
            && payload.app_id == 1
            && payload.app_scope == AppScope::P2SP
            && [payload.initiator_pk, payload.responder_pk].contains(&peer)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "invalid direct transfer grant".into(),
            }
        }
    }
}

impl PolicyGuard for Trust {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        if ticket.payload.binding.is_some() {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "missing content binding".into(),
            }
        }
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        if self.revoked.load(Ordering::Acquire) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: "content revoked".into(),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

impl DownloadPolicyGuard for Trust {
    fn check_mapping(&self, _: &ContentBinding) -> PolicyDecision {
        // Both mappings are locally eligible. Only the ticket restricts the peer request.
        PolicyDecision::Allow
    }
}

impl ObservabilitySink for Trust {
    fn emit(&self, _: &ObservabilityEvent) {}

    fn emit_receipt(&self, receipt: &TransferReceipt) {
        if let Ok(mut receipts) = self.receipts.lock() {
            receipts.push(receipt.clone());
        }
    }
}

fn endpoint(identity: Identity, trust: &Arc<Trust>) -> TestResult<NativeEndpoint> {
    let policy = Arc::clone(trust);
    let authorizer = Arc::clone(trust);
    let sink = Arc::clone(trust);
    Ok(NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        identity,
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy,
            authorizer,
            min_policy_epoch: 1,
            events: Some(Arc::new(SessionEvents::new(sink))),
        },
        PeerConnConfig::default(),
    )?)
}

fn grant(
    issuer: &SigningKey,
    initiator_pk: PeerId,
    responder_pk: PeerId,
    binding: ContentBinding,
) -> TestResult<SignedTicket> {
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(SignedTicket::sign(
        "lab".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            app_scope: AppScope::P2SP,
            app_claims: Vec::new(),
            policy_epoch: 1,
            flags: TicketFlags::empty(),
            initiator_pk,
            responder_pk,
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: 0,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(90),
            binding: Some(binding),
        },
        issuer,
    ))
}

struct Direct {
    downloader: NativeSession,
    uploader: NativeSession,
    endpoints: [NativeEndpoint; 2],
    trust: Arc<Trust>,
    binding: ContentBinding,
    seed: Arc<FileSeed>,
    data: Vec<u8>,
    scratch: Scratch,
}

impl Direct {
    async fn new() -> TestResult<Self> {
        Self::with_tail_after(2).await
    }

    async fn with_tail_after(groups: u32) -> TestResult<Self> {
        Self::with_downloader(groups, DOWNLOADER).await
    }

    async fn with_downloader(groups: u32, seed_of_downloader: [u8; 32]) -> TestResult<Self> {
        let scratch = Scratch::new()?;
        let size = CHUNK_GROUP_SIZE_BYTES
            .saturating_mul(u64::from(groups))
            .saturating_add(37);
        let data: Vec<_> = (1..=251_u8).cycle().take(usize::try_from(size)?).collect();
        let source = scratch.0.join("source");
        fs::write(&source, &data)?;
        let (content_id, _) = compute_outboard(&data)?;
        let seed = Arc::new(FileSeed::open(File::open(source)?, content_id)?);
        let binding = ContentBinding {
            content_id,
            mapping_id: [4; 16],
        };

        let issuer = SigningKey::from_bytes(&[5; 32]);
        let trust = Arc::new(Trust {
            issuer: issuer.verifying_key(),
            revoked: AtomicBool::new(false),
            receipts: Mutex::default(),
        });
        let client_id = Identity::from_seed(seed_of_downloader)?;
        let server_id = Identity::from_seed([7; 32])?;
        let remote = server_id.peer_id();
        let ticket = grant(&issuer, client_id.peer_id(), remote, binding)?;
        let client = endpoint(client_id, &trust)?;
        let server = endpoint(server_id, &trust)?;
        let addr = server.local_addr()?;
        let (downloader, uploader) = timeout(LIMIT, async {
            tokio::try_join!(client.connect(addr, remote, ticket), server.accept())
        })
        .await??;
        Ok(Self {
            downloader,
            uploader,
            endpoints: [client, server],
            trust,
            binding,
            seed,
            data,
            scratch,
        })
    }

    fn task(&self, binding: ContentBinding) -> TestResult<DownloadTask<'_>> {
        self.guarded_task(binding, self.trust.as_ref())
    }

    fn guarded_task<'a>(
        &self,
        binding: ContentBinding,
        guard: &'a dyn DownloadPolicyGuard,
    ) -> TestResult<DownloadTask<'a>> {
        Ok(DownloadTask::create(
            DownloadSnapshot {
                epoch: 1,
                binding,
                origin_revision: [8; 32],
            },
            RootTrust::AuthenticatedRoot,
            guard,
            self.scratch.0.join("stage"),
            self.scratch.0.join("published"),
        )?)
    }

    fn discard(&self, task: DownloadTask<'_>) -> TestResult {
        #[cfg(unix)]
        task.discard()?;
        #[cfg(not(unix))]
        {
            assert!(matches!(task.discard(), Err(XferError::Io { .. })));
            fs::remove_file(self.scratch.0.join("stage"))?;
        }
        assert!(!self.scratch.0.join("stage").try_exists()?);
        Ok(())
    }

    fn whole(&self) -> TestResult<RangeRequest> {
        let content_id = self.binding.content_id;
        let groups = content_id.total_bytes.div_ceil(CHUNK_GROUP_SIZE_BYTES);
        Ok(RangeRequest {
            content_id,
            start_group: 0,
            group_count: u32::try_from(groups)?,
            omit_proof: false,
        })
    }

    /// The only exchange of each end, downloader first.
    fn exchanges(&self) -> TestResult<[Exchange<'_>; 2]> {
        Ok([
            Exchange::new(&self.downloader)?,
            Exchange::new(&self.uploader)?,
        ])
    }

    fn receipts(&self) -> TestResult<Vec<TransferReceipt>> {
        let receipts = self.trust.receipts.lock().map_err(|_| "receipts")?;
        Ok(receipts.clone())
    }

    async fn fetch<'x>(
        &self,
        [downloader, uploader]: &'x [Exchange<'_>; 2],
        lease: RangeLease,
    ) -> TestResult<PeerResponse<'x>> {
        let request = *lease.request();
        let (response, served) = timeout(LIMIT, async {
            tokio::try_join!(
                downloader.fetch(lease),
                uploader.serve(Arc::clone(&self.seed))
            )
        })
        .await??;
        assert_eq!(served, request);
        Ok(response)
    }

    fn assert_untouched(&self) -> TestResult {
        let staged = fs::read(self.scratch.0.join("stage"))?;
        assert_eq!(staged.len(), self.data.len());
        assert!(staged.iter().all(|&byte| byte == 0));
        assert!(!self.scratch.0.join("published").try_exists()?);
        Ok(())
    }
}

#[tokio::test]
async fn maximum_range_with_proof_and_concurrent_tail_publish_exact_bytes() -> TestResult {
    let link = Direct::with_tail_after(MAX_RANGE_GROUPS).await?;
    let [downloader, uploader] = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let head = task.begin_range(0, MAX_RANGE_GROUPS)?;
    let tail = task.begin_range(u64::from(MAX_RANGE_GROUPS), 1)?;
    let expected = [*head.request(), *tail.request()];
    let serve = || uploader.serve(Arc::clone(&link.seed));
    let (head, tail, a, b) = timeout(LIMIT, async {
        tokio::try_join!(
            downloader.fetch(head),
            downloader.fetch(tail),
            serve(),
            serve()
        )
    })
    .await??;
    assert!(expected.contains(&a) && expected.contains(&b) && a != b);
    tail.commit(&mut task)?;
    head.commit(&mut task)?;
    task.publish()?;
    assert_eq!(fs::read(link.scratch.0.join("published"))?, link.data);
    Ok(())
}

#[tokio::test]
async fn publishes_exact_bytes_after_out_of_order_ranges_and_short_tail() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let tail = link.fetch(&ends, task.begin_range(1, 2)?).await?;
    link.assert_untouched()?;
    let checkpoint = tail.commit(&mut task)?;
    assert_eq!((checkpoint.start_group, checkpoint.group_count), (1, 2));
    assert_eq!(checkpoint.snapshot.binding, link.binding);
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    let head = link.fetch(&ends, task.begin_range(0, 1)?).await?;
    head.commit(&mut task)?;
    task.publish()?;
    assert_eq!(fs::read(link.scratch.0.join("published"))?, link.data);
    assert!(!link.scratch.0.join("stage").try_exists()?);
    Ok(())
}

#[tokio::test]
async fn same_root_other_mapping_and_cancelled_lease_send_no_request() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let [downloader, _] = &ends;
    let mut other = link.task(ContentBinding {
        mapping_id: [9; 16],
        ..link.binding
    })?;
    let wrong = other.begin_range(0, 1)?;
    assert!(matches!(
        timeout(LIMIT, downloader.fetch(wrong)).await?,
        Err(StreamError::Xfer(XferError::BindingMismatch))
    ));
    link.discard(other)?;

    let mut task = link.task(link.binding)?;
    let cancelled = task.begin_range(1, 1)?;
    task.cancel(&cancelled)?;
    assert!(matches!(
        timeout(LIMIT, downloader.fetch(cancelled)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));
    let revoked = task.begin_range(1, 1)?;
    task.revoke_mapping(link.binding.mapping_id);
    assert!(matches!(
        timeout(LIMIT, downloader.fetch(revoked)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));
    link.discard(task)?;

    let mut task = link.task(link.binding)?;
    let abandoned = task.begin_range(1, 1)?;
    link.discard(task)?;
    assert!(matches!(
        timeout(LIMIT, downloader.fetch(abandoned)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));

    // QUIC accepts streams in ID order. The first request must be the distinct live one.
    let mut task = link.task(link.binding)?;
    let live = link.fetch(&ends, task.begin_range(2, 1)?).await?;
    live.commit(&mut task)?;
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    Ok(())
}

#[tokio::test]
async fn origin_invalidation_interrupts_a_range_waiting_for_a_reply() -> TestResult {
    let link = Direct::new().await?;
    let downloader = Exchange::new(&link.downloader)?;
    let remote = link.uploader.content()?;
    let mut task = link.task(link.binding)?;
    let lease = task.begin_range(0, 1)?;
    let request = lease.request().encode();
    let mut pending = std::pin::pin!(downloader.fetch(lease));
    // Hold the response half open. Only invalidating the snapshot may wake the fetch.
    let _stream = tokio::select! {
        incoming = timeout(LIMIT, async {
            let mut stream = remote.accept_bi().await?;
            assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
            assert_eq!(stream.read_to_end(request.len()).await?, request);
            Ok::<_, NativeError>(stream)
        }) => incoming??,
        result = &mut pending => return Err(format!("premature fetch: {result:?}").into()),
    };
    task.invalidate_origin();
    assert!(matches!(
        timeout(LIMIT, pending).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));
    assert_eq!(task.publish(), Err(XferError::OriginChanged));
    link.assert_untouched()
}

#[tokio::test]
async fn same_ticket_cannot_revive_a_response_from_a_retired_connection() -> TestResult {
    let link = Direct::new().await?;
    let mut task = link.task(link.binding)?;
    let [client, server] = &link.endpoints;
    let ticket = SignedTicket::decode(&link.downloader.ticket()?.encode())?;
    let addr = server.local_addr()?;
    let remote = ticket.payload.responder_pk;
    let (other, sender) = timeout(LIMIT, async {
        tokio::try_join!(client.connect(addr, remote, ticket), server.accept())
    })
    .await??;
    let (receiving, sending) = (Exchange::new(&other)?, Exchange::new(&sender)?);
    let lease = task.begin_range(0, 3)?;
    let (pending, _) = timeout(LIMIT, async {
        tokio::try_join!(
            receiving.fetch(lease),
            sending.serve(Arc::clone(&link.seed))
        )
    })
    .await??;
    assert_eq!(
        other.ticket()?.signature,
        link.downloader.ticket()?.signature
    );
    // A response borrows its exchange, so it cannot outlive its own end of the connection.
    // The peer can still close the other end, which ends the wait for its next request.
    drop(sending);
    drop(sender);
    let ended = timeout(LIMIT, receiving.serve(Arc::clone(&link.seed))).await?;
    assert!(
        matches!(ended, Err(StreamError::Native(NativeError::Connection(_)))),
        "{ended:?}"
    );
    assert!(matches!(
        pending.commit(&mut task),
        Err(StreamError::Native(NativeError::Connection(_)))
    ));
    link.assert_untouched()?;
    // The first connection is still up, but its ticket has already carried a transfer.
    for session in [&link.downloader, &link.uploader] {
        let next = Exchange::new(session);
        assert!(
            matches!(next, Err(StreamError::Native(NativeError::ContentClaimed))),
            "{next:?}"
        );
    }
    // The failed commit released its claim, so the origin can still deliver the range.
    let lease = task.begin_range(0, 3)?;
    let (_, index) = compute_outboard(&link.data)?;
    task.commit_origin(&lease, [8; 32], &link.data, &index)?;
    task.publish()?;
    assert_eq!(fs::read(link.scratch.0.join("published"))?, link.data);
    Ok(())
}

#[tokio::test]
async fn revocation_after_receipt_prevents_commit_and_publication() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let pending = link.fetch(&ends, task.begin_range(0, 3)?).await?;
    link.trust.revoked.store(true, Ordering::Release);
    assert!(matches!(
        pending.commit(&mut task),
        Err(StreamError::Native(NativeError::Path(
            PathError::AuthorizationDenied {
                code: AppErrorCode::ContentRevoked,
                ..
            }
        )))
    ));
    link.trust.revoked.store(false, Ordering::Release);
    assert_eq!(task.publish(), Err(XferError::ContentRevoked));
    link.assert_untouched()
}

// The task's guard sees a ticket only once a stream has been accepted.
struct UploadGuard {
    accepted: Notify,
    denial: Option<AppErrorCode>,
}

impl PolicyGuard for UploadGuard {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        self.accepted.notify_one();
        self.denial
            .map_or(PolicyDecision::Allow, |code| PolicyDecision::Deny {
                code,
                reason: "upload denied".into(),
            })
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

impl DownloadPolicyGuard for UploadGuard {
    fn check_mapping(&self, _: &ContentBinding) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

fn assert_reset(reply: &Result<Vec<u8>, NativeError>, expected: AppErrorCode) {
    assert!(
        matches!(reply, Err(NativeError::RemoteReset(code)) if *code == expected),
        "expected {expected:?}, received {reply:?}"
    );
}

#[tokio::test]
async fn cancelled_upload_is_unavailable_rather_than_denied() -> TestResult {
    let link = Direct::new().await?;
    let guard = UploadGuard {
        accepted: Notify::new(),
        denial: None,
    };
    let task = link.guarded_task(link.binding, &guard)?;
    let (_, index) = compute_outboard(&link.data)?;
    let seed = Arc::new(task.partial_seed(Arc::new(index))?);
    let uploader = Exchange::new(&link.uploader)?;
    let remote = link.downloader.content()?;
    // Withhold the request so that only cancellation can end the exchange.
    let mut stream = remote.open_bi(StreamKind::Range, &[]).await?;
    timeout(LIMIT, async {
        tokio::select! {
            result = uploader.serve(seed) => {
                Err(format!("premature upload result: {result:?}"))
            }
            () = guard.accepted.notified() => Ok(()),
        }
    })
    .await??;
    let reply = timeout(LIMIT, stream.read_to_end(1)).await?;
    assert_reset(&reply, AppErrorCode::Unavailable);
    Ok(())
}

#[tokio::test]
async fn upload_denials_and_revocations_keep_their_own_codes() -> TestResult {
    for code in [
        AppErrorCode::PolicyDenied,
        AppErrorCode::ContentRevoked,
        AppErrorCode::MappingRevoked,
    ] {
        let link = Direct::new().await?;
        let guard = UploadGuard {
            accepted: Notify::new(),
            denial: Some(code),
        };
        let task = link.guarded_task(link.binding, &guard)?;
        let (_, index) = compute_outboard(&link.data)?;
        let seed = Arc::new(task.partial_seed(Arc::new(index))?);
        let uploader = Exchange::new(&link.uploader)?;
        let remote = link.downloader.content()?;
        let mut stream = remote.open_bi(StreamKind::Range, &[]).await?;
        let served = timeout(LIMIT, uploader.serve(seed)).await?;
        assert!(matches!(served, Err(StreamError::Xfer(_))), "{served:?}");
        let reply = timeout(LIMIT, stream.read_to_end(1)).await?;
        assert_reset(&reply, code);
    }

    // The ticket covers neither another file nor another mapping of the same file.
    let link = Direct::new().await?;
    let uploader = Exchange::new(&link.uploader)?;
    let remote = link.downloader.content()?;
    let path = link.scratch.0.join("other");
    fs::write(&path, b"other")?;
    let (content_id, _) = compute_outboard(b"other")?;
    let file = Arc::new(FileSeed::open(File::open(path)?, content_id)?);
    let task = link.task(ContentBinding {
        mapping_id: [9; 16],
        ..link.binding
    })?;
    let (_, index) = compute_outboard(&link.data)?;
    let mapping = Arc::new(task.partial_seed(Arc::new(index))?);
    for seed in [Upload::from(file), Upload::from(mapping)] {
        let mut stream = remote.open_bi(StreamKind::Range, &[]).await?;
        let served = timeout(LIMIT, uploader.serve(seed)).await?;
        assert!(
            matches!(served, Err(StreamError::Xfer(XferError::BindingMismatch))),
            "{served:?}"
        );
        let reply = timeout(LIMIT, stream.read_to_end(1)).await?;
        assert_reset(&reply, AppErrorCode::PolicyDenied);
    }
    Ok(())
}

#[tokio::test]
async fn damaged_upload_index_is_unavailable_rather_than_denied() -> TestResult {
    let link = Direct::new().await?;
    let mut task = link.task(link.binding)?;
    let (_, index) = compute_outboard(&link.data)?;
    let lease = task.begin_range(0, 3)?;
    task.commit_origin(&lease, [8; 32], &link.data, &index)?;
    let damaged = import_outboard(link.binding.content_id, vec![0; index.data.len()])?;
    let seed = Arc::new(task.partial_seed(Arc::new(damaged))?);
    let uploader = Exchange::new(&link.uploader)?;
    let remote = link.downloader.content()?;
    let request = lease.request().encode();
    let mut stream = remote.open_bi(StreamKind::Range, &request).await?;
    stream.finish()?;
    let served = timeout(LIMIT, uploader.serve(seed)).await?;
    assert!(matches!(
        served,
        Err(StreamError::Xfer(XferError::UnverifiedRange))
    ));
    let reply = timeout(LIMIT, stream.read_to_end(1)).await?;
    assert_reset(&reply, AppErrorCode::Unavailable);
    Ok(())
}

#[tokio::test]
async fn in_place_seed_change_resets_range_without_peer_penalty() -> TestResult {
    let link = Direct::new().await?;
    let [downloader, uploader] = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let lease = task.begin_range(0, 1)?;
    let mut source = File::options()
        .write(true)
        .open(link.scratch.0.join("source"))?;
    source.write_all(&[0])?;
    source.sync_data()?;

    // Wait for both ends: the local encoder error must not cancel receipt of RESET_STREAM.
    let (upload, download) = timeout(LIMIT, async {
        tokio::join!(
            uploader.serve(Arc::clone(&link.seed)),
            downloader.fetch(lease)
        )
    })
    .await?;
    let local = upload.err().ok_or("changed seed was served")?;
    let remote = download.err().ok_or("received data from a changed seed")?;
    assert!(matches!(
        local,
        StreamError::Xfer(XferError::LocalDataChanged)
    ));
    assert!(matches!(
        remote,
        StreamError::RemoteReset(AppErrorCode::LocalDataChanged)
    ));
    assert!(!local.should_penalize_peer());
    assert!(!remote.should_penalize_peer());
    link.assert_untouched()
}

/// The bytes of a complete file count like those of a download that is still running.
#[tokio::test]
async fn serving_a_complete_file_counts_sent_bytes() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    for (start_group, groups) in [(0, 1), (1, 2)] {
        let lease = task.begin_range(start_group, groups)?;
        link.fetch(&ends, lease).await?.commit(&mut task)?;
    }
    task.publish()?;
    let [downloader, uploader] = ends;
    let (received, sent) = (downloader.finish(None), uploader.finish(None));
    let total = link.binding.content_id.total_bytes;
    assert_eq!((received.verified_bytes, received.sent_bytes), (total, 0));
    assert_eq!((sent.verified_bytes, sent.sent_bytes), (0, total));
    assert_eq!(received.terminal_code, None);
    assert_eq!(sent.terminal_code, None);
    // Dropping a finished exchange adds nothing.
    assert_eq!(link.receipts()?, [received, sent]);
    Ok(())
}

/// Neither a reply that the host drops nor one that another has overtaken is received payload.
#[tokio::test]
async fn only_a_committed_reply_counts_as_received() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let dropped = link.fetch(&ends, task.begin_range(0, 2)?).await?;
    let first = link.fetch(&ends, task.begin_range(0, 1)?).await?;
    let overtaken = link.fetch(&ends, task.begin_range(0, 2)?).await?;
    drop(dropped);
    first.commit(&mut task)?;
    assert!(matches!(
        overtaken.commit(&mut task),
        Err(StreamError::Xfer(XferError::RangeOverlap))
    ));
    let [downloader, uploader] = ends;
    let (received, sent) = (downloader.finish(None), uploader.finish(None));
    assert_eq!(received.verified_bytes, CHUNK_GROUP_SIZE_BYTES);
    assert_eq!(sent.sent_bytes, 5 * CHUNK_GROUP_SIZE_BYTES);
    Ok(())
}

/// A host that writes its file itself gets only verified bytes, and only written ones count.
#[tokio::test]
async fn a_host_that_writes_itself_counts_written_bytes() -> TestResult {
    let link = Direct::new().await?;
    let [downloader, uploader] = link.exchanges()?;
    let whole = link.whole()?;
    let read = |start_group, group_count| {
        let request = RangeRequest {
            start_group,
            group_count,
            ..whole
        };
        let (downloader, uploader) = (&downloader, &uploader);
        let seed = Arc::clone(&link.seed);
        async move {
            let (range, _) = timeout(LIMIT, async {
                tokio::try_join!(downloader.read(request), uploader.serve(seed))
            })
            .await??;
            TestResult::Ok(range)
        }
    };
    let mut file = vec![0; link.data.len()];
    let tail = read(1, whole.group_count - 1).await?.verify()?;
    let head = read(0, 1).await?.verify()?;
    // Verified, but never written.
    drop(read(0, 1).await?.verify()?);
    for range in [tail, head] {
        let start = usize::try_from(range.offset())?;
        file.get_mut(start..start + range.data().len())
            .ok_or("range outside the file")?
            .copy_from_slice(range.data());
        range.written()?;
    }
    assert_eq!(file, link.data);

    let mut foreign = whole;
    foreign.content_id.blake3_root_hash = [9; 32];
    assert!(matches!(
        timeout(LIMIT, downloader.read(foreign)).await?,
        Err(StreamError::Xfer(XferError::BindingMismatch))
    ));

    let total = link.binding.content_id.total_bytes;
    assert_eq!(downloader.finish(None).verified_bytes, total);
    assert_eq!(
        uploader.finish(None).sent_bytes,
        total + CHUNK_GROUP_SIZE_BYTES
    );
    Ok(())
}

/// Bytes whose session ended during the host's write do not count.
#[tokio::test]
async fn a_write_that_outlives_its_session_does_not_count() -> TestResult {
    let link = Direct::new().await?;
    let [downloader, uploader] = link.exchanges()?;
    let request = link.whole()?;
    let (range, _) = timeout(LIMIT, async {
        tokio::try_join!(
            downloader.read(request),
            uploader.serve(Arc::clone(&link.seed))
        )
    })
    .await??;
    let range = range.verify()?;
    link.downloader.close();
    assert!(range.written().is_err());
    assert_eq!(downloader.finish(None).verified_bytes, 0);
    Ok(())
}

/// Whether the host cancels the owner or unwinds through it, the bytes moved so far are on
/// one receipt.
#[tokio::test]
async fn a_dropped_exchange_emits_one_aborted_receipt() -> TestResult {
    let link = Direct::new().await?;
    let ends = link.exchanges()?;
    let mut task = link.task(link.binding)?;
    let lease = task.begin_range(0, 1)?;
    link.fetch(&ends, lease).await?.commit(&mut task)?;
    let [downloader, uploader] = ends;

    let seed = Arc::clone(&link.seed);
    let owner = async move { downloader.serve(seed).await };
    assert!(timeout(Duration::ZERO, owner).await.is_err());
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _owner = uploader;
        resume_unwind(Box::new("host failure"))
    }));
    assert!(unwound.is_err());

    let receipts = link.receipts()?;
    let [received, sent] = receipts.as_slice() else {
        return Err(format!("not one receipt per end: {receipts:?}").into());
    };
    for receipt in [received, sent] {
        assert_eq!(receipt.terminal_code.as_deref(), Some("ERR_ABORTED"));
        assert_eq!(receipt.content_id, Some(link.binding.content_id));
    }
    assert_eq!(
        (received.verified_bytes, received.sent_bytes),
        (CHUNK_GROUP_SIZE_BYTES, 0)
    );
    assert_eq!(
        (sent.verified_bytes, sent.sent_bytes),
        (0, CHUNK_GROUP_SIZE_BYTES)
    );
    Ok(())
}

/// Answer the next range request with `reply`, whatever it asks for.
async fn answer(content: &Content<'_>, reply: &[u8]) -> TestResult {
    let mut stream = content.accept_bi().await?;
    assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
    stream.read_to_end(RANGE_REQUEST_WIRE_LEN).await?;
    stream.write_all(reply).await?;
    stream.finish()?;
    Ok(())
}

/// A refusal is excused by later data, whichever reason the peer gave for it.
#[tokio::test]
async fn a_peer_that_only_refuses_is_named_on_the_receipt() -> TestResult {
    for delivers in [false, true] {
        let link = Direct::new().await?;
        let ends = link.exchanges()?;
        let mut task = link.task(link.binding)?;
        let [downloader, uploader] = &ends;
        let lease = task.begin_range(0, 1)?;
        let (refused, declined) = timeout(LIMIT, async {
            tokio::join!(downloader.fetch(lease), uploader.decline())
        })
        .await?;
        declined?;
        assert!(matches!(refused, Err(StreamError::RemoteReset(_))));
        if delivers {
            let lease = task.begin_range(0, 1)?;
            link.fetch(&ends, lease).await?.commit(&mut task)?;
        }
        let [downloader, _uploader] = ends;
        assert_eq!(
            downloader.finish(None).terminal_code.as_deref(),
            (!delivers).then_some("ERR_UNAVAILABLE")
        );
    }
    Ok(())
}

/// Ways to spoil a sound reply.
#[derive(Debug, Clone, Copy)]
enum Forgery {
    Altered,
    Cut,
    Empty,
}

#[tokio::test]
async fn a_forged_or_cut_reply_is_named_on_the_receipt() -> TestResult {
    for forgery in [Forgery::Altered, Forgery::Cut, Forgery::Empty] {
        let link = Direct::new().await?;
        let mut task = link.task(link.binding)?;
        let downloader = Exchange::new(&link.downloader)?;
        let forger = link.uploader.content()?;
        let lease = task.begin_range(0, 1)?;
        let (_, index) = compute_outboard(&link.data)?;
        let mut reply = encode_validated_range(&link.data, &index, lease.request())?.to_vec();
        let last = reply.pop().ok_or("empty reply")?;
        match forgery {
            Forgery::Altered => reply.push(!last),
            Forgery::Cut => {}
            Forgery::Empty => reply.clear(),
        }
        let (fetched, answered) = timeout(LIMIT, async {
            tokio::join!(downloader.fetch(lease), answer(&forger, &reply))
        })
        .await?;
        answered?;
        assert!(fetched?.commit(&mut task).is_err(), "{forgery:?}");
        assert_eq!(
            downloader.finish(None).terminal_code.as_deref(),
            Some("ERR_BAD_BLOCK"),
            "{forgery:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_host_that_writes_itself_never_sees_forged_bytes() -> TestResult {
    let link = Direct::new().await?;
    let downloader = Exchange::new(&link.downloader)?;
    let forger = link.uploader.content()?;
    let request = RangeRequest {
        group_count: 1,
        ..link.whole()?
    };
    let (_, index) = compute_outboard(&link.data)?;
    let mut reply = encode_validated_range(&link.data, &index, &request)?.to_vec();
    let last = reply.pop().ok_or("empty reply")?;
    reply.push(!last);
    let (read, answered) = timeout(LIMIT, async {
        tokio::join!(downloader.read(request), answer(&forger, &reply))
    })
    .await?;
    answered?;
    let refused = read?.verify().err().ok_or("forged bytes were verified")?;
    assert!(refused.should_penalize_peer());
    let receipt = downloader.finish(None);
    assert_eq!(receipt.verified_bytes, 0);
    assert_eq!(receipt.terminal_code.as_deref(), Some("ERR_BAD_BLOCK"));
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaves {
    BeforeTheRequest,
    DuringTheRequest,
    /// Closing right after a reply must not hide that nothing of it could be used.
    AfterReplying,
}

#[tokio::test]
async fn a_peer_that_leaves_before_it_delivers_is_named_on_the_receipt() -> TestResult {
    for leaves in [
        Leaves::BeforeTheRequest,
        Leaves::DuringTheRequest,
        Leaves::AfterReplying,
    ] {
        let link = Direct::new().await?;
        let mut task = link.task(link.binding)?;
        let [client, server] = &link.endpoints;
        let ticket = SignedTicket::decode(&link.downloader.ticket()?.encode())?;
        let (address, remote) = (server.local_addr()?, ticket.payload.responder_pk);
        let (near, far) = timeout(LIMIT, async {
            tokio::try_join!(client.connect(address, remote, ticket), server.accept())
        })
        .await??;
        let downloader = Exchange::new(&near)?;
        let fetch = downloader.fetch(task.begin_range(0, 1)?);
        let gone = || async { while downloader.decline().await.is_ok() {} };
        let fetched = match leaves {
            Leaves::BeforeTheRequest => {
                drop(far);
                timeout(LIMIT, gone()).await?;
                timeout(LIMIT, fetch).await?
            }
            Leaves::DuringTheRequest => {
                // The request stays open while the peer leaves.
                let leaving = async move { drop(far) };
                timeout(LIMIT, async { tokio::join!(fetch, leaving) })
                    .await?
                    .0
            }
            Leaves::AfterReplying => {
                let content = far.content()?;
                let (fetched, answered) = timeout(LIMIT, async {
                    tokio::join!(fetch, answer(&content, b"anything"))
                })
                .await?;
                answered?;
                drop(content);
                drop(far);
                timeout(LIMIT, gone()).await?;
                fetched
            }
        };
        assert_eq!(fetched.is_ok(), leaves == Leaves::AfterReplying);
        assert!(fetched.and_then(|reply| reply.commit(&mut task)).is_err());
        assert_eq!(
            downloader.finish(None).terminal_code.as_deref(),
            Some("ERR_UNAVAILABLE"),
            "{leaves:?}"
        );
    }
    Ok(())
}

/// The same holds for a host that writes the file itself, before and after the check.
#[tokio::test]
async fn a_peer_that_leaves_after_its_reply_is_named_for_a_host_that_writes() -> TestResult {
    for verify_first in [false, true] {
        let link = Direct::new().await?;
        let [client, server] = &link.endpoints;
        let ticket = SignedTicket::decode(&link.downloader.ticket()?.encode())?;
        let (address, remote) = (server.local_addr()?, ticket.payload.responder_pk);
        let (near, far) = timeout(LIMIT, async {
            tokio::try_join!(client.connect(address, remote, ticket), server.accept())
        })
        .await??;
        let downloader = Exchange::new(&near)?;
        let content = far.content()?;
        let request = RangeRequest {
            group_count: 1,
            ..link.whole()?
        };
        let (_, index) = compute_outboard(&link.data)?;
        let reply = encode_validated_range(&link.data, &index, &request)?;
        let (read, answered) = timeout(LIMIT, async {
            tokio::join!(downloader.read(request), answer(&content, &reply))
        })
        .await?;
        answered?;
        let mut unverified = Some(read?);
        let verified = if verify_first {
            unverified.take().map(PeerRange::verify).transpose()?
        } else {
            None
        };
        drop(content);
        drop(far);
        timeout(LIMIT, async { while downloader.decline().await.is_ok() {} }).await?;
        if let Some(range) = unverified {
            assert!(range.verify().is_err());
        }
        if let Some(range) = verified {
            assert!(range.written().is_err());
        }
        let receipt = downloader.finish(None);
        assert_eq!(receipt.verified_bytes, 0);
        assert_eq!(
            receipt.terminal_code.as_deref(),
            Some("ERR_UNAVAILABLE"),
            "{verify_first}"
        );
    }
    Ok(())
}

/// A second peer of the uploader. It passes admission with the downloader's ticket and then
/// writes what the library's own client never would. Keep the endpoint with its connection.
async fn raw_peer(link: &Direct) -> TestResult<(noq::Endpoint, noq::Connection, NativeSession)> {
    let [_, server] = &link.endpoints;
    let ticket = link.downloader.ticket()?;
    let remote = ticket.payload.responder_pk;
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )?;
    let mut transport = build_transport_config(true, ConnectionPath::Direct)?;
    transport.stream_receive_window(noq::VarInt::from_u32(RAW_WINDOW));
    let connecting = raw.connect_with(
        Identity::from_seed(DOWNLOADER)?.client_config(remote, transport)?,
        server.local_addr()?,
        &rpk_sni_for_peer(remote)?.to_str(),
    )?;
    let presenting = async {
        let connection = connecting.await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&ticket.encode()).await?;
        send.finish()?;
        let acknowledgement = recv.read_to_end(64).await?;
        assert_eq!(acknowledgement.len(), 32);
        TestResult::Ok(connection)
    };
    let (connection, session) =
        timeout(LIMIT, async { tokio::join!(presenting, server.accept()) }).await?;
    Ok((raw, connection?, session?))
}

/// Breaking the protocol makes this end close the session. That must not pass for leaving it.
#[tokio::test]
async fn a_peer_that_breaks_the_protocol_is_named_on_the_receipt() -> TestResult {
    let link = Direct::new().await?;
    let (_raw, connection, session) = raw_peer(&link).await?;
    let mut task = link.task(link.binding)?;
    let downloader = Exchange::new(&session)?;
    let fetch = downloader.fetch(task.begin_range(0, 1)?);
    let breaking = async {
        // Dropping the reply would finish it, so hold it until the connection ends.
        let (_reply, mut request) = connection.accept_bi().await?;
        request
            .read_to_end(RANGE_REQUEST_WIRE_LEN.saturating_add(1))
            .await?;
        // A control message always has a type.
        connection.open_uni().await?.finish()?;
        connection.closed().await;
        TestResult::Ok(())
    };
    let (fetched, broken) = timeout(LIMIT, async { tokio::join!(fetch, breaking) }).await?;
    broken?;
    assert!(
        matches!(fetched, Err(StreamError::Native(NativeError::Quarantine))),
        "{fetched:?}"
    );
    drop(fetched);
    assert_eq!(
        downloader.finish(None).terminal_code.as_deref(),
        Some("ERR_UNAVAILABLE")
    );
    Ok(())
}

/// Sends a complete request. The reply arrives on the returned stream.
async fn ask(connection: &noq::Connection, request: &RangeRequest) -> TestResult<noq::RecvStream> {
    let (mut send, recv) = connection.open_bi().await?;
    send.write_all(&[StreamKind::Range.as_u8()]).await?;
    send.write_all(&request.encode()).await?;
    send.finish()?;
    Ok(recv)
}

/// Peers on a newer library may open streams that this one does not know.
#[tokio::test]
async fn an_unknown_stream_kind_is_reset_and_the_session_goes_on() -> TestResult {
    let link = Direct::new().await?;
    let (_raw, connection, session) = raw_peer(&link).await?;
    let uploader = Exchange::new(&session)?;
    let unsupported = noq::VarInt::from_u32(AppErrorCode::Unsupported.as_u32());
    // Both invalid bytes, and one that is never assigned.
    for kind in [0x00, 0xE0, 0xFF] {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&[kind]).await?;
        let served = timeout(LIMIT, uploader.serve(Arc::clone(&link.seed))).await?;
        assert!(
            matches!(served, Err(StreamError::UnsupportedKind)),
            "{kind:#04X}: {served:?}"
        );
        // The peer has finished neither direction, and learns the reason in both.
        assert_eq!(
            timeout(LIMIT, send.stopped()).await??,
            Some(unsupported),
            "{kind:#04X}"
        );
        assert_eq!(
            timeout(LIMIT, recv.read_to_end(1)).await?,
            Err(noq::ReadToEndError::Read(noq::ReadError::Reset(
                unsupported
            ))),
            "{kind:#04X}"
        );
    }

    let request = RangeRequest {
        content_id: link.binding.content_id,
        start_group: 1,
        group_count: 2,
        omit_proof: false,
    };
    let mut recv = ask(&connection, &request).await?;
    let limit = request.max_response_bytes()?;
    let (served, reply) = timeout(LIMIT, async {
        tokio::join!(
            uploader.serve(Arc::clone(&link.seed)),
            recv.read_to_end(limit)
        )
    })
    .await?;
    assert_eq!(served?, request);
    let (_, index) = compute_outboard(&link.data)?;
    assert_eq!(
        reply?,
        encode_validated_range(&link.data, &index, &request)?
    );
    // The refused streams moved no content.
    let range = request.byte_range()?;
    assert_eq!(
        uploader.finish(None).sent_bytes,
        range.end.saturating_sub(range.start)
    );
    Ok(())
}

/// A host with nothing to serve still answers every stream, so that no peer waits in vain.
#[tokio::test]
async fn a_host_without_anything_to_serve_answers_every_stream() -> TestResult {
    let link = Direct::new().await?;
    let (_raw, connection, session) = raw_peer(&link).await?;
    let host = Exchange::new(&session)?;
    for (kind, code) in [
        (StreamKind::Range.as_u8(), AppErrorCode::Unavailable),
        (0xE0, AppErrorCode::Unsupported),
        (StreamKind::Range.as_u8(), AppErrorCode::Unavailable),
    ] {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&[kind]).await?;
        timeout(LIMIT, host.decline()).await??;
        let reset = noq::ReadError::Reset(noq::VarInt::from_u32(code.as_u32()));
        assert_eq!(
            timeout(LIMIT, recv.read_to_end(1)).await?,
            Err(noq::ReadToEndError::Read(reset)),
            "{kind:#04X}"
        );
    }
    // Only the end of the session ends the host's loop.
    connection.close(noq::VarInt::from_u32(0), b"");
    let ended = timeout(LIMIT, host.decline()).await?;
    assert!(matches!(ended, Err(StreamError::Native(_))), "{ended:?}");
    assert_eq!(host.finish(None).sent_bytes, 0);
    Ok(())
}

/// A peer that stops a reply halfway cannot hide what it got. Every batch counts before it is
/// written, from a complete file as from a download that is still running.
#[tokio::test]
async fn an_interrupted_upload_counts_every_batch_that_it_began() -> TestResult {
    let link = Direct::with_tail_after(16).await?;
    let request = link.whole()?;
    let mut task = link.task(link.binding)?;
    let (_, index) = compute_outboard(&link.data)?;
    let lease = task.begin_range(0, request.group_count)?;
    task.commit_origin(&lease, [8; 32], &link.data, &index)?;
    let partial = Arc::new(task.partial_seed(Arc::new(index))?);

    let (_raw, connection, session) = raw_peer(&link).await?;
    let uploader = Exchange::new(&session)?;
    let unavailable = noq::VarInt::from_u32(AppErrorCode::Unavailable.as_u32());
    let uploads = [
        (Upload::from(Arc::clone(&link.seed)), 2 * WRITE_BATCH),
        (Upload::from(partial), 4 * WRITE_BATCH),
    ];
    for (seed, counted) in uploads {
        let mut reply = ask(&connection, &request).await?;
        // The second batch cannot be written completely, but it has begun.
        let stop = async {
            while uploader.totals().sent_bytes < counted {
                sleep(Duration::from_millis(1)).await;
            }
            reply.stop(unavailable)
        };
        let (served, stopped) =
            timeout(LIMIT, async { tokio::join!(uploader.serve(seed), stop) }).await?;
        stopped?;
        assert!(
            matches!(
                served,
                Err(StreamError::RemoteReset(AppErrorCode::Unavailable))
            ),
            "{served:?}"
        );
        assert_eq!(uploader.totals().sent_bytes, counted);
    }
    assert_eq!(uploader.finish(None).sent_bytes, 4 * WRITE_BATCH);
    Ok(())
}

/// The peer has sent every byte of its request, but not its end.
#[tokio::test]
async fn an_unfinished_request_is_given_up_after_five_seconds() -> TestResult {
    let link = Direct::new().await?;
    let uploader = Exchange::new(&link.uploader)?;
    let remote = link.downloader.content()?;
    let request = link.whole()?.encode();
    let mut stream = remote.open_bi(StreamKind::Range, &request).await?;
    let started = Instant::now();
    let serving = uploader.serve(Arc::clone(&link.seed));
    let served = timeout(Duration::from_secs(15), serving).await?;
    assert!(matches!(served, Err(StreamError::Timeout)), "{served:?}");
    assert!(started.elapsed() >= Duration::from_secs(5));
    let reply = timeout(LIMIT, stream.read_to_end(1)).await?;
    assert_reset(&reply, AppErrorCode::Unavailable);
    Ok(())
}

/// A peer that does not take its reply holds its memory for the time of one batch, not for that
/// of the whole exchange.
#[tokio::test]
async fn a_reply_that_the_peer_does_not_take_ends_after_ten_seconds() -> TestResult {
    let link = Direct::with_tail_after(16).await?;
    let (_raw, connection, session) = raw_peer(&link).await?;
    let uploader = Exchange::new(&session)?;
    let request = link.whole()?;
    let mut reply = ask(&connection, &request).await?;
    let started = Instant::now();
    let serving = uploader.serve(Arc::clone(&link.seed));
    let served = timeout(Duration::from_secs(20), serving).await?;
    assert!(matches!(served, Err(StreamError::Timeout)), "{served:?}");
    assert!(started.elapsed() >= Duration::from_secs(10));
    let unavailable = noq::VarInt::from_u32(AppErrorCode::Unavailable.as_u32());
    assert_eq!(
        timeout(LIMIT, reply.read_to_end(request.max_response_bytes()?)).await?,
        Err(noq::ReadToEndError::Read(noq::ReadError::Reset(
            unavailable
        )))
    );
    Ok(())
}

/// Polls `running` until `enough` results are in `ended`.
async fn settle<T>(
    running: &mut Vec<Pin<Box<impl Future<Output = T>>>>,
    ended: &mut Vec<T>,
    enough: usize,
) {
    poll_fn(|cx| {
        running.retain_mut(|one| match one.as_mut().poll(cx) {
            Poll::Ready(result) => {
                ended.push(result);
                false
            }
            Poll::Pending => true,
        });
        if ended.len() < enough {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// A stream whose first byte never comes counts as an upload, like one whose request never
/// comes. A peer that opens many gets no more than its share, and that only for five seconds.
#[tokio::test]
async fn withheld_stream_kinds_leave_room_for_others_and_end_after_five_seconds() -> TestResult {
    /// More streams than the smallest budget has room for.
    const SILENT: usize = 100;
    set_upload_budget(0);
    let link = Direct::new().await?;
    let other = Direct::with_downloader(2, [9; 32]).await?;
    let (_raw, connection, session) = raw_peer(&link).await?;
    let uploader = Exchange::new(&session)?;
    // The first byte on a stream also opens all streams before it, which stay empty.
    let mut silent = Vec::new();
    for _ in 0..SILENT {
        silent.push(connection.open_bi().await?);
    }
    let (mut send, _recv) = connection.open_bi().await?;
    send.write_all(&[StreamKind::Range.as_u8()]).await?;
    let started = Instant::now();
    let mut uploads: Vec<_> = (0..=SILENT)
        .map(|_| Box::pin(uploader.serve(Arc::clone(&link.seed))))
        .collect();
    let mut ended = Vec::new();
    timeout(LIMIT, settle(&mut uploads, &mut ended, 1)).await?;
    let refused = ended.first().ok_or("no result")?;
    assert!(matches!(refused, Err(StreamError::Busy)), "{refused:?}");
    assert!(started.elapsed() < Duration::from_secs(5));

    // The peer has its full share now. Another one is served all the same.
    let ends = other.exchanges()?;
    let mut task = other.task(other.binding)?;
    let whole = task.begin_range(0, other.whole()?.group_count)?;
    drop(other.fetch(&ends, whole).await?);

    let every = SILENT + 1;
    let released = settle(&mut uploads, &mut ended, every);
    timeout(Duration::from_secs(15), released).await?;
    assert!(started.elapsed() >= Duration::from_secs(5));
    let late = |result: &&Result<_, _>| matches!(result, Err(StreamError::Timeout));
    let busy = |result: &&Result<_, _>| matches!(result, Err(StreamError::Busy));
    let timeouts = ended.iter().filter(late).count();
    assert!(timeouts > 0);
    assert_eq!(timeouts + ended.iter().filter(busy).count(), every);

    // A full share leaves no room for one more stream, so this one shows that it was released.
    let request = link.whole()?;
    let mut reply = ask(&connection, &request).await?;
    let served = timeout(LIMIT, uploader.serve(Arc::clone(&link.seed))).await??;
    assert_eq!(served, request);
    let reply = timeout(LIMIT, reply.read_to_end(request.max_response_bytes()?)).await??;
    assert!(reply.len() > link.data.len());
    Ok(())
}
