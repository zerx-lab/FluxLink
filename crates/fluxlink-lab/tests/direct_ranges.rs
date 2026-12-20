use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, PathError, PeerConnConfig, PolicyDecision, PolicyGuard, SessionAuthorizer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::DefaultNetworkPolicy;
use fluxlink_xfer::stream::{PeerResponse, StreamError, fetch_range, serve_range};
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, DownloadPolicyGuard, DownloadSnapshot, DownloadTask, FileSeed,
    MAX_RANGE_GROUPS, RangeLease, RootTrust, XferError, compute_outboard,
};
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);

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
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, peer: PeerId) -> AuthDecision {
        let payload = &ticket.payload;
        if ticket.key_id == "lab"
            && ticket.verify(&self.issuer).is_ok()
            && payload.app_id == 1
            && payload.app_scope == 1
            && [payload.initiator_pk, payload.responder_pk].contains(&peer)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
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

fn endpoint(identity: Identity, trust: &Arc<Trust>) -> TestResult<NativeEndpoint> {
    let policy = Arc::clone(trust);
    let authorizer = Arc::clone(trust);
    Ok(NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        identity,
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy,
            authorizer,
            min_policy_epoch: 1,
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
            app_scope: 1,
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
        });
        let client_id = Identity::from_seed([6; 32])?;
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
        Ok(DownloadTask::create(
            DownloadSnapshot {
                epoch: 1,
                binding,
                origin_revision: [8; 32],
            },
            RootTrust::AuthenticatedRoot,
            self.trust.as_ref(),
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

    async fn fetch(&self, lease: RangeLease) -> TestResult<PeerResponse> {
        let request = *lease.request();
        let (response, served) = timeout(LIMIT, async {
            tokio::try_join!(
                fetch_range(&self.downloader, lease),
                serve_range(&self.uploader, Arc::clone(&self.seed), self.binding)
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
    let mut task = link.task(link.binding)?;
    let head = task.begin_range(0, MAX_RANGE_GROUPS)?;
    let tail = task.begin_range(u64::from(MAX_RANGE_GROUPS), 1)?;
    let expected = [*head.request(), *tail.request()];
    let serve = || serve_range(&link.uploader, Arc::clone(&link.seed), link.binding);
    let (head, tail, a, b) = timeout(LIMIT, async {
        tokio::try_join!(
            fetch_range(&link.downloader, head),
            fetch_range(&link.downloader, tail),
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
    let mut task = link.task(link.binding)?;
    let tail = link.fetch(task.begin_range(1, 2)?).await?;
    link.assert_untouched()?;
    let checkpoint = tail.commit(&mut task)?;
    assert_eq!((checkpoint.start_group, checkpoint.group_count), (1, 2));
    assert_eq!(checkpoint.snapshot.binding, link.binding);
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    let head = link.fetch(task.begin_range(0, 1)?).await?;
    head.commit(&mut task)?;
    task.publish()?;
    assert_eq!(fs::read(link.scratch.0.join("published"))?, link.data);
    assert!(!link.scratch.0.join("stage").try_exists()?);
    Ok(())
}

#[tokio::test]
async fn same_root_other_mapping_and_cancelled_lease_send_no_request() -> TestResult {
    let link = Direct::new().await?;
    let mut other = link.task(ContentBinding {
        mapping_id: [9; 16],
        ..link.binding
    })?;
    let wrong = other.begin_range(0, 1)?;
    assert!(matches!(
        timeout(LIMIT, fetch_range(&link.downloader, wrong)).await?,
        Err(StreamError::Xfer(XferError::BindingMismatch))
    ));
    link.discard(other)?;

    let mut task = link.task(link.binding)?;
    let cancelled = task.begin_range(1, 1)?;
    task.cancel(&cancelled)?;
    assert!(matches!(
        timeout(LIMIT, fetch_range(&link.downloader, cancelled)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));
    let revoked = task.begin_range(1, 1)?;
    task.revoke_mapping(link.binding.mapping_id);
    assert!(matches!(
        timeout(LIMIT, fetch_range(&link.downloader, revoked)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));
    link.discard(task)?;

    let mut task = link.task(link.binding)?;
    let abandoned = task.begin_range(1, 1)?;
    link.discard(task)?;
    assert!(matches!(
        timeout(LIMIT, fetch_range(&link.downloader, abandoned)).await?,
        Err(StreamError::Xfer(XferError::StaleRange))
    ));

    // QUIC accepts streams in ID order. The first request must be the distinct live one.
    let mut task = link.task(link.binding)?;
    let live = link.fetch(task.begin_range(2, 1)?).await?;
    live.commit(&mut task)?;
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    Ok(())
}

#[tokio::test]
async fn origin_invalidation_interrupts_a_range_waiting_for_a_reply() -> TestResult {
    let link = Direct::new().await?;
    let mut task = link.task(link.binding)?;
    let lease = task.begin_range(0, 1)?;
    let request = lease.request().encode();
    let mut pending = std::pin::pin!(fetch_range(&link.downloader, lease));
    // Hold the response half open. Only invalidating the snapshot may wake the fetch.
    let _stream = tokio::select! {
        incoming = timeout(LIMIT, async {
            let mut stream = link.uploader.accept_bi().await?;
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
    let lease = task.begin_range(0, 3)?;
    let (pending, _) = timeout(LIMIT, async {
        tokio::try_join!(
            fetch_range(&other, lease),
            serve_range(&sender, Arc::clone(&link.seed), link.binding)
        )
    })
    .await??;
    assert_eq!(
        other.ticket()?.signature,
        link.downloader.ticket()?.signature
    );
    drop(other);
    assert!(matches!(
        pending.commit(&mut task),
        Err(StreamError::Native(NativeError::Path(
            PathError::StaleConnection
        )))
    ));
    link.assert_untouched()?;
    link.fetch(task.begin_range(0, 3)?)
        .await?
        .commit(&mut task)?;
    task.publish()?;
    assert_eq!(fs::read(link.scratch.0.join("published"))?, link.data);
    Ok(())
}

#[tokio::test]
async fn revocation_after_receipt_prevents_commit_and_publication() -> TestResult {
    let link = Direct::new().await?;
    let mut task = link.task(link.binding)?;
    let pending = link.fetch(task.begin_range(0, 3)?).await?;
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

#[tokio::test]
async fn in_place_seed_change_resets_range_without_peer_penalty() -> TestResult {
    let link = Direct::new().await?;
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
            serve_range(&link.uploader, Arc::clone(&link.seed), link.binding),
            fetch_range(&link.downloader, lease)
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
