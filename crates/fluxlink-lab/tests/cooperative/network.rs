use std::fs;
use std::io::{self, Read, Seek};
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::community::{CommunityGuard, CommunityWatch};
use fluxlink_path::native::{NativeEndpoint, NativeSession, SessionGuards};
use fluxlink_path::rendezvous::{RendezvousServer, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{ObservabilitySink, PeerConnConfig, SessionEvents};
use fluxlink_proto::admission::{SourceVisibility, Trust};
use fluxlink_proto::control::{
    ContentId, ContentStatus, ObservabilityEvent, ObservabilityEventKind, PolicyEnvelope,
    PolicyRevision, ResourceKey, StrongDigestAlgo, TransferReceipt,
};
use fluxlink_proto::governance::{
    Classification, Directory, FileClass, Grant, Participant, Review, Route, Rules,
};
use fluxlink_proto::ticket::{AuditTraceId, ContentBinding, PeerId, SignedTicket, TicketId};
use fluxlink_sock::DefaultNetworkPolicy;
use fluxlink_xfer::swarm::OriginBlock;
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, DownloadSnapshot, DownloadTask, RangeRequest, RootTrust,
};
use tokio::time::timeout;

use super::{LIMIT, TestResult};

pub(crate) const A: [u8; 32] = [13; 32];
pub(crate) const B: [u8; 32] = [17; 32];
const REVISION: [u8; 32] = [37; 32];
const ISSUER: &str = "lab-issuer";
const GOVERNANCE: &str = "lab-governance";

/// What the exchanges of both endpoints report, in order.
#[derive(Default)]
pub(crate) struct Audit {
    pub completed: Mutex<Vec<u64>>,
    pub receipts: Mutex<Vec<TransferReceipt>>,
    pub bad_proofs: Mutex<Vec<PeerId>>,
    pub changed: Mutex<Vec<ContentId>>,
}

impl ObservabilitySink for Audit {
    fn emit(&self, event: &ObservabilityEvent) {
        match event.kind {
            ObservabilityEventKind::TransferCompleted { verified_bytes } => {
                if let Ok(mut entries) = self.completed.lock() {
                    entries.push(verified_bytes);
                }
            }
            ObservabilityEventKind::VerificationFailed { peer_id } => {
                if let Ok(mut entries) = self.bad_proofs.lock() {
                    entries.push(peer_id);
                }
            }
            ObservabilityEventKind::LocalDataChanged { content_id } => {
                if let Ok(mut entries) = self.changed.lock() {
                    entries.push(content_id);
                }
            }
            _ => {}
        }
    }

    fn emit_receipt(&self, receipt: &TransferReceipt) {
        if let Ok(mut entries) = self.receipts.lock() {
            entries.push(receipt.clone());
        }
    }
}

pub(crate) struct Files(pub(crate) PathBuf);

impl Files {
    fn new(data: &[u8]) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("fluxlink-coop-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => {
                    let files = Self(path);
                    fs::write(files.0.join("origin"), data)?;
                    let (_, outboard) =
                        fluxlink_xfer::compute_outboard(data).map_err(io::Error::other)?;
                    fs::write(files.0.join("index"), outboard.data)?;
                    return Ok(files);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }

    pub(crate) fn task<'a>(
        &self,
        name: &str,
        guard: &'a CommunityWatch,
        binding: ContentBinding,
    ) -> TestResult<DownloadTask<'a>> {
        self.task_with(RootTrust::AuthenticatedRoot, name, guard, binding)
    }

    pub(crate) fn task_with<'a>(
        &self,
        trust: RootTrust<'a>,
        name: &str,
        guard: &'a CommunityWatch,
        binding: ContentBinding,
    ) -> TestResult<DownloadTask<'a>> {
        Ok(DownloadTask::create(
            DownloadSnapshot {
                epoch: 1,
                binding,
                origin_revision: REVISION,
            },
            trust,
            guard,
            self.0.join(format!("{name}.part")),
            self.0.join(name),
        )?)
    }

    pub(crate) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        fs::read(self.0.join(name))
    }

    pub(crate) fn published(&self, name: &str) -> io::Result<bool> {
        self.0.join(name).try_exists()
    }

    /// This fixture has exactly one immutable origin representation. Account for
    /// each actual read separately, including a short final group.
    pub(crate) async fn origin(
        &self,
        request: RangeRequest,
        service_time: Duration,
    ) -> io::Result<OriginBlock> {
        let span = request.byte_range().map_err(io::Error::other)?;
        if !service_time.is_zero() {
            tokio::time::sleep(service_time).await;
        }
        let size =
            usize::try_from(span.end.saturating_sub(span.start)).map_err(io::Error::other)?;
        let mut file = fs::File::open(self.0.join("origin"))?;
        file.seek(io::SeekFrom::Start(span.start))?;
        let mut data = vec![0; size];
        file.read_exact(&mut data)?;
        Ok(OriginBlock::new(REVISION, data))
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("cannot remove cooperative transfer fixtures: {error}");
        }
    }
}

fn now() -> TestResult<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

fn revision(sequence: u64) -> TestResult<PolicyRevision> {
    let time = now()?;
    Ok(PolicyRevision {
        sequence,
        base_sequence: None,
        min_policy_epoch: 1,
        issued_at: time,
        expires_at: time.saturating_add(60),
    })
}

fn guards(guard: &Arc<CommunityGuard>, audit: Option<&Arc<Audit>>) -> SessionGuards {
    let policy = Arc::clone(guard);
    let authorizer = Arc::clone(guard);
    SessionGuards {
        policy,
        authorizer,
        network: Arc::new(DefaultNetworkPolicy),
        min_policy_epoch: 1,
        events: audit.map(|audit| {
            let sink = Arc::clone(audit);
            Arc::new(SessionEvents::new(sink))
        }),
    }
}

fn socket() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

pub(crate) struct Host {
    pub session: NativeSession,
    pub watch: CommunityWatch,
    pub guard: Arc<CommunityGuard>,
    _endpoint: NativeEndpoint,
}

pub(crate) struct Network {
    pub a: Host,
    pub b: Host,
    pub binding: ContentBinding,
    pub files: Files,
    pub ticket: SignedTicket,
    pub audit: Arc<Audit>,
    directory: Mutex<Directory>,
    governance: SigningKey,
}

impl Network {
    pub(crate) async fn new() -> TestResult<Self> {
        Self::with_responder(B).await
    }

    pub(crate) async fn with_responder(seed: [u8; 32]) -> TestResult<Self> {
        Self::with_file(seed, 8).await
    }

    /// The file spans `groups` groups, the last one short.
    pub(crate) async fn with_file(seed: [u8; 32], groups: u64) -> TestResult<Self> {
        let full = CHUNK_GROUP_SIZE_BYTES.saturating_mul(groups.saturating_sub(1));
        let mut script = b"#!/bin/sh\n#".to_vec();
        script.resize(usize::try_from(full.saturating_add(97))?, b'a');
        let files = Files::new(&script)?;
        let classification = Classification::inspect(&script, Some("application/x-sh"))?;
        let id = classification.content_id();
        let mut directory = Directory::new(1, 1, 8);
        let enrollment = Review {
            mapping_id: [41; 16],
            classification,
            status: ContentStatus::Active,
            resource: &ResourceKey::StrongDigest {
                algo: StrongDigestAlgo::Blake3,
                digest: id.blake3_root_hash.to_vec(),
                total_bytes: id.total_bytes,
            },
            visibility: &[SourceVisibility::PublicAnonymous],
            trust: Trust::Verified,
            consent: true,
        }
        .validate()?;
        let binding = enrollment.binding();
        let governance = SigningKey::from_bytes(&[19; 32]);
        let issuer = SigningKey::from_bytes(&[23; 32]);
        let envelope = directory.publish(
            Rules::default(),
            revision(1)?,
            GOVERNANCE.into(),
            &governance,
            now()?,
        )?;
        let policy = || -> TestResult<Arc<CommunityGuard>> {
            let guard = CommunityGuard::new(
                1,
                ISSUER.into(),
                issuer.verifying_key(),
                GOVERNANCE.into(),
                governance.verifying_key(),
                1,
                1,
            );
            guard.apply(PolicyEnvelope::decode(&envelope)?)?;
            Ok(Arc::new(guard))
        };
        let identity_a = Identity::from_seed(A)?;
        let identity_b = Identity::from_seed(seed)?;
        let member = |peer: PeerId| Participant {
            app_id: 1,
            peer,
            enrollment,
            consent: true,
        };
        let grant = Grant {
            initiator: member(identity_a.peer_id()),
            responder: member(identity_b.peer_id()),
            ticket_id: TicketId([53; 16]),
            audit_trace_id: AuditTraceId([59; 16]),
            lifetime_secs: 120,
            punch_budget: 2,
            renewable: false,
            route: Route::Direct,
        };
        let ticket = directory.issue(grant, ISSUER.into(), &issuer, now()?)?;
        let ga = policy()?;
        let gb = policy()?;
        let audit = Arc::new(Audit::default());
        let ea = NativeEndpoint::from_udp(
            socket()?,
            identity_a,
            guards(&ga, Some(&audit)),
            PeerConnConfig::default(),
        )?;
        let eb = NativeEndpoint::from_udp(
            socket()?,
            identity_b,
            guards(&gb, Some(&audit)),
            PeerConnConfig::default(),
        )?;
        // The observer never sees content, so it needs no event sink.
        let (sa, sb) = Self::connect(&ea, &eb, ticket, guards(&policy()?, None)).await?;
        Ok(Self {
            a: Host {
                session: sa,
                watch: ga.watch(binding)?,
                guard: ga,
                _endpoint: ea,
            },
            b: Host {
                session: sb,
                watch: gb.watch(binding)?,
                guard: gb,
                _endpoint: eb,
            },
            ticket: SignedTicket::decode(&ticket.encode())?,
            audit,
            directory: Mutex::new(directory),
            binding,
            files,
            governance,
        })
    }

    async fn connect(
        ea: &NativeEndpoint,
        eb: &NativeEndpoint,
        ticket: &SignedTicket,
        observer_policy: SessionGuards,
    ) -> TestResult<(NativeSession, NativeSession)> {
        let observer = Identity::from_seed([61; 32])?;
        let server = RendezvousServer::bind(socket()?, &observer, observer_policy, 4, LIMIT)?;
        let address = server.local_addr()?;
        let public_key = observer.peer_id();
        let (for_a, for_b) = tokio::select! {
            pair = async { tokio::try_join!(rendezvous(ea, address, public_key, ticket, LIMIT), rendezvous(eb, address, public_key, ticket, LIMIT)) } => pair?,
            ended = server.serve() => { ended?; return Err("rendezvous stopped before pairing".into()); }
        };
        // The observer no longer exists. Neither the handshake nor any payload
        // can depend on a relay, and the observed sockets must be the data ports.
        assert_eq!(for_a.addr, eb.local_addr()?);
        assert_eq!(for_b.addr, ea.local_addr()?);
        let wire = ticket.encode();
        let ticket_a = SignedTicket::decode(&wire)?;
        let ticket_b = SignedTicket::decode(&wire)?;
        let (sa, sb) = Box::pin(timeout(LIMIT, async {
            tokio::try_join!(
                ea.punch(
                    ticket_a.payload.responder_pk,
                    ticket_a,
                    std::slice::from_ref(&for_a)
                ),
                eb.punch(
                    ticket_b.payload.initiator_pk,
                    ticket_b,
                    std::slice::from_ref(&for_b)
                )
            )
        }))
        .await??;
        Ok((sa, sb))
    }

    pub(crate) fn set_script_rule(&self, sequence: u64, block: bool) -> TestResult {
        let mut rules = Rules::default();
        if block {
            rules.denied_classes.insert(FileClass::Script);
        }
        let envelope = self.directory.lock().map_err(|_| "directory")?.publish(
            rules,
            revision(sequence)?,
            GOVERNANCE.into(),
            &self.governance,
            now()?,
        )?;
        self.a.guard.apply(PolicyEnvelope::decode(&envelope)?)?;
        self.b.guard.apply(PolicyEnvelope::decode(&envelope)?)?;
        Ok(())
    }
}
