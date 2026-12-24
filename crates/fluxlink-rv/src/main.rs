use std::collections::HashSet;
use std::io::{self, IsTerminal, Read, Write};
use std::net::TcpListener;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluxlink_path::rpk::Identity;
use fluxlink_proto::wire::MAX_RELAY_INNER_PAYLOAD;
use fluxlink_relay::{AuditSink, RelayAuditOutcome, RelayAuditRecord};
use fluxlink_rv::RelayServer;
use fluxlink_rv::config::{CliAction, RvConfig, parse_args, usage_text};
use fluxlink_sock::{bind_udp_socket, probe_udp_offload_caps};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::timeout;

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;
const AUDIT_DRAIN_LIMIT: Duration = Duration::from_secs(2);
// Any peer can cause a refusal. These records get their own queue share and a log rate
// limit; the excess is counted, so that it never displaces an admitted session's record.
const REFUSAL_BACKLOG: usize = 64;
const REFUSALS_PER_SECOND: u32 = 16;
const SUPPRESSED_REPORT_DELAY: Duration = Duration::from_secs(1);

#[tokio::main]
async fn main() -> ExitCode {
    let action = match parse_args(std::env::args_os().skip(1)) {
        Ok(action) => action,
        Err(err) => {
            let _reported = writeln!(io::stderr(), "error: {err}\n\n{}", usage_text());
            return ExitCode::from(2);
        }
    };
    match run(action).await {
        Ok(code) => code,
        Err(err) => {
            let _reported = writeln!(io::stderr(), "fluxlink-rv error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(action: CliAction) -> Outcome<ExitCode> {
    match action {
        CliAction::PrintHelp => write!(io::stdout(), "{}", usage_text())?,
        CliAction::PrintVersion => {
            writeln!(io::stdout(), "fluxlink-rv {}", env!("CARGO_PKG_VERSION"))?;
        }
        CliAction::CheckConfig(cfg) => {
            writeln!(
                io::stdout(),
                "configuration OK: udp={} udp_alt={} nat_probe={:?} ws={:?} ws_tls={} static_endpoints={} mode={}",
                cfg.udp_listen,
                cfg.udp_alt_listen,
                cfg.nat_probe,
                cfg.ws_listen,
                cfg.ws_tls.is_some(),
                cfg.static_endpoints.len(),
                if cfg.controller.is_some() {
                    "relay"
                } else {
                    "diagnostics"
                }
            )?;
        }
        CliAction::Run(cfg) if cfg.controller.is_some() => return serve(cfg).await,
        CliAction::Run(cfg) => diagnose(&cfg).await?,
    }
    Ok(ExitCode::SUCCESS)
}

async fn diagnose(cfg: &RvConfig) -> Outcome {
    let primary = bind_udp_socket(cfg.udp_listen, None)?;
    let alt = bind_udp_socket(cfg.udp_alt_listen, None)?;
    let caps = probe_udp_offload_caps(&primary)?;
    writeln!(
        io::stderr(),
        "diagnostic mode: udp={} udp_alt={} gso_segments={} gro_segments={} relay_mtu={MAX_RELAY_INNER_PAYLOAD}; no forwarding",
        primary.local_addr()?,
        alt.local_addr()?,
        caps.max_gso_segments,
        caps.gro_segments
    )?;
    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn read_identity(mut input: impl Read) -> Result<Identity, Box<dyn std::error::Error>> {
    let mut seed = [0; 32];
    input.read_exact(&mut seed)?;
    if seed == [0; 32] || input.read(&mut [0])? != 0 {
        return Err("expected exactly 32 nonzero-seed bytes followed by EOF".into());
    }
    let identity = Identity::from_seed(seed);
    seed.fill(0);
    Ok(identity?)
}

// Keep blocking writes off the endpoint task and out of the session table's lock.
// A full or failed audit channel stops this service, rather than silently losing events.
struct Audit {
    events: mpsc::Sender<Event>,
    failed: watch::Sender<bool>,
    suppressed: Arc<Suppressed>,
    ledger: Mutex<Ledger>,
}

/// Refusals not written to the log since the last report.
#[derive(Default)]
struct Suppressed {
    count: AtomicU64,
    // Wakes the writer when the count leaves zero.
    raised: Notify,
}

impl Suppressed {
    fn add(&self) {
        if self.count.fetch_add(1, Ordering::Relaxed) == 0 {
            self.raised.notify_one();
        }
    }

    fn report(&self, output: &mut impl Write) -> io::Result<()> {
        match self.count.swap(0, Ordering::Relaxed) {
            0 => Ok(()),
            count => writeln!(output, "audit refusals_suppressed={count}"),
        }
    }
}

/// The writer's end of an [`Audit`].
struct Feed {
    events: mpsc::Receiver<Event>,
    failure: watch::Receiver<bool>,
    suppressed: Arc<Suppressed>,
}

#[derive(Default)]
struct Ledger {
    // Bounded by the session table: each entry leaves with its session's final record.
    attached: HashSet<[u8; 16]>,
    window: Option<Instant>,
    refusals: u32,
}

impl Ledger {
    /// Track the session lifecycle and report whether this record refuses a candidate.
    fn is_refusal(&mut self, ticket: [u8; 16], outcome: RelayAuditOutcome) -> bool {
        match outcome {
            RelayAuditOutcome::Attached => {
                self.attached.insert(ticket);
                false
            }
            RelayAuditOutcome::RejectedAuth => true,
            // Shared with eviction, but only an evicted session has attached before.
            RelayAuditOutcome::RejectedRevoked => !self.attached.remove(&ticket),
            _ => {
                self.attached.remove(&ticket);
                false
            }
        }
    }

    fn within_rate(&mut self, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.window = Some(now);
            self.refusals = 0;
        }
        self.refusals = self.refusals.saturating_add(1);
        self.refusals <= REFUSALS_PER_SECOND
    }
}

impl Audit {
    /// `capacity` is reserved for session records; refusals only use the extra backlog.
    fn new(capacity: usize) -> (Self, Feed) {
        let (events, queue) = mpsc::channel(capacity.saturating_add(REFUSAL_BACKLOG));
        let (failed, failure) = watch::channel(false);
        let suppressed = Arc::new(Suppressed::default());
        let feed = Feed {
            events: queue,
            failure,
            suppressed: Arc::clone(&suppressed),
        };
        let sink = Self {
            events,
            failed,
            suppressed,
            ledger: Mutex::default(),
        };
        (sink, feed)
    }

    fn queued(&self) -> usize {
        self.events
            .max_capacity()
            .saturating_sub(self.events.capacity())
    }
}

struct Event {
    trace: [u8; 16],
    ticket: [u8; 16],
    app: u32,
    bytes: u64,
    duration: u64,
    outcome: RelayAuditOutcome,
    reason: Option<&'static str>,
}

impl AuditSink for Audit {
    fn record(&self, entry: &RelayAuditRecord) {
        let Ok(mut ledger) = self.ledger.lock() else {
            self.failed.send_replace(true);
            return;
        };
        if ledger.is_refusal(entry.ticket_id.0, entry.outcome)
            && (self.queued() >= REFUSAL_BACKLOG || !ledger.within_rate(Instant::now()))
        {
            self.suppressed.add();
            return;
        }
        let event = Event {
            trace: entry.audit_trace_id.0,
            ticket: entry.ticket_id.0,
            app: entry.app_id,
            bytes: entry.bytes_forwarded,
            duration: entry.duration_ms,
            outcome: entry.outcome,
            reason: entry.reason,
        };
        if self.events.try_send(event).is_err() {
            self.failed.send_replace(true);
        }
    }
}

/// Runs on its own thread, outside any runtime.
fn write_audit(
    output: impl Write,
    events: mpsc::Receiver<Event>,
    suppressed: &Suppressed,
    summary: oneshot::Receiver<String>,
) -> io::Result<()> {
    let mut output = io::LineWriter::new(output);
    writeln!(output, "relay listening; awaiting authenticated activation")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(write_events(&mut output, events, suppressed))?;
    suppressed.report(&mut output)?;
    let message = summary.blocking_recv().map_err(io::Error::other)?;
    writeln!(output, "{message}")?;
    output.flush()
}

/// Writes until the queue closes. Sleeps without a timer while nothing is suppressed.
async fn write_events(
    output: &mut impl Write,
    mut events: mpsc::Receiver<Event>,
    suppressed: &Suppressed,
) -> io::Result<()> {
    let mut due = None;
    loop {
        let event = tokio::select! {
            biased;
            event = events.recv() => match event {
                Some(event) => event,
                None => return Ok(()),
            },
            () = async {
                match due {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                due = None;
                suppressed.report(output)?;
                continue;
            }
            () = suppressed.raised.notified(), if due.is_none() => {
                due = tokio::time::Instant::now().checked_add(SUPPRESSED_REPORT_DELAY);
                continue;
            }
        };
        writeln!(
            output,
            "audit trace={:032x} ticket={:032x} app={} bytes={} duration_ms={} outcome={:?} reason={}",
            u128::from_be_bytes(event.trace),
            u128::from_be_bytes(event.ticket),
            event.app,
            event.bytes,
            event.duration,
            event.outcome,
            event.reason.unwrap_or("-")
        )?;
        due = None;
        suppressed.report(output)?;
    }
}

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = io::Result<()>>> {
    use tokio::signal::unix::{SignalKind, signal};

    // Install both handlers before announcing readiness to the service manager.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            signal = interrupt.recv() => signal,
            signal = terminate.recv() => signal,
        }
        .ok_or_else(|| io::Error::other("shutdown signal stream closed"))
    })
}

async fn serve(cfg: RvConfig) -> Outcome<ExitCode> {
    if io::stdin().is_terminal() {
        return Err("provide the identity seed through a private pipe".into());
    }
    let identity = read_identity(io::stdin().lock())?;
    let socket = bind_udp_socket(cfg.udp_listen, None)?;
    // Accommodate a mass eviction of every default-capacity session, even when
    // the preceding attach burst is still draining. Explicitly cap larger deployments.
    let capacity = cfg.max_sessions.saturating_mul(2).clamp(1024, 65_536);
    let (sink, feed) = Audit::new(capacity);
    let nat_probe = cfg.nat_probe;
    let ws_listen = cfg.ws_listen;
    let ws_tls = cfg.ws_tls.clone();
    let mut server = RelayServer::new(cfg, socket, &identity, Box::new(sink))?;
    if let Some(listen) = nat_probe {
        let port = bind_udp_socket(listen.alternate_port, None)?;
        let ip = listen
            .alternate_ip
            .map(|addr| bind_udp_socket(addr, None))
            .transpose()?;
        server = server.with_nat_probe(&identity, port, ip)?;
    }
    if let Some(addr) = ws_listen {
        server = server.with_ws_relay(TcpListener::bind(addr)?, ws_tls.as_ref())?;
    }
    #[cfg(unix)]
    let shutdown = shutdown_signal()?;
    #[cfg(not(unix))]
    let shutdown = tokio::signal::ctrl_c();
    Ok(run_relay(server, feed, io::stderr(), shutdown, AUDIT_DRAIN_LIMIT).await?)
}

async fn run_relay(
    server: RelayServer,
    feed: Feed,
    output: impl Write + Send + 'static,
    shutdown: impl Future<Output = io::Result<()>>,
    drain_limit: Duration,
) -> io::Result<ExitCode> {
    let Feed {
        events,
        mut failure,
        suppressed,
    } = feed;
    let stats = server.stats();
    let (report, summary) = oneshot::channel();
    let (done, mut finished) = oneshot::channel();
    // Tokio waits for spawn_blocking at runtime shutdown. A dedicated OS thread can
    // be left behind on process exit if the log consumer never drains its pipe.
    std::thread::Builder::new()
        .name("rv-audit".into())
        .spawn(move || {
            let _closed = done.send(write_audit(output, events, &suppressed, summary));
        })?;
    // From this point only the writer may touch stderr, including error reports.
    let mut reason = Ok(());
    let mut writer_stopped = false;
    let result = server
        .run(async {
            tokio::select! {
                signal = shutdown => reason = signal,
                _ = failure.changed() => {},
                _ = &mut finished => writer_stopped = true,
            }
        })
        .await;
    if writer_stopped {
        return Ok(ExitCode::FAILURE);
    }
    // Dropping the server closes the event queue. Include any failures from the
    // final eviction burst, and drain all queued audit records before the summary.
    let outcome = if *failure.borrow() {
        Err(io::Error::other("audit pipeline unavailable"))
    } else {
        result.map_err(io::Error::other).and(reason)
    };
    let (code, message) = match outcome {
        Ok(()) => (
            ExitCode::SUCCESS,
            format!(
                "shutdown forwarded={} dropped={} refused={}",
                stats.forwarded_packets(),
                stats.dropped_packets(),
                stats.refused_connections()
            ),
        ),
        Err(error) => (ExitCode::FAILURE, format!("fluxlink-rv error: {error}")),
    };
    if report.send(message).is_err()
        || !matches!(timeout(drain_limit, finished).await, Ok(Ok(Ok(()))))
    {
        return Ok(ExitCode::FAILURE);
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, Audit, AuditSink, Duration, ExitCode, Feed, Identity, Ordering, REFUSAL_BACKLOG,
        REFUSALS_PER_SECOND, Read, RelayAuditOutcome, RelayAuditRecord, RelayServer, RvConfig, io,
        read_identity, run_relay, timeout,
    };
    use ed25519_dalek::SigningKey;
    use fluxlink_path::native::{NativeError, NativeSession, SessionGuards};
    use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join};
    use fluxlink_path::{
        AuthDecision, PeerConnConfig, PolicyDecision, PolicyGuard, SessionAuthorizer,
    };
    use fluxlink_proto::AppErrorCode;
    use fluxlink_proto::control::{
        ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
    };
    use fluxlink_proto::registry::AppScope;
    use fluxlink_proto::ticket::{
        AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
        TicketPayload,
    };
    use fluxlink_rv::{Activation, Controller, KeyRegistration};
    use fluxlink_sock::DefaultNetworkPolicy;
    use std::net::SocketAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn listener() -> Test<(RelayServer, SocketAddr, Feed)> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        let config = RvConfig {
            controller: Some(Identity::from_seed([2; 32])?.peer_id()),
            udp_listen: addr,
            ws_listen: None,
            ..RvConfig::default()
        };
        let (sink, feed) = Audit::new(1);
        sink.record(&RelayAuditRecord {
            audit_trace_id: AuditTraceId([1; 16]),
            ticket_id: TicketId([2; 16]),
            app_id: 3,
            bytes_forwarded: 42,
            duration_ms: 500,
            outcome: RelayAuditOutcome::Expired,
            reason: Some("ticket_expired"),
        });
        let server = RelayServer::new(
            config,
            socket,
            &Identity::from_seed([1; 32])?,
            Box::new(sink),
        )?;
        Ok((server, addr, feed))
    }

    #[tokio::test]
    async fn shutdown_flushes_audit_before_summary_and_detects_closed_output() -> Test {
        let (server, _, feed) = listener()?;
        let (mut reader, writer) = io::pipe()?;
        let limit = Duration::from_secs(2);
        let code = run_relay(server, feed, writer, async { Ok(()) }, limit).await?;
        assert_eq!(code, ExitCode::SUCCESS);
        let mut log = String::new();
        reader.read_to_string(&mut log)?;
        let (before, after) = log.split_once("shutdown forwarded=").ok_or("no summary")?;
        assert!(before.contains(
            "trace=01010101010101010101010101010101 ticket=02020202020202020202020202020202 app=3 bytes=42 duration_ms=500 outcome=Expired reason=ticket_expired"
        ));
        assert_eq!(after.trim(), "0 dropped=0 refused=0");

        let (server, _, feed) = listener()?;
        let (reader, writer) = io::pipe()?;
        drop(reader);
        let service = run_relay(server, feed, writer, std::future::pending(), limit);
        assert_eq!(timeout(limit, service).await??, ExitCode::FAILURE);
        Ok(())
    }

    #[cfg(unix)]
    fn stalled_log() -> Test<(
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    )> {
        use std::io::Write;

        let (mut writer, reader) = std::os::unix::net::UnixStream::pair()?;
        writer.set_nonblocking(true)?;
        loop {
            match writer.write(&[0; 8192]) {
                Ok(0) => return Err("no progress filling audit socket".into()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        writer.set_nonblocking(false)?;
        Ok((writer, reader))
    }

    struct Open;

    impl SessionAuthorizer for Open {
        fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
            AuthDecision::Allow
        }
    }

    impl PolicyGuard for Open {
        fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
            PolicyDecision::Allow
        }
        fn check_content(&self, _: &ContentId) -> PolicyDecision {
            PolicyDecision::Allow
        }
    }

    fn unix_now() -> Test<i64> {
        Ok(i64::try_from(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?)
    }

    fn activation() -> Test<Activation> {
        let issued_at = unix_now()?;
        let governance = SigningKey::from_bytes(&[8; 32]);
        Ok(Activation {
            target: RelayTarget::Rv { rv_id: "rv".into() },
            min_sequence: 1,
            min_epoch: 1,
            ticket_key: KeyRegistration {
                id: "issuer".into(),
                key: SigningKey::from_bytes(&[7; 32]).verifying_key(),
            },
            policy_key: KeyRegistration {
                id: "policy".into(),
                key: governance.verifying_key(),
            },
            snapshot: PolicyEnvelope::sign(
                PolicyRevision {
                    sequence: 1,
                    base_sequence: None,
                    min_policy_epoch: 1,
                    issued_at,
                    expires_at: issued_at.saturating_add(60),
                },
                Vec::new(),
                "policy".into(),
                &governance,
            ),
        })
    }

    const ALICE: u8 = 3;
    const BOB: u8 = 4;

    /// A relay ticket between ALICE and BOB that names the registered issuer.
    fn ticket(id: u8, instance: [u8; 16], signer: u8) -> Test<SignedTicket> {
        let issued_at = unix_now()?;
        Ok(SignedTicket::sign(
            "issuer".into(),
            TicketPayload {
                version: PROTOCOL_VERSION,
                ticket_id: TicketId([id; 16]),
                audit_trace_id: AuditTraceId([6; 16]),
                app_id: 1,
                policy_epoch: 1,
                flags: TicketFlags::ALLOW_RELAY_DATA,
                initiator_pk: Identity::from_seed([ALICE; 32])?.peer_id(),
                responder_pk: Identity::from_seed([BOB; 32])?.peer_id(),
                relay_target: RelayTarget::Rv { rv_id: "rv".into() },
                relay_instance: instance,
                binding: None,
                relay_quota_bytes: 1_000_000,
                punch_budget: 0,
                issued_at,
                expires_at: issued_at.saturating_add(60),
                app_scope: AppScope::DEVICE_LINK,
                app_claims: Vec::new(),
            },
            &SigningKey::from_bytes(&[signer; 32]),
        ))
    }

    async fn relay_join(
        addr: SocketAddr,
        local: u8,
        ticket: &SignedTicket,
    ) -> Result<NativeSession, NativeError> {
        let remote = if local == ALICE { BOB } else { ALICE };
        join(
            std::net::UdpSocket::bind("127.0.0.1:0")?,
            RelayEndpoint {
                role: RelayRole::Rv { rv_id: "rv" },
                instance: ticket.payload.relay_instance,
                public_key: Identity::from_seed([1; 32])?.peer_id(),
                address: addr,
            },
            Identity::from_seed([local; 32])?,
            SessionGuards {
                network: Arc::new(DefaultNetworkPolicy),
                authorizer: Arc::new(Open),
                policy: Arc::new(Open),
                min_policy_epoch: 1,
                events: None,
            },
            PeerConnConfig::default(),
            Identity::from_seed([remote; 32])?.peer_id(),
            SignedTicket::decode(&ticket.encode())?,
        )
        .await
    }

    async fn controller(addr: SocketAddr) -> Test<Controller> {
        Ok(Controller::connect(
            std::net::UdpSocket::bind("127.0.0.1:0")?,
            &Identity::from_seed([2; 32])?,
            addr,
            Identity::from_seed([1; 32])?.peer_id(),
        )
        .await?)
    }

    /// The code with which the relay closed a refused control connection.
    fn refusal(result: Result<NativeSession, NativeError>) -> Test<AppErrorCode> {
        let error = result.err().ok_or("relay admitted the peer")?;
        let (NativeError::Connection(noq::ConnectionError::ApplicationClosed(close))
        | NativeError::Read(noq::ReadError::ConnectionLost(
            noq::ConnectionError::ApplicationClosed(close),
        ))
        | NativeError::Write(noq::WriteError::ConnectionLost(
            noq::ConnectionError::ApplicationClosed(close),
        ))) = &error
        else {
            return Err(error.into());
        };
        let code = u32::try_from(close.error_code.into_inner())?;
        Ok(AppErrorCode::from_u32(code).ok_or("unknown close code")?)
    }

    async fn wait_counts(admin: &Controller, active: u64, pending: u64) -> Test {
        loop {
            let status = admin.status().await?;
            if (status.active_sessions, status.pending_peers) == (active, pending) {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn both_peers_learn_why_the_relay_refused_their_pair() -> Test {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let addr = socket.local_addr()?;
        let config = RvConfig {
            controller: Some(Identity::from_seed([2; 32])?.peer_id()),
            udp_listen: addr,
            ws_listen: None,
            max_sessions: 1,
            max_replay_entries: 1,
            ..RvConfig::default()
        };
        let (sink, _feed) = Audit::new(16);
        let identity = Identity::from_seed([1; 32])?;
        let server = RelayServer::new(config, socket, &identity, Box::new(sink))?;
        let exercise = async {
            let admin = controller(addr).await?;
            let instance = admin.activate(&activation()?).await?.instance;
            let late = ticket(1, instance, 7)?;
            let other = ticket(2, instance, 7)?;
            let waiting = async { refusal(relay_join(addr, ALICE, &late).await) };
            let filled = async {
                wait_counts(&admin, 0, 1).await?;
                // Another pair takes the only session while ALICE waits for BOB.
                let pair = tokio::try_join!(
                    relay_join(addr, ALICE, &other),
                    relay_join(addr, BOB, &other)
                )?;
                let code = refusal(relay_join(addr, BOB, &late).await)?;
                // The same ticket can return once its live session has ended.
                let in_use = refusal(relay_join(addr, ALICE, &other).await)?;
                assert_eq!(in_use, AppErrorCode::Unavailable);
                drop(pair);
                Test::Ok(code)
            };
            let codes = tokio::try_join!(waiting, filled)?;
            assert_eq!(
                codes,
                (AppErrorCode::Unavailable, AppErrorCode::Unavailable)
            );

            // A withdrawn permission is not a capacity problem for either peer. The replay
            // ledger only has room for the ticket that it already holds.
            wait_counts(&admin, 0, 0).await?;
            let waiting = async { refusal(relay_join(addr, ALICE, &other).await) };
            let withdrawn = async {
                wait_counts(&admin, 0, 1).await?;
                let issued_at = unix_now()?;
                let envelope = PolicyEnvelope::sign(
                    PolicyRevision {
                        sequence: 2,
                        base_sequence: Some(1),
                        min_policy_epoch: 1,
                        issued_at,
                        expires_at: issued_at.saturating_add(60),
                    },
                    vec![RevocationEntry {
                        target: PolicyTarget::AppId(1),
                        action: PolicyAction::Revoke,
                        reason: "withdrawn".into(),
                    }],
                    "policy".into(),
                    &SigningKey::from_bytes(&[8; 32]),
                );
                admin.apply(instance, &envelope).await?;
                refusal(relay_join(addr, BOB, &other).await)
            };
            let codes = tokio::try_join!(waiting, withdrawn)?;
            assert_eq!(
                codes,
                (AppErrorCode::PolicyDenied, AppErrorCode::PolicyDenied)
            );
            Test::Ok(())
        };
        tokio::select! {
            result = server.run(std::future::pending()) => {
                result?;
                Err("relay stopped early".into())
            }
            result = Box::pin(timeout(Duration::from_secs(4), exercise)) => result?,
        }
    }

    /// Sends every completed line to a channel.
    struct Lines(Vec<u8>, std::sync::mpsc::Sender<String>);

    impl io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            for byte in buf {
                if *byte == b'\n' {
                    let line = String::from_utf8_lossy(&self.0).into_owned();
                    self.0.clear();
                    self.1.send(line).map_err(io::Error::other)?;
                } else {
                    self.0.push(*byte);
                }
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn suppressed_refusals_are_reported_without_another_event() -> Test {
        const BURST: u64 = 100;
        let (sink, feed) = Audit::new(1);
        let (lines, log) = std::sync::mpsc::channel();
        let (report, summary) = super::oneshot::channel();
        let writer = std::thread::spawn(move || {
            super::write_audit(
                Lines(Vec::new(), lines),
                feed.events,
                &feed.suppressed,
                summary,
            )
        });
        let next = |wait| log.recv_timeout(Duration::from_millis(wait));
        assert!(next(1000)?.starts_with("relay listening"));
        // The second burst usually falls into the rate window that the first has used
        // up, so that no refusal is written and only the timer can report the count.
        for round in 0..2 {
            let burst = super::Instant::now();
            for _ in 0..BURST {
                sink.record(&RelayAuditRecord {
                    audit_trace_id: AuditTraceId([1; 16]),
                    ticket_id: TicketId([2; 16]),
                    app_id: 1,
                    bytes_forwarded: 0,
                    duration_ms: 0,
                    outcome: RelayAuditOutcome::RejectedAuth,
                    reason: None,
                });
            }
            let (mut written, mut suppressed) = (0_u64, 0_u64);
            while written.saturating_add(suppressed) < BURST {
                let line = next(1500).map_err(|_| format!("round {round}: count withheld"))?;
                match line.strip_prefix("audit refusals_suppressed=") {
                    Some(count) => suppressed = suppressed.saturating_add(count.parse()?),
                    None => written = written.saturating_add(1),
                }
            }
            assert_eq!(written.saturating_add(suppressed), BURST);
            assert!(suppressed > 0);
            assert!(burst.elapsed() < Duration::from_millis(1500));
        }
        // Nothing is written while there is nothing to count.
        assert!(next(1100).is_err());
        drop(sink);
        report
            .send("summary".into())
            .map_err(|_| "writer stopped")?;
        assert_eq!(next(1000)?, "summary");
        writer.join().map_err(|_| "writer panicked")??;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn forged_tickets_cannot_stop_the_service_through_its_audit_queue() -> Test {
        let (server, addr, feed) = listener()?;
        let (writer, _reader) = stalled_log()?;
        let service = run_relay(
            server,
            feed,
            writer,
            std::future::pending(),
            Duration::from_millis(50),
        );
        let attack = async {
            let admin = controller(addr).await?;
            let instance = admin.activate(&activation()?).await?.instance;
            let forged = ticket(5, instance, 9)?;
            for _ in 0..80 {
                if relay_join(addr, ALICE, &forged).await.is_ok() {
                    return Err("forged ticket admitted".into());
                }
            }
            assert!(admin.status().await?.policy_current);
            Test::Ok(())
        };
        tokio::select! {
            code = service => Err(format!("service stopped by refused peers: {:?}", code?).into()),
            result = timeout(Duration::from_secs(20), attack) => result?,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_log_consumer_cannot_hold_shutdown_open() -> Test {
        let (server, _, feed) = listener()?;
        let (writer, reader) = stalled_log()?;
        let service = run_relay(
            server,
            feed,
            writer,
            async { Ok(()) },
            Duration::from_millis(50),
        );
        let code = timeout(Duration::from_secs(2), service).await??;
        drop(reader);
        assert_eq!(code, ExitCode::FAILURE);
        Ok(())
    }

    #[test]
    fn refusal_flood_is_counted_without_displacing_session_records() -> Test {
        use RelayAuditOutcome::{Attached, ForwardedClosed, RejectedAuth, RejectedRevoked};

        const FLOOD: usize = 1000;
        let (sink, mut feed) = Audit::new(4);
        let emit = |ticket, outcome| {
            sink.record(&RelayAuditRecord {
                audit_trace_id: AuditTraceId([1; 16]),
                ticket_id: TicketId([ticket; 16]),
                app_id: 1,
                bytes_forwarded: 0,
                duration_ms: 0,
                outcome,
                reason: None,
            });
        };
        emit(1, Attached);
        emit(2, Attached);
        for _ in 0..FLOOD / 2 {
            emit(3, RejectedAuth);
            emit(4, RejectedRevoked);
        }
        // Eviction shares its outcome with a refusal, but is a session record.
        emit(1, RejectedRevoked);
        emit(2, ForwardedClosed);
        assert!(!*feed.failure.borrow());
        let (mut sessions, mut refusals) = (Vec::new(), 0_usize);
        while let Ok(event) = feed.events.try_recv() {
            if event.ticket == [1; 16] || event.ticket == [2; 16] {
                sessions.push(event.outcome);
            } else {
                refusals = refusals.saturating_add(1);
            }
        }
        assert_eq!(
            sessions,
            [Attached, Attached, RejectedRevoked, ForwardedClosed]
        );
        assert!((1..=REFUSAL_BACKLOG).contains(&refusals));
        let counted = usize::try_from(feed.suppressed.count.load(Ordering::Relaxed))?;
        assert_eq!(refusals.saturating_add(counted), FLOOD);
        Ok(())
    }

    #[test]
    fn refusal_rate_recovers_in_the_next_window() {
        let mut ledger = super::Ledger::default();
        let start = super::Instant::now();
        let admitted = (0..100).filter(|_| ledger.within_rate(start)).count();
        assert_eq!(u32::try_from(admitted), Ok(REFUSALS_PER_SECOND));
        assert!(
            start
                .checked_add(Duration::from_secs(1))
                .is_some_and(|next| ledger.within_rate(next))
        );
    }

    #[test]
    fn final_audit_overflow_remains_visible_after_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        let (sink, mut feed) = Audit::new(0);
        let mut record = RelayAuditRecord {
            audit_trace_id: AuditTraceId([1; 16]),
            ticket_id: TicketId([2; 16]),
            app_id: 1,
            bytes_forwarded: 0,
            duration_ms: 0,
            outcome: RelayAuditOutcome::Attached,
            reason: None,
        };
        for _ in 0..REFUSAL_BACKLOG {
            sink.record(&record);
        }
        assert!(!*feed.failure.borrow());
        record.outcome = RelayAuditOutcome::ForwardedClosed;
        record.bytes_forwarded = 1024;
        sink.record(&record);
        drop(sink);
        assert_eq!(feed.events.try_recv()?.outcome, RelayAuditOutcome::Attached);
        assert!(*feed.failure.borrow());
        Ok(())
    }

    #[test]
    fn service_identity_rejects_wrong_size_and_blank_input()
    -> Result<(), Box<dyn std::error::Error>> {
        for bad in [[1; 31].as_slice(), [0; 32].as_slice(), [1; 33].as_slice()] {
            assert!(read_identity(bad).is_err());
        }
        let key = read_identity([9; 32].as_slice())?;
        assert_eq!(
            key.peer_id().0,
            SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()
        );
        Ok(())
    }
}
