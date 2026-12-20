use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use fluxlink_path::rpk::Identity;
use fluxlink_proto::wire::MAX_RELAY_INNER_PAYLOAD;
use fluxlink_relay::{AuditSink, RelayAuditOutcome, RelayAuditRecord};
use fluxlink_rv::RelayServer;
use fluxlink_rv::config::{CliAction, RvConfig, parse_args, usage_text};
use fluxlink_sock::{bind_udp_socket, probe_udp_offload_caps};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

type Outcome<T = ()> = Result<T, Box<dyn std::error::Error>>;
const AUDIT_DRAIN_LIMIT: Duration = Duration::from_secs(2);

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
                "configuration OK: udp={} udp_alt={} ws={:?} static_endpoints={} mode={}",
                cfg.udp_listen,
                cfg.udp_alt_listen,
                cfg.ws_listen,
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

fn write_audit(
    output: impl Write,
    mut events: mpsc::Receiver<Event>,
    summary: oneshot::Receiver<String>,
) -> io::Result<()> {
    let mut output = io::LineWriter::new(output);
    writeln!(output, "relay listening; awaiting authenticated activation")?;
    while let Some(event) = events.blocking_recv() {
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
    }
    let message = summary.blocking_recv().map_err(io::Error::other)?;
    writeln!(output, "{message}")?;
    output.flush()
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
    let (failed, failure) = watch::channel(false);
    // Accommodate a mass eviction of every default-capacity session, even when
    // the preceding attach burst is still draining. Explicitly cap larger deployments.
    let capacity = cfg.max_sessions.saturating_mul(2).clamp(1024, 65_536);
    let (events, queue) = mpsc::channel(capacity);
    let sink = Audit { events, failed };
    let server = RelayServer::new(cfg, socket, &identity, Box::new(sink))?;
    #[cfg(unix)]
    let shutdown = shutdown_signal()?;
    #[cfg(not(unix))]
    let shutdown = tokio::signal::ctrl_c();
    Ok(run_relay(
        server,
        queue,
        failure,
        io::stderr(),
        shutdown,
        AUDIT_DRAIN_LIMIT,
    )
    .await?)
}

async fn run_relay(
    server: RelayServer,
    queue: mpsc::Receiver<Event>,
    mut failure: watch::Receiver<bool>,
    output: impl Write + Send + 'static,
    shutdown: impl Future<Output = io::Result<()>>,
    drain_limit: Duration,
) -> io::Result<ExitCode> {
    let stats = server.stats();
    let (report, summary) = oneshot::channel();
    let (done, mut finished) = oneshot::channel();
    // Tokio waits for spawn_blocking at runtime shutdown. A dedicated OS thread can
    // be left behind on process exit if the log consumer never drains its pipe.
    std::thread::Builder::new()
        .name("rv-audit".into())
        .spawn(move || {
            let _closed = done.send(write_audit(output, queue, summary));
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
        Audit, AuditSink, Duration, Event, ExitCode, Identity, Read, RelayAuditOutcome,
        RelayAuditRecord, RelayServer, RvConfig, io, mpsc, read_identity, run_relay, timeout,
        watch,
    };
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::ticket::{AuditTraceId, TicketId};

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn listener() -> Test<(RelayServer, mpsc::Receiver<Event>, watch::Receiver<bool>)> {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let config = RvConfig {
            controller: Some(Identity::from_seed([2; 32])?.peer_id()),
            udp_listen: socket.local_addr()?,
            ws_listen: None,
            ..RvConfig::default()
        };
        let (events, queue) = mpsc::channel(1);
        let (failed, failure) = watch::channel(false);
        let sink = Audit { events, failed };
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
        Ok((server, queue, failure))
    }

    #[tokio::test]
    async fn shutdown_flushes_audit_before_summary_and_detects_closed_output() -> Test {
        let (server, queue, failure) = listener()?;
        let (mut reader, writer) = io::pipe()?;
        let limit = Duration::from_secs(2);
        let code = run_relay(server, queue, failure, writer, async { Ok(()) }, limit).await?;
        assert_eq!(code, ExitCode::SUCCESS);
        let mut log = String::new();
        reader.read_to_string(&mut log)?;
        let (before, after) = log.split_once("shutdown forwarded=").ok_or("no summary")?;
        assert!(before.contains(
            "trace=01010101010101010101010101010101 ticket=02020202020202020202020202020202 app=3 bytes=42 duration_ms=500 outcome=Expired reason=ticket_expired"
        ));
        assert_eq!(after.trim(), "0 dropped=0 refused=0");

        let (server, queue, failure) = listener()?;
        let (reader, writer) = io::pipe()?;
        drop(reader);
        let service = run_relay(
            server,
            queue,
            failure,
            writer,
            std::future::pending(),
            limit,
        );
        assert_eq!(timeout(limit, service).await??, ExitCode::FAILURE);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_log_consumer_cannot_hold_shutdown_open() -> Test {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let (server, queue, failure) = listener()?;
        let (mut writer, reader) = UnixStream::pair()?;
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
        let service = run_relay(
            server,
            queue,
            failure,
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
    fn final_audit_overflow_remains_visible_after_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        let (events, mut queue) = mpsc::channel(1);
        let (failed, failure) = watch::channel(false);
        let sink = Audit { events, failed };
        let mut record = RelayAuditRecord {
            audit_trace_id: AuditTraceId([1; 16]),
            ticket_id: TicketId([2; 16]),
            app_id: 1,
            bytes_forwarded: 0,
            duration_ms: 0,
            outcome: RelayAuditOutcome::Attached,
            reason: None,
        };
        sink.record(&record);
        assert!(!*failure.borrow());
        record.outcome = RelayAuditOutcome::ForwardedClosed;
        record.bytes_forwarded = 1024;
        sink.record(&record);
        drop(sink);
        assert_eq!(queue.try_recv()?.outcome, RelayAuditOutcome::Attached);
        assert!(*failure.borrow());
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
