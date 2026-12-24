//! Build with `cargo build -p fluxlink-lab --example fluxlink-netns-probe`.
//! The netns runner supplies the controller activation to both peers out of band.
mod trust;
mod tunnel;

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fluxlink_lab::PHASE0_MATRIX;
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession};
use fluxlink_path::relay_control::{HostedRelay, RelayEndpoint, RelayRole, join, join_hosted};
use fluxlink_path::rendezvous::{RendezvousError, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    ConnectionPath, Ipv4Route, LocalBinding, NatProbeObserver, NatTraversal, NatTraversalConfig,
    ObservabilitySink, PeerConnConfig, SessionEvents, SystemResolver, TraversalState,
    add_nat64_candidates, discover_nat64_prefixes,
};
use fluxlink_proto::control::{
    ObservabilityEvent, ObservabilityEventKind, TransferReceipt, TraversalOutcome,
};
use fluxlink_proto::nat::CandidateKind;
use fluxlink_sock::{TransportMode, bind_udp_socket};
use tokio::time::timeout;
use trust::{ADMIN, ALICE, BOB, RV, SERVER, guards, peer, ticket};

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;
const SIZE: usize = 64 * 1024;

const BLOCK: usize = 1024;

/// Eight attempts of the automatic search, and one coordinated search of the largest size.
const PUNCH_BUDGET: u16 = 8 + 4096;
/// For the coordinated search to come to a result.
const TRAVERSAL_LIMIT: Duration = Duration::from_secs(45);
const HTTPS: u16 = 443;

/// The result of the last coordinated search.
#[derive(Default)]
struct Searches(Mutex<Option<Searched>>);

#[derive(Clone, Copy)]
struct Searched {
    outcome: TraversalOutcome,
    chance_permille: Option<u16>,
    rounds: u8,
}

impl ObservabilitySink for Searches {
    fn emit(&self, event: &ObservabilityEvent) {
        if let ObservabilityEventKind::TraversalFinished {
            outcome,
            chance_permille,
            rounds,
            ..
        } = event.kind
            && let Ok(mut last) = self.0.lock()
        {
            *last = Some(Searched {
                outcome,
                chance_permille,
                rounds,
            });
        }
    }

    fn emit_receipt(&self, _: &TransferReceipt) {}
}

fn fill(block: &mut [u8; BLOCK], sequence: usize, seed: u8) {
    let header = sequence.to_le_bytes();
    for (offset, byte) in block.iter_mut().enumerate() {
        let [low, high, ..] = sequence
            .saturating_mul(BLOCK)
            .saturating_add(offset)
            .to_le_bytes();
        *byte = header
            .get(offset)
            .copied()
            .unwrap_or(low ^ high.rotate_left(3) ^ seed);
    }
}

// A lab-only rendezvous with the out-of-band observer. In particular, capture
// production firewall counters before the supplementary ICMP check sends.
async fn checkpoint(stage: &str) -> Result<()> {
    if std::env::var_os("FLUXLINK_LAB_GATE").as_deref() == Some(std::ffi::OsStr::new(stage)) {
        writeln!(io::stderr().lock(), "ready {stage}")?;
        // Keep the QUIC driver running: the server needs our stream credit
        // after the client's authenticated handshake completes.
        let authorized = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            Ok::<_, io::Error>(line == "continue\n")
        })
        .await??;
        if !authorized {
            return Err("observer disconnected".into());
        }
    }
    Ok(())
}

struct Peer {
    local: u8,
    remote: u8,
    bind: SocketAddr,
    rv: SocketAddr,
    instance: [u8; 16],
    issued_at: i64,
    relay_only: bool,
    /// The only way out of an enterprise network.
    proxy: Option<SocketAddr>,
}

#[derive(Default)]
struct Report {
    stage: &'static str,
    attempts: u8,
    rendezvous_ms: u128,
    punch_ms: u128,
    relay_ms: u128,
    traverse_ms: u128,
    candidate: Option<SocketAddr>,
    fallback: Option<NativeError>,
    /// Only the initiator reports searches.
    searched: Option<Searched>,
    denial: Option<&'static str>,
    completed: Option<Instant>,
}

impl Peer {
    async fn direct(&self, report: &mut Report) -> Result<Option<NativeSession>> {
        report.stage = "rendezvous";
        report.attempts = 1;
        let start = Instant::now();
        let grant = ticket(self.issued_at, None);
        let endpoint = NativeEndpoint::from_udp(
            bind_udp_socket(self.bind, None)?,
            Identity::from_seed([self.local; 32])?,
            guards(&grant),
            PeerConnConfig::default(),
        )?;
        let result = rendezvous(
            &endpoint,
            self.rv,
            peer(SERVER),
            &grant,
            Duration::from_secs(8),
        )
        .await;
        report.rendezvous_ms = start.elapsed().as_millis();
        let mut candidate = match result {
            Ok(candidate) => candidate,
            Err(error) => {
                // A timeout alone is not a refusal. Require an explicit ICMP response on
                // a connected UDP socket, or the authenticated RV policy close code.
                if error.is_policy_denied() {
                    report.denial = Some("RV policy denied");
                } else if matches!(error, RendezvousError::Timeout) {
                    checkpoint("refusal").await?;
                    if self.udp_refused().await? {
                        report.denial = Some("ICMP port unreachable");
                    }
                }
                return Err(error.into());
            }
        };
        // Only the IPv6-only peer reaches the RV over IPv6 and gets an IPv4 candidate.
        if self.rv.is_ipv6() && candidate.addr.is_ipv4() {
            let prefixes = discover_nat64_prefixes(&SystemResolver, Duration::from_secs(5)).await?;
            let mut candidates = vec![candidate];
            add_nat64_candidates(&mut candidates, &prefixes, Ipv4Route::Missing);
            candidate = candidates
                .pop()
                .filter(|candidate| candidate.kind == CandidateKind::Nat64Synthesized)
                .ok_or("no NAT64 candidate")?;
        }
        report.candidate = Some(candidate.addr);
        report.stage = "punch";
        checkpoint("punch").await?;
        let start = Instant::now();
        let attempt = endpoint.punch(peer(self.remote), grant, &[candidate]).await;
        report.punch_ms = start.elapsed().as_millis();
        match attempt {
            Ok(session) => Ok(Some(session)),
            Err(error @ (NativeError::PunchTimeout | NativeError::HandshakeTimeout)) => {
                report.fallback = Some(error);
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn udp_refused(&self) -> Result<bool> {
        let socket = tokio::net::UdpSocket::bind(SocketAddr::new(self.bind.ip(), 0)).await?;
        socket.connect(self.rv).await?;
        socket.send(&[0x0e]).await?;
        Ok(matches!(
            timeout(Duration::from_secs(1), socket.recv(&mut [0])).await,
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused
        ))
    }

    /// Joins through the proxy, on a host that forbids native UDP.
    async fn tunnel(&self, proxy: SocketAddr, report: &mut Report) -> Result<NativeSession> {
        report.stage = "tunnel";
        report.attempts = 1;
        let start = Instant::now();
        let grant = ticket(self.issued_at, Some((self.instance, 0)));
        let mut guards = guards(&grant);
        guards.network = Arc::new(tunnel::TcpOnly);
        let egress = tunnel::Egress {
            proxy,
            relay: SocketAddr::new(self.rv.ip(), HTTPS),
        };
        let result = join_hosted(
            &egress,
            HostedRelay {
                rv_id: RV,
                instance: self.instance,
                public_key: peer(SERVER),
            },
            Identity::from_seed([self.local; 32])?,
            guards,
            PeerConnConfig::default(),
            peer(self.remote),
            grant,
        )
        .await;
        report.relay_ms = start.elapsed().as_millis();
        Ok(result?)
    }

    async fn connect(&self, report: &mut Report) -> Result<NativeSession> {
        if let Some(proxy) = self.proxy {
            return self.tunnel(proxy, report).await;
        }
        if !self.relay_only
            && let Some(session) = self.direct(report).await?
        {
            return Ok(session);
        }
        report.stage = "join";
        let budget = if self.relay_only { 0 } else { PUNCH_BUDGET };
        let grant = ticket(self.issued_at, Some((self.instance, budget)));
        let searches = Arc::new(Searches::default());
        let sink = Arc::clone(&searches);
        let mut guards = guards(&grant);
        guards.events = Some(Arc::new(SessionEvents::new(sink)));
        let config = PeerConnConfig {
            traversal: self.traversal()?,
            ..PeerConnConfig::default()
        };
        let route = RelayEndpoint {
            address: self.rv,
            public_key: peer(SERVER),
            instance: self.instance,
            role: RelayRole::Rv { rv_id: RV },
        };
        report.attempts = report.attempts.saturating_add(1);
        let start = Instant::now();
        let result = join(
            bind_udp_socket(SocketAddr::new(self.bind.ip(), 0), None)?,
            route,
            Identity::from_seed([self.local; 32])?,
            guards,
            config,
            peer(self.remote),
            grant,
        )
        .await;
        report.relay_ms = start.elapsed().as_millis();
        let session = result?;
        if !self.relay_only {
            report.stage = "traverse";
            let start = Instant::now();
            timeout(TRAVERSAL_LIMIT, self.leave_relay(&session)).await??;
            report.traverse_ms = start.elapsed().as_millis();
            report.searched = searches.0.lock().map_err(|_| "event lock")?.take();
        }
        Ok(session)
    }

    /// The IPv6 and NAT64 topologies have no alternate observer address.
    fn traversal(&self) -> Result<Option<NatTraversal>> {
        if self.relay_only || !self.bind.is_ipv4() {
            return Ok(None);
        }
        let observer = NatProbeObserver {
            address: self.rv,
            public_key: peer(SERVER),
        };
        let binding = LocalBinding {
            local_ip: self.bind.ip(),
            interface_index: None,
        };
        let config = NatTraversalConfig::new(vec![observer], binding);
        Ok(Some(NatTraversal::new(config)?))
    }

    /// The library looks for a direct path by itself. Wait for the result on the side that
    /// knows it, and then for the other side: neither reads its route in the middle.
    async fn leave_relay(&self, session: &NativeSession) -> Result<()> {
        if session.traversal() == TraversalState::Off {
            return Ok(());
        }
        let initiator = self.local == ALICE;
        let mut stream = if initiator {
            while session.traversal() == TraversalState::Working {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            session.open_bi().await?
        } else {
            session.accept_bi().await?
        };
        stream.write_all(b"done").await?;
        stream.finish()?;
        if stream.read_to_end(4).await? != b"done" {
            return Err("the peer has not finished".into());
        }
        Ok(())
    }

    async fn transfer(&self, session: &NativeSession) -> Result<()> {
        let initiator = self.local == ALICE;
        let mut stream = if initiator {
            session.open_bi().await?
        } else {
            session.accept_bi().await?
        };
        let mut payload = [0; BLOCK];
        for sequence in 0..SIZE / BLOCK {
            fill(&mut payload, sequence, self.local);
            stream.write_all(&payload).await?;
        }
        stream.finish()?;
        let data = stream.read_to_end(SIZE).await?;
        if data.len() != SIZE {
            return Err("wrong payload length".into());
        }
        for (sequence, block) in data.chunks(BLOCK).enumerate() {
            fill(&mut payload, sequence, self.remote);
            if block != payload {
                return Err("payload mismatch".into());
            }
        }
        // Keep the sender alive until its peer verifies the stream. The responder
        // returns a receipt only after validating the request and the client's ACK.
        if initiator {
            let mut receipt = session.open_bi().await?;
            receipt.write_all(b"ok").await?;
            receipt.finish()?;
            if receipt.read_to_end(2).await? != b"ok" {
                return Err("missing responder receipt".into());
            }
        } else {
            let mut receipt = session.accept_bi().await?;
            if receipt.read_to_end(2).await? != b"ok" {
                return Err("missing initiator receipt".into());
            }
            receipt.write_all(b"ok").await?;
            receipt.finish()?;
        }
        Ok(())
    }

    async fn run(&self, report: &mut Report) -> Result<&'static str> {
        let session = self.connect(report).await?;
        report.stage = "transfer";
        checkpoint("connected").await?;
        let route = match session.route()? {
            ConnectionPath::Direct if report.fallback.is_some() => "upgraded",
            ConnectionPath::Direct => "direct",
            ConnectionPath::UdpRelay if report.fallback.is_some() => "relay-fallback",
            ConnectionPath::UdpRelay => "relay",
            ConnectionPath::HostedRelay => "hosted-relay",
            ConnectionPath::TcpFallback => return Err("unexpected transport".into()),
        };
        timeout(Duration::from_secs(20), self.transfer(&session)).await??;
        report.stage = "complete";
        // FIN is queued, not delivered. Keep the responder alive until the
        // initiator closes after receipt. Do not include cleanup in timings.
        if self.local == BOB {
            report.completed = Some(Instant::now());
            let _closed = timeout(Duration::from_secs(2), session.accept_bi()).await;
        }
        drop(session);
        tokio::task::yield_now().await;
        Ok(route)
    }

    async fn measure(&self) -> Result<ExitCode> {
        let start = Instant::now();
        let mut report = Report::default();
        let result = self.run(&mut report).await;
        let elapsed = report
            .completed
            .unwrap_or_else(Instant::now)
            .duration_since(start)
            .as_millis();
        let (actual, code, reason, verified) = match (result, report.denial) {
            (Ok(route), _) => (route, ExitCode::SUCCESS, String::new(), SIZE),
            (Err(error), Some(denial)) => (
                "rejected",
                ExitCode::from(2),
                format!("{denial}: {error}"),
                0,
            ),
            (Err(error), None) => ("failed", ExitCode::FAILURE, error.to_string(), 0),
        };
        let candidate = report
            .candidate
            .map_or_else(String::new, |addr| addr.to_string());
        let fallback = report
            .fallback
            .map_or_else(String::new, |error| error.to_string());
        let searched = report.searched;
        let traversal = searched.map_or_else(String::new, |last| format!("{:?}", last.outcome));
        let chance = searched
            .and_then(|last| last.chance_permille)
            .map_or_else(|| "null".to_owned(), |chance| chance.to_string());
        writeln!(
            io::stdout().lock(),
            concat!(
                "{{\"actual\":\"{}\",\"stage\":\"{}\",\"elapsed_ms\":{},\"attempts\":{},",
                "\"rendezvous_ms\":{},\"punch_ms\":{},\"relay_ms\":{},\"traverse_ms\":{},\"rounds\":{},",
                "\"chance_permille\":{},\"traversal\":\"{}\",",
                "\"verified_bytes\":{},\"candidate\":\"{}\",",
                "\"fallback_reason\":\"{}\",\"reason\":\"{}\"}}"
            ),
            actual,
            report.stage,
            elapsed,
            report.attempts,
            report.rendezvous_ms,
            report.punch_ms,
            report.relay_ms,
            report.traverse_ms,
            searched.map_or(0, |last| last.rounds),
            chance,
            traversal,
            verified,
            candidate,
            escape(&fallback)?,
            escape(&reason)?
        )?;
        Ok(code)
    }
}

fn escape(value: &str) -> Result<String> {
    let mut output = String::new();
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                output.push('\\');
                output.push(c);
            }
            '\0'..='\x1f' => write!(output, "\\u{:04x}", u32::from(c))?,
            _ => output.push(c),
        }
    }
    Ok(output)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode> {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "expected Unicode arguments"))
        .collect::<Result<Vec<_>, _>>()?;
    match args.as_slice() {
        [command] if command == "matrix" => {
            let mut out = io::stdout().lock();
            for spec in PHASE0_MATRIX {
                let mode = match spec.target_mode {
                    Some(TransportMode::Relay) => "relay",
                    Some(TransportMode::QuicDirect) => "direct",
                    Some(TransportMode::TcpFallback) => "tcp",
                    None => "auto",
                };
                writeln!(out, "{} {} {} {} {mode}", spec.id, spec.mtu_bytes, spec.one_way_delay_ms, spec.loss_bps)?;
            }
        }
        [command] if command == "pin" => {
            let mut out = io::stdout().lock();
            for byte in peer(ADMIN).0 {
                write!(out, "{byte:02x}")?;
            }
            writeln!(out)?;
        }
        [command] if command == "seed" => io::stdout().write_all(&[SERVER; 32])?,
        [command, addr] if command == "activate" => {
            let (instance, issued_at) = trust::activate(addr.parse()?).await?;
            writeln!(io::stdout(), "{} {issued_at}", u128::from_be_bytes(instance))?;
        }
        [command, listen, allowed] if command == "proxy" => {
            tunnel::proxy(listen.parse()?, allowed.parse()?).await?;
        }
        [command, side, bind, rv, instance, issued_at, mode] if command == "peer" => {
            let (local, remote) = match side.as_str() {
                "a" => (ALICE, BOB),
                "b" => (BOB, ALICE),
                _ => return Err("peer must be a or b".into()),
            };
            return Peer {
                local,
                remote,
                bind: bind.parse()?,
                rv: rv.parse()?,
                instance: instance.parse::<u128>()?.to_be_bytes(),
                issued_at: issued_at.parse()?,
                relay_only: mode == "relay",
                proxy: std::env::var("FLUXLINK_LAB_PROXY").ok().map(|addr| addr.parse()).transpose()?,
            }.measure().await;
        }
        _ => return Err("expected matrix | pin | seed | activate ADDR | proxy LISTEN RELAY | peer a|b BIND RV INSTANCE ISSUED_AT MODE".into()),
    }
    Ok(ExitCode::SUCCESS)
}
