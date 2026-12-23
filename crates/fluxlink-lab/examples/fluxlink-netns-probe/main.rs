//! Build with `cargo build -p fluxlink-lab --example fluxlink-netns-probe`.
//! The netns runner supplies the controller activation to both peers out of band.
mod ports;
mod trust;
mod tunnel;

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fluxlink_lab::PHASE0_MATRIX;
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession};
use fluxlink_path::relay_control::{HostedRelay, RelayEndpoint, RelayRole, join, join_hosted};
use fluxlink_path::rendezvous::{RendezvousError, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    ConnectionPath, ExternalPorts, Ipv4Route, NatProbeConfig, NatProbeObserver, Pairing,
    PeerConnConfig, SystemResolver, Traversal, TraversalPlan, add_nat64_candidates,
    collect_nat_profile, discover_nat64_prefixes, observe_external_address,
};
use fluxlink_proto::nat::{CandidateKind, NatObservationScope};
use fluxlink_proto::ticket::SignedTicket;
use fluxlink_sock::{TransportMode, bind_udp_socket};
use tokio::time::timeout;
use trust::{ADMIN, ALICE, BOB, RV, SERVER, guards, peer, ticket};

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;
const SIZE: usize = 64 * 1024;

const BLOCK: usize = 1024;

/// Pairs of socket and target that one negotiated traversal may try.
const TRAVERSAL_BUDGET: u16 = 4096;
/// What a relayed session spends on its own search before that.
const AUTOMATIC_BUDGET: u16 = 8;
const PROFILE_BUDGET: Duration = Duration::from_secs(8);
/// Searches of two counting NATs, each with new guesses.
const ROUNDS: u8 = 3;
const MAX_LINE: usize = 256;
const HTTPS: u16 = 443;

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
    rounds: u8,
    candidate: Option<SocketAddr>,
    fallback: Option<NativeError>,
    /// This side's external ports, and why the traversal has failed.
    ports: String,
    traversal: Option<NativeError>,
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
        let budget = if self.relay_only {
            0
        } else {
            TRAVERSAL_BUDGET.saturating_add(AUTOMATIC_BUDGET)
        };
        let grant = ticket(self.issued_at, Some((self.instance, budget)));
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
            guards(&grant),
            PeerConnConfig::default(),
            peer(self.remote),
            grant.clone(),
        )
        .await;
        report.relay_ms = start.elapsed().as_millis();
        let session = result?;
        if !self.relay_only {
            report.stage = "traverse";
            let start = Instant::now();
            self.leave_relay(&session, &grant, report).await?;
            report.traverse_ms = start.elapsed().as_millis();
        }
        Ok(session)
    }

    /// Both sides measure their NAT, tell each other the result over the relayed session, and
    /// search at the same time. The session stays on the relay if that finds nothing.
    async fn leave_relay(
        &self,
        session: &NativeSession,
        grant: &SignedTicket,
        report: &mut Report,
    ) -> Result<()> {
        // The IPv6 and NAT64 topologies have no alternate observer address.
        let mut measured = if self.bind.is_ipv4() {
            Some(self.measure_ports(session, grant).await?)
        } else {
            None
        };
        loop {
            // A counting NAT moves on during the measurement, which takes each side its own
            // time. Look at its newest port only when both are ready.
            self.swap(session, "ready").await?;
            if let Some((ports, config)) = &mut measured
                && ports.moves()
            {
                let identity = Identity::from_seed([self.local; 32])?;
                let trust = guards(grant);
                let newest =
                    observe_external_address(&identity, &trust, self.observer(), config).await?;
                ports.observed = newest.unwrap_or(ports.observed);
            }
            report.ports = measured
                .as_ref()
                .map_or_else(|| "none".to_owned(), |(ports, _)| ports::encode(ports));
            let remote = self.swap(session, &report.ports).await?;
            let Some((local, _)) = &measured else {
                return Ok(());
            };
            if remote == "none" {
                return Ok(());
            }
            report.rounds = report.rounds.saturating_add(1);
            let plan = TraversalPlan::new(local, &ports::decode(&remote)?, TRAVERSAL_BUDGET)?;
            let repeatable = plan.pairing == Pairing::Aligned && report.rounds < ROUNDS;
            let sockets = (0..plan.sockets)
                .map(|_| bind_udp_socket(SocketAddr::new(self.bind.ip(), 0), None))
                .collect::<Result<_, _>>()?;
            let traversal = Traversal {
                sockets,
                targets: plan.targets,
                pairing: plan.pairing,
                warmup_ttl: None,
            };
            report.traversal = match session.traverse(traversal).await {
                Ok(()) => None,
                Err(error @ (NativeError::PunchTimeout | NativeError::HandshakeTimeout)) => {
                    Some(error)
                }
                Err(error) => return Err(error.into()),
            };
            // Neither side reads the route while the other one still searches.
            let again = repeatable && report.traversal.is_some();
            let wish = if again { "again" } else { "done" };
            if self.swap(session, wish).await? != "again" || !again {
                return Ok(());
            }
        }
    }

    fn observer(&self) -> NatProbeObserver {
        NatProbeObserver {
            address: self.rv,
            public_key: peer(SERVER),
        }
    }

    async fn measure_ports(
        &self,
        session: &NativeSession,
        grant: &SignedTicket,
    ) -> Result<(ExternalPorts, NatProbeConfig)> {
        let config = NatProbeConfig {
            local_ip: self.bind.ip(),
            interface_index: None,
            scope: NatObservationScope {
                network_generation: 1,
                socket_generation: 1,
            },
            origin: Instant::now(),
            validity: Duration::from_secs(60),
            budget: PROFILE_BUDGET,
        };
        let identity = Identity::from_seed([self.local; 32])?;
        let profile =
            collect_nat_profile(&identity, &guards(grant), &[self.observer()], &config).await?;
        let observed = session
            .external_address()
            .ok_or("the relay has not reported an address")?;
        let now = config.origin.elapsed();
        let ports = ExternalPorts::from_profile(observed, &profile, config.scope, now);
        Ok((ports, config))
    }

    /// Exchanges one short message. Returns once both sides have sent theirs.
    async fn swap(&self, session: &NativeSession, message: &str) -> Result<String> {
        let exchange = async {
            let mut stream = if self.local == ALICE {
                session.open_bi().await?
            } else {
                session.accept_bi().await?
            };
            stream.write_all(message.as_bytes()).await?;
            stream.finish()?;
            Ok::<_, Box<dyn std::error::Error>>(stream.read_to_end(MAX_LINE).await?)
        };
        let limit = PROFILE_BUDGET.saturating_mul(2);
        Ok(String::from_utf8(timeout(limit, exchange).await??)?)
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
        let traversal = report
            .traversal
            .map_or_else(String::new, |error| error.to_string());
        writeln!(
            io::stdout().lock(),
            concat!(
                "{{\"actual\":\"{}\",\"stage\":\"{}\",\"elapsed_ms\":{},\"attempts\":{},",
                "\"rendezvous_ms\":{},\"punch_ms\":{},\"relay_ms\":{},\"traverse_ms\":{},\"rounds\":{},",
                "\"verified_bytes\":{},\"candidate\":\"{}\",\"ports\":\"{}\",",
                "\"fallback_reason\":\"{}\",\"traversal_reason\":\"{}\",\"reason\":\"{}\"}}"
            ),
            actual,
            report.stage,
            elapsed,
            report.attempts,
            report.rendezvous_ms,
            report.punch_ms,
            report.relay_ms,
            report.traverse_ms,
            report.rounds,
            verified,
            candidate,
            report.ports,
            escape(&fallback)?,
            escape(&traversal)?,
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
