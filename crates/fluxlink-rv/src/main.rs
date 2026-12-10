use std::process::ExitCode;

use fluxlink_proto::wire::MAX_RELAY_INNER_PAYLOAD;
use fluxlink_relay::{RelaySessionTable, RevocationStore, TicketReplayLedger};
use fluxlink_rv::config::{CliAction, RvConfig, parse_args, usage_text};
use fluxlink_sock::{bind_udp_socket, probe_udp_offload_caps};
use tokio::net::UdpSocket;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(args) {
        Ok(CliAction::PrintHelp) => {
            print!("{}", usage_text());
            ExitCode::SUCCESS
        }
        Ok(CliAction::PrintVersion) => {
            println!("fluxlink-rv {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(CliAction::CheckConfig(cfg)) => {
            println!(
                "configuration OK: udp={} udp_alt={} ws={:?} static_endpoints={}",
                cfg.udp_listen,
                cfg.udp_alt_listen,
                cfg.ws_listen,
                cfg.static_endpoints.len()
            );
            ExitCode::SUCCESS
        }
        Ok(CliAction::Run(cfg)) => match run_daemon(&cfg).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("fluxlink-rv error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("error: {err}\n\n{}", usage_text());
            ExitCode::from(2)
        }
    }
}

async fn run_daemon(cfg: &RvConfig) -> Result<(), Box<dyn std::error::Error>> {
    let primary_std = bind_udp_socket(cfg.udp_listen, None)?;
    let alt_std = bind_udp_socket(cfg.udp_alt_listen, None)?;
    let caps = probe_udp_offload_caps(&primary_std)?;

    let primary = UdpSocket::from_std(primary_std)?;
    let alt = UdpSocket::from_std(alt_std)?;

    let _ledger = TicketReplayLedger::new(cfg.max_replay_entries);
    let _sessions = RelaySessionTable::new(cfg.max_sessions);
    let _revocations = RevocationStore::new();

    tracing::info!(
        udp_listen = %primary.local_addr()?,
        udp_alt_listen = %alt.local_addr()?,
        gso_segments = caps.max_gso_segments,
        gro_segments = caps.gro_segments,
        max_relay_inner_payload = MAX_RELAY_INNER_PAYLOAD,
        "fluxlink-rv UDP sockets bound; waiting for shutdown signal"
    );

    tokio::signal::ctrl_c().await?;
    tracing::info!("fluxlink-rv received shutdown signal");
    Ok(())
}
