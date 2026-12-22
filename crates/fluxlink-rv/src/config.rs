use std::ffi::OsStr;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use fluxlink_proto::ticket::PeerId;

/// Default primary UDP listener address (QUIC control + `0x0C` 17B UDP relay).
pub const DEFAULT_UDP_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443);
/// Default alternate UDP port used for authenticated `0x0D` NAT filtering probes.
pub const DEFAULT_UDP_ALT_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3479);
/// Default TCP 443 listener address for TLS 1.3 + `WebSocket` relay fallback.
pub const DEFAULT_WS_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443);
/// Default bounded in-memory ticket replay ledger ceiling.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 65_536;
/// Default active relay session ceiling.
pub const DEFAULT_MAX_SESSIONS: usize = 16_384;

/// Errors produced when parsing or validating `fluxlink-rv` CLI configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid relay configuration: {0}")]
    InvalidConfiguration(&'static str),
    /// Unknown CLI option encountered.
    #[error("unknown argument: {0}")]
    UnknownArgument(String),
    /// Flag expected a following value that was omitted.
    #[error("missing value for {0}")]
    MissingValue(&'static str),
    /// Socket address argument could not be parsed.
    #[error("invalid socket address for {flag}: {value}")]
    InvalidSocketAddr {
        /// CLI flag name.
        flag: &'static str,
        /// Raw string provided.
        value: String,
    },
    /// Numeric argument could not be parsed or was zero.
    #[error("invalid positive integer for {flag}: {value}")]
    InvalidNumber {
        /// CLI flag name.
        flag: &'static str,
        /// Raw string provided.
        value: String,
    },
    /// Primary and alternate UDP listener addresses conflict.
    #[error(
        "primary UDP listen ({primary}) and alternate NAT-probe UDP listen ({alternate}) must use distinct ports"
    )]
    ConflictingUdpPorts {
        /// Primary listener address.
        primary: SocketAddr,
        /// Alternate probe listener address.
        alternate: SocketAddr,
    },
}

/// Listener configuration and limits for one `fluxlink-rv` activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RvConfig {
    /// Explicit CLI service opt-in. No private key material is stored in the configuration.
    pub controller: Option<PeerId>,
    /// Primary UDP listen socket (QUIC control with `grease_quic_bit(false)` + `0x0C` UDP relay).
    pub udp_listen: SocketAddr,
    /// Secondary UDP listen socket on an alternate port for `0x0D` NAT filtering probes.
    pub udp_alt_listen: SocketAddr,
    /// TCP 443 listen socket for HTTPS `WebSocket` relay fallback (optional if disabled).
    pub ws_listen: Option<SocketAddr>,
    /// Explicitly advertised static public endpoints (e.g. cloud NLB / VPC elastic IPs).
    pub static_endpoints: Vec<SocketAddr>,
    /// Hard memory ceiling on `TicketReplayLedger` entries.
    pub max_replay_entries: usize,
    /// Hard memory ceiling on concurrent active `RelaySessionTable` entries.
    pub max_sessions: usize,
}

impl Default for RvConfig {
    fn default() -> Self {
        Self {
            controller: None,
            udp_listen: DEFAULT_UDP_LISTEN,
            udp_alt_listen: DEFAULT_UDP_ALT_LISTEN,
            ws_listen: Some(DEFAULT_WS_LISTEN),
            static_endpoints: Vec::new(),
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl RvConfig {
    /// Validates listener separation and bounded memory ceilings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(controller) = self.controller {
            crate::server::validate_controller(controller)?;
            if self.ws_listen.is_some() || !self.static_endpoints.is_empty() {
                return Err(ConfigError::InvalidConfiguration(
                    "native relay does not serve diagnostic-only endpoints",
                ));
            }
        }
        if self.max_sessions == 0 || self.max_sessions > self.max_replay_entries {
            return Err(ConfigError::InvalidConfiguration(
                "require 1 <= sessions <= replay entries",
            ));
        }
        if self.udp_listen.port() == 0
            || self.udp_alt_listen.port() == 0
            || self.ws_listen.is_some_and(|a| a.port() == 0)
        {
            return Err(ConfigError::InvalidConfiguration(
                "listen ports must be nonzero",
            ));
        }
        if self.static_endpoints.iter().any(|addr| {
            addr.port() == 0
                || match addr.ip().to_canonical() {
                    IpAddr::V4(ip) => {
                        ip.is_unspecified()
                            || ip.is_loopback()
                            || ip.is_private()
                            || ip.is_link_local()
                            || ip.is_multicast()
                            || ip.is_broadcast()
                    }
                    IpAddr::V6(ip) => ip
                        .segments()
                        .first()
                        .is_none_or(|first| first & 0xe000 != 0x2000),
                }
        }) {
            return Err(ConfigError::InvalidConfiguration(
                "static endpoints require a public unicast address and nonzero port",
            ));
        }
        if self.controller.is_none() && self.udp_listen.port() == self.udp_alt_listen.port() {
            return Err(ConfigError::ConflictingUdpPorts {
                primary: self.udp_listen,
                alternate: self.udp_alt_listen,
            });
        }
        Ok(())
    }
}

/// Action decoded from `fluxlink-rv` command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print CLI help usage text and exit cleanly.
    PrintHelp,
    /// Print binary version and exit cleanly.
    PrintVersion,
    /// Validate configuration and exit without binding sockets.
    CheckConfig(RvConfig),
    /// Run the rendezvous/relay daemon with the validated configuration.
    Run(RvConfig),
}

/// Renders CLI usage text for `fluxlink-rv`.
pub const fn usage_text() -> &'static str {
    "fluxlink-rv — UDP binding diagnostics or authenticated QUIC relay\n\
     No active control plane, WebSocket listener or forwarding in diagnostic mode.\n\n\
     USAGE:\n  \
       fluxlink-rv [OPTIONS]\n\n\
     OPTIONS:\n  \
       --serve <CONTROLLER_HEX>     Enable relay; pin 32-byte Ed25519 controller public key\n  \
                                     Requires explicit --udp-listen and a 32-byte binary seed on stdin\n  \
       --udp-listen <ADDR>          Primary UDP listen address (default [::]:443)\n  \
       --udp-alt-listen <ADDR>      Diagnostic alternate UDP bind (default [::]:3479)\n  \
       --ws-listen <ADDR>           Validate proposed WebSocket address (diagnostics only)\n  \
       --disable-ws                 Omit proposed WebSocket address\n  \
       --static-endpoint <ADDR>     Validate proposed public endpoint (diagnostics only)\n  \
       --max-replay-entries <N>     Bounded ticket replay ledger capacity (default 65536)\n  \
       --max-sessions <N>           Bounded active relay session capacity (default 16384)\n  \
       --check-config               Validate configuration and exit\n  \
       -h, --help                   Show this help message\n  \
       -V, --version                Show version\n"
}

fn argument(raw: &OsStr) -> Result<&str, ConfigError> {
    raw.to_str().ok_or(ConfigError::InvalidConfiguration(
        "command-line arguments must be UTF-8",
    ))
}

/// Parses CLI arguments (excluding argv[0]) into a validated [`CliAction`].
pub fn parse_args<I, S>(args: I) -> Result<CliAction, ConfigError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cfg = RvConfig::default();
    let mut check_only = false;
    let mut primary_set = false;
    let mut diagnostic_option = false;
    let mut iter = args.into_iter();

    while let Some(raw_arg) = iter.next() {
        let arg = argument(raw_arg.as_ref())?;
        match arg {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--check-config" => check_only = true,
            "--serve" => {
                if cfg.controller.is_some() {
                    return Err(ConfigError::InvalidConfiguration(
                        "only one controller may be pinned",
                    ));
                }
                let raw = iter.next().ok_or(ConfigError::MissingValue("--serve"))?;
                cfg.controller = Some(parse_controller(argument(raw.as_ref())?)?);
                cfg.ws_listen = None;
            }
            "--disable-ws" => cfg.ws_listen = None,
            "--udp-listen" => {
                primary_set = true;
                cfg.udp_listen = parse_addr_arg(&mut iter, "--udp-listen")?;
            }
            "--udp-alt-listen" => {
                diagnostic_option = true;
                cfg.udp_alt_listen = parse_addr_arg(&mut iter, "--udp-alt-listen")?;
            }
            "--ws-listen" => {
                diagnostic_option = true;
                cfg.ws_listen = Some(parse_addr_arg(&mut iter, "--ws-listen")?);
            }
            "--static-endpoint" => {
                diagnostic_option = true;
                cfg.static_endpoints
                    .push(parse_addr_arg(&mut iter, "--static-endpoint")?);
            }
            "--max-replay-entries" => {
                cfg.max_replay_entries = parse_positive_usize(&mut iter, "--max-replay-entries")?;
            }
            "--max-sessions" => {
                cfg.max_sessions = parse_positive_usize(&mut iter, "--max-sessions")?;
            }
            other => return Err(ConfigError::UnknownArgument(other.to_owned())),
        }
    }

    if cfg.controller.is_some() && (!primary_set || diagnostic_option) {
        return Err(ConfigError::InvalidConfiguration(
            "--serve requires --udp-listen and excludes diagnostic-only endpoints",
        ));
    }
    cfg.validate()?;
    if check_only {
        Ok(CliAction::CheckConfig(cfg))
    } else {
        Ok(CliAction::Run(cfg))
    }
}

fn parse_controller(raw: &str) -> Result<PeerId, ConfigError> {
    let invalid = ConfigError::InvalidConfiguration("--serve expects 64 hex digits");
    if raw.len() != 64 || !raw.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid);
    }
    let mut key = [0; 32];
    let (pairs, _) = raw.as_bytes().as_chunks::<2>();
    for (dst, pair) in key.iter_mut().zip(pairs) {
        *dst = std::str::from_utf8(pair)
            .ok()
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .ok_or(ConfigError::InvalidConfiguration("invalid controller hex"))?;
    }
    Ok(PeerId(key))
}

fn parse_addr_arg<I, S>(iter: &mut I, flag: &'static str) -> Result<SocketAddr, ConfigError>
where
    I: Iterator<Item = S>,
    S: AsRef<OsStr>,
{
    let next = iter.next().ok_or(ConfigError::MissingValue(flag))?;
    let val = argument(next.as_ref())?;
    val.parse().map_err(|_| ConfigError::InvalidSocketAddr {
        flag,
        value: val.to_owned(),
    })
}

fn parse_positive_usize<I, S>(iter: &mut I, flag: &'static str) -> Result<usize, ConfigError>
where
    I: Iterator<Item = S>,
    S: AsRef<OsStr>,
{
    let next = iter.next().ok_or(ConfigError::MissingValue(flag))?;
    let val = argument(next.as_ref())?;
    let parsed: usize = val.parse().map_err(|_| ConfigError::InvalidNumber {
        flag,
        value: val.to_owned(),
    })?;
    if parsed == 0 {
        return Err(ConfigError::InvalidNumber {
            flag,
            value: val.to_owned(),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxlink_proto::ticket::RelayTarget;

    #[cfg(unix)]
    #[test]
    fn rejects_non_utf8_flags_and_values() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::ffi::OsStrExt;

        let bad = OsStr::from_bytes(&[0xff]);
        for args in [
            [bad, OsStr::new("--check-config")],
            [OsStr::new("--serve"), bad],
        ] {
            let error = parse_args(args)
                .err()
                .ok_or("accepted invalid OS argument")?;
            assert!(matches!(error, ConfigError::InvalidConfiguration(_)));
        }
        Ok(())
    }

    #[test]
    fn service_requires_strong_pin_and_explicit_udp_only() -> Result<(), Box<dyn std::error::Error>>
    {
        let key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let service = ["--serve", key, "--udp-listen", "127.0.0.1:8100"];
        let CliAction::Run(cfg) = parse_args(service)? else {
            return Err("expected relay mode".into());
        };
        assert_eq!(cfg.controller, Some(parse_controller(key)?));
        assert_eq!(cfg.ws_listen, None);
        assert!(parse_args(["--serve", key]).is_err());
        for invalid in ["", "00", &"00".repeat(32), &"gg".repeat(32)] {
            assert!(parse_args(["--serve", invalid, "--udp-listen", "[::1]:8100"]).is_err());
        }
        for extra in [
            ["--serve", key],
            ["--ws-listen", "[::1]:8101"],
            ["--udp-alt-listen", "[::1]:8101"],
        ] {
            assert!(parse_args(service.into_iter().chain(extra)).is_err());
        }
        Ok(())
    }

    #[test]
    fn parse_args_validates_listeners_and_static_endpoints()
    -> Result<(), Box<dyn std::error::Error>> {
        let action = parse_args([
            "--udp-listen",
            "0.0.0.0:443",
            "--udp-alt-listen",
            "0.0.0.0:3479",
            "--static-endpoint",
            "203.0.113.10:443",
            "--max-sessions",
            "4096",
            "--check-config",
        ])?;

        match action {
            CliAction::CheckConfig(cfg) => {
                assert_eq!(cfg.udp_listen.port(), 443);
                assert_eq!(cfg.udp_alt_listen.port(), 3479);
                assert_eq!(cfg.static_endpoints.len(), 1);
                assert_eq!(cfg.max_sessions, 4096);
                let identity = PeerId([7; 32]);
                let rv = |id: &str| RelayTarget::Rv { rv_id: id.into() };
                let relay = cfg.activate(identity, rv("test-region"), [8; 16], 5, 1)?;
                assert_eq!(
                    relay.policy().ensure_current(100),
                    Err(fluxlink_relay::RelayError::PolicyUnavailable)
                );
                for (target, instance) in [
                    (rv("test-region"), [0; 16]),
                    (rv(&"é".repeat(128)), [8; 16]),
                    (RelayTarget::Direct, [8; 16]),
                ] {
                    assert!(cfg.activate(identity, target, instance, 5, 1).is_err());
                }
            }
            other => return Err(format!("unexpected action: {other:?}").into()),
        }

        for args in [
            ["--static-endpoint", "127.0.0.1:443"],
            ["--static-endpoint", "[::ffff:192.168.1.1]:443"],
            ["--ws-listen", "[::]:0"],
            ["--max-replay-entries", "1"],
        ] {
            assert!(matches!(
                parse_args(args),
                Err(ConfigError::InvalidConfiguration(_))
            ));
        }
        // Same port for primary and alternate UDP must be rejected.
        let conflict = parse_args(["--udp-listen", "[::]:443", "--udp-alt-listen", "[::]:443"]);
        assert!(matches!(
            conflict,
            Err(ConfigError::ConflictingUdpPorts { .. })
        ));

        // Zero capacity ceiling must be rejected.
        let zero_cap = parse_args(["--max-replay-entries", "0"]);
        assert!(matches!(zero_cap, Err(ConfigError::InvalidNumber { .. })));
        Ok(())
    }
}
