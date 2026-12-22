use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use fluxlink_path::{
    AuthDecision, ConnectionPath, PathError, PathEvent, PathStatus, PeerConn, PeerConnConfig,
    PeerPair, PolicyDecision, PolicyGuard, ProtocolVersion, RelayControl, RelayTransport,
    SessionAuthorization, SessionAuthorizer, SessionPolicy, open_hosted_relay_control,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::{
    DefaultNetworkPolicy, InterfaceAddr, InterfaceInfo, NetworkPolicy, collect_local_interfaces,
};
use rustls::SignatureScheme;
use rustls::crypto::ring::sign::any_eddsa_type;
use rustls::pki_types::PrivatePkcs8KeyDer;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

// RFC 8032 §7.1 test key, encoded as RFC 8410 PKCS#8.
const TEST_PKCS8: [u8; 48] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const TEST_PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const PEERS: PeerPair = PeerPair {
    initiator: PeerId([1; 32]),
    responder: PeerId([2; 32]),
    remote: PeerId([1; 32]),
};
const FLAGS: TicketFlags = TicketFlags::ALLOW_RELAY_DATA
    .union(TicketFlags::ALLOW_REFRESH)
    .union(TicketFlags::ALLOW_TCP_FALLBACK);

#[derive(Default)]
struct Governance {
    revoked: AtomicBool,
}

impl SessionAuthorizer for Governance {
    fn authorize(&self, ticket: &SignedTicket, presented_peer: PeerId) -> AuthDecision {
        if presented_peer == PEERS.remote
            && ticket.key_id == "test"
            && ticket.verify_key_bytes(&TEST_PUBLIC_KEY).is_ok()
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: String::from("invalid test authority signature or peer"),
            }
        }
    }
}

impl PolicyGuard for Governance {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        if ticket.payload.policy_epoch >= 7 {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: String::from("old policy epoch"),
            }
        }
    }

    fn check_content(&self, _content_id: &ContentId) -> PolicyDecision {
        if self.revoked.load(Ordering::Relaxed) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: String::from("test revocation"),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

fn ticket(id: u8, mapping: u8, issued_at: i64, expires_at: i64) -> TestResult<SignedTicket> {
    sign_ticket(ticket_payload(id, mapping, issued_at, expires_at))
}

fn ticket_payload(id: u8, mapping: u8, issued_at: i64, expires_at: i64) -> TicketPayload {
    TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([1; 16]),
        app_id: 1,
        policy_epoch: 7,
        flags: FLAGS,
        initiator_pk: PEERS.initiator,
        responder_pk: PEERS.responder,
        relay_target: RelayTarget::Rv {
            rv_id: String::from("test"),
        },
        relay_instance: [1; 16],
        relay_quota_bytes: 12_000,
        punch_budget: 0,
        issued_at,
        expires_at,
        app_scope: 1,
        binding: Some(ContentBinding {
            content_id: ContentId {
                blake3_root_hash: [9; 32],
                total_bytes: 32_768,
            },
            mapping_id: [mapping; 16],
        }),
        app_claims: Vec::new(),
    }
}

fn sign_ticket(payload: TicketPayload) -> TestResult<SignedTicket> {
    let key_id = String::from("test");
    let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(TEST_PKCS8.as_slice()))?;
    let signer = key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or("test signer")?;
    let signature = signer
        .sign(&payload.canonical_sign_bytes(&key_id))?
        .as_slice()
        .try_into()?;
    Ok(SignedTicket {
        payload,
        key_id,
        signature,
    })
}

fn authorize(
    ticket: SignedTicket,
    now: i64,
    governance: &Governance,
) -> TestResult<SessionAuthorization> {
    let version = ProtocolVersion::negotiate(&[PROTOCOL_VERSION], PROTOCOL_VERSION)?;
    Ok(SessionAuthorization::authorize(
        ticket, PEERS, version, 7, now, governance, governance,
    )?)
}

#[test]
fn direct_connection_gates_bytes_on_renewal_expiry_and_revocation() -> TestResult {
    let governance = Governance::default();
    let network = DefaultNetworkPolicy;
    let mut conn = PeerConn::new(
        PeerConnConfig::default(),
        authorize(ticket(1, 1, 10, 110)?, 10, &governance)?,
        ConnectionPath::Direct,
        Some(1_400),
        10,
        &network,
        &governance,
    )?;
    assert!(
        conn.renew_authorization(0, ticket(2, 2, 99, 199)?, 100, &governance, &governance)
            .is_err()
    );
    let mut tampered = ticket(2, 1, 99, 199)?;
    tampered.payload.relay_instance = [2; 16];
    assert!(
        conn.renew_authorization(0, tampered, 100, &governance, &governance)
            .is_err()
    );
    assert_eq!(conn.authorization().expires_at(), 110);
    conn.renew_authorization(0, ticket(2, 1, 99, 199)?, 100, &governance, &governance)?;
    conn.check_business(0, 110, &network, &governance)?;
    assert!(matches!(
        conn.check_business(0, 199, &network, &governance),
        Err(PathError::AuthorizationDenied {
            code: AppErrorCode::PolicyDenied,
            ..
        })
    ));
    assert!(
        conn.renew_authorization(0, ticket(3, 1, 150, 250)?, 199, &governance, &governance)
            .is_err()
    );
    governance.revoked.store(true, Ordering::Relaxed);
    assert!(matches!(
        conn.check_business(0, 150, &network, &governance),
        Err(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        })
    ));
    Ok(())
}

#[test]
fn backup_requires_fresh_path_validation_and_recomputes_datagram_limit() -> TestResult {
    let governance = Governance::default();
    let network = DefaultNetworkPolicy;
    let config = PeerConnConfig {
        session_policy: SessionPolicy::Persistent,
        ..PeerConnConfig::default()
    };
    let mut conn = PeerConn::new(
        config,
        authorize(ticket(1, 1, 10, 110)?, 10, &governance)?,
        ConnectionPath::UdpRelay,
        Some(1_400),
        10,
        &network,
        &governance,
    )?;
    let start = Instant::now();
    let t15 = start.checked_add(Duration::from_secs(15)).ok_or("timer")?;
    let t20 = start.checked_add(Duration::from_secs(20)).ok_or("timer")?;
    let t30 = start.checked_add(Duration::from_secs(30)).ok_or("timer")?;
    conn.direct_promoted(0, start, Some(1_400), true, &network)?;
    assert_eq!(conn.status(), (PathStatus::Active, PathStatus::Backup));
    assert_eq!(
        conn.next_backup_probe(0, start, 10, &network, &governance)?,
        None
    );
    let late = conn
        .next_backup_probe(0, t15, 25, &network, &governance)?
        .ok_or("first health check")?;
    assert_eq!(
        conn.confirm_backup(0, late, t20, Some(1_000)),
        Err(PathError::StaleConnection)
    );
    assert_eq!(
        conn.takeover_backup(0, t20, 30, &network, &governance, |_| Err(
            PathError::NativeUdpForbidden
        )),
        Err(PathError::InvalidPathState)
    );
    let valid = conn
        .next_backup_probe(0, t30, 40, &network, &governance)?
        .ok_or("second health check")?;
    conn.confirm_backup(0, valid, t30, Some(1_250))?;
    assert_eq!(
        conn.takeover_backup(0, t30, 40, &network, &governance, |route| {
            assert_eq!(route, ConnectionPath::UdpRelay);
            Ok(())
        })?,
        PathEvent::FallbackToBackupRelay
    );
    assert_eq!(conn.max_datagram_size(), Some(1_152));
    let dispatched = Cell::new(false);
    let send = || {
        dispatched.set(true);
        Ok(())
    };
    assert_eq!(
        conn.send_datagram(0, 1_400, 25, &network, &governance, send),
        Err(PathError::DatagramTooLarge {
            size: 1_400,
            max: 1_152
        })
    );
    assert!(!dispatched.get());
    assert_eq!(
        conn.update_datagram_limit(0, Some(1_000))?,
        Some(PathEvent::DatagramLimitChanged(Some(1_000)))
    );
    conn.send_datagram(0, 1_000, 25, &network, &governance, send)?;
    assert!(dispatched.get());
    conn.direct_promoted(0, t30, Some(1400), true, &network)?;
    assert_eq!(conn.retire_backup(0)?, Some(PathEvent::BackupRetired));
    assert_eq!(conn.status(), (PathStatus::Active, PathStatus::Closed));
    assert_eq!(conn.retire_backup(0)?, None);
    Ok(())
}

#[test]
fn tcp_reconnect_invalidates_old_operations_and_disables_datagrams() -> TestResult {
    let governance = Governance::default();
    let network = DefaultNetworkPolicy;
    let mut conn = PeerConn::new(
        PeerConnConfig::default(),
        authorize(ticket(1, 1, 10, 110)?, 10, &governance)?,
        ConnectionPath::Direct,
        Some(1_400),
        10,
        &network,
        &governance,
    )?;
    conn.mark_disconnected(0)?;
    assert_eq!(
        conn.check_business(0, 15, &network, &governance),
        Err(PathError::StaleConnection)
    );
    let PathEvent::ReconnectRequired(next) =
        conn.begin_reconnect(ConnectionPath::TcpFallback, &network)?
    else {
        return Err("reconnect required".into());
    };
    assert_eq!(
        conn.check_business(0, 15, &network, &governance),
        Err(PathError::StaleConnection)
    );
    assert_eq!(
        conn.check_business(next.generation, 15, &network, &governance),
        Err(PathError::StaleConnection)
    );
    assert!(
        conn.finish_reconnect(
            next,
            authorize(ticket(2, 2, 10, 110)?, 15, &governance)?,
            Some(1_500),
            15,
            &network,
            &governance
        )
        .is_err()
    );
    assert_eq!(
        conn.finish_reconnect(
            next,
            authorize(ticket(3, 1, 10, 110)?, 15, &governance)?,
            Some(1_500),
            15,
            &network,
            &governance
        )?,
        PathEvent::Reconnected(next)
    );
    assert_eq!(
        conn.check_business(0, 15, &network, &governance),
        Err(PathError::StaleConnection)
    );
    conn.check_business(next.generation, 15, &network, &governance)?;
    assert_eq!(
        conn.send_datagram(next.generation, 1, 15, &network, &governance, || Err(
            PathError::InvalidPathState
        )),
        Err(PathError::DatagramsUnavailable)
    );
    Ok(())
}

struct ProxyOnly;
impl NetworkPolicy for ProxyOnly {
    fn allow_interface(&self, _iface: &InterfaceInfo) -> bool {
        true
    }
    fn allow_candidate_addr(&self, _iface: &InterfaceInfo, _addr: &InterfaceAddr) -> bool {
        true
    }
    fn proxy_environment_active(&self) -> bool {
        true
    }
}

struct Control(u8);
impl RelayControl for Control {
    fn negotiated_version(&self) -> u8 {
        self.0
    }
}

struct InjectedEgress(AtomicU8);
impl RelayTransport for InjectedEgress {
    fn name(&self) -> &'static str {
        "test proxy"
    }
    fn is_available(&self) -> bool {
        self.0.load(Ordering::Relaxed) > 0
    }
    fn open_control(
        &self,
        version: ProtocolVersion,
        ticket: &SignedTicket,
    ) -> Result<Box<dyn RelayControl>, PathError> {
        version.require(ticket.payload.version)?;
        if !matches!(
            Governance::default().authorize(ticket, PEERS.remote),
            AuthDecision::Allow
        ) {
            return Err(PathError::RelayControlUnavailable);
        }
        Ok(Box::new(Control(self.0.load(Ordering::Relaxed))))
    }
}

struct RevokedWhileOpening<'a>(&'a Governance);
impl RelayTransport for RevokedWhileOpening<'_> {
    fn name(&self) -> &'static str {
        "revoked while opening"
    }
    fn is_available(&self) -> bool {
        true
    }
    fn open_control(
        &self,
        version: ProtocolVersion,
        _ticket: &SignedTicket,
    ) -> Result<Box<dyn RelayControl>, PathError> {
        self.0.revoked.store(true, Ordering::Relaxed);
        Ok(Box::new(Control(version.get())))
    }
}

#[test]
fn revocation_during_hosted_attach_withholds_the_control_channel() -> TestResult {
    let governance = Governance::default();
    assert!(matches!(
        open_hosted_relay_control(
            &RevokedWhileOpening(&governance),
            &ticket(1, 1, 10, 110)?,
            10,
            &governance
        ),
        Err(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        })
    ));
    Ok(())
}

#[test]
fn direct_grant_denies_relay_control_and_all_fallback_routes() -> TestResult {
    let governance = Governance::default();
    let egress = InjectedEgress(AtomicU8::new(PROTOCOL_VERSION));
    let direct = |flags| {
        sign_ticket(TicketPayload {
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            flags,
            ..ticket_payload(1, 1, 10, 110)
        })
    };
    for flags in [TicketFlags::empty(), TicketFlags::ALLOW_TCP_FALLBACK] {
        assert!(matches!(
            open_hosted_relay_control(&egress, &direct(flags)?, 10, &governance),
            Err(PathError::AuthorizationDenied {
                code: AppErrorCode::PolicyDenied,
                ..
            })
        ));
    }
    for route in [
        ConnectionPath::UdpRelay,
        ConnectionPath::HostedRelay,
        ConnectionPath::TcpFallback,
    ] {
        let auth = authorize(direct(TicketFlags::empty())?, 10, &governance)?;
        assert!(matches!(
            PeerConn::new(
                PeerConnConfig::default(),
                auth,
                route,
                None,
                10,
                &DefaultNetworkPolicy,
                &governance
            ),
            Err(PathError::AuthorizationDenied {
                code: AppErrorCode::PolicyDenied,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn hosted_attach_has_no_udp_precondition_and_rejects_downgrades() -> TestResult {
    let governance = Governance::default();
    let egress = InjectedEgress(AtomicU8::new(0));
    let capability = ticket(1, 1, 10, 110)?;
    assert_eq!(
        collect_local_interfaces(&ProxyOnly),
        [] as [InterfaceInfo; 0]
    );
    assert!(matches!(
        open_hosted_relay_control(&egress, &capability, 10, &governance),
        Err(PathError::RelayControlUnavailable)
    ));
    egress.0.store(1, Ordering::Relaxed);
    assert!(matches!(
        open_hosted_relay_control(&egress, &capability, 10, &governance),
        Err(PathError::IncompatibleVersion { minimum: 2 })
    ));
    egress.0.store(PROTOCOL_VERSION, Ordering::Relaxed);
    assert_eq!(
        open_hosted_relay_control(&egress, &capability, 10, &governance)?.negotiated_version(),
        PROTOCOL_VERSION
    );
    let auth = authorize(capability, 10, &governance)?;
    assert!(matches!(
        PeerConn::new(
            PeerConnConfig::default(),
            auth,
            ConnectionPath::UdpRelay,
            Some(1_400),
            10,
            &ProxyOnly,
            &governance
        ),
        Err(PathError::NativeUdpForbidden)
    ));
    Ok(())
}
