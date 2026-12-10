use fluxlink_sock::TransportMode;

use crate::PathError;

/// Relay/direct lifecycle strategy for a `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionPolicy {
    /// Short-lived transfer session (e.g. P2SP): closes Path 0 relay immediately once direct Path 1 succeeds.
    Ephemeral,
    /// Long-lived interactive session (e.g. `DeviceLink` / Mesh): demotes Path 0 relay to
    /// `PathStatus::Backup` (zero idle traffic, instant failover on direct drop, online ticket refresh).
    Persistent,
}

/// Operational role of an individual path within a multipath `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathStatus {
    /// Actively carrying data traffic.
    Active,
    /// Standby hot-backup path (`Persistent` relay) carrying zero idle traffic until failover.
    Backup,
    /// Path closed and reclaimed.
    Closed,
}

/// Observable path state transition emitted by `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathEvent {
    /// Direct path validated and promoted to primary transport.
    DirectPromoted {
        /// Active transport mode after promotion.
        mode: TransportMode,
    },
    /// Direct path degraded or dropped; traffic seamlessly failed over to backup relay.
    FallbackToBackupRelay,
    /// Runtime UDP `QoS` detector triggered single-connection port migration or IPv6 switch.
    QosEscapeTriggered,
    /// Connection path terminated.
    PathClosed,
}

/// Hardened quarantine limits enforced on direct-dial connections prior to Stream 0 Frame 0 ticket auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineConfig {
    /// Maximum concurrent streams before ticket verification completes (must be `1`).
    pub max_streams: u8,
    /// Hard authentication deadline in milliseconds (default `2000`, max `5000`).
    pub auth_timeout_ms: u32,
    /// Whether 0-RTT is permitted inside quarantine (must be `false`).
    pub allow_0rtt: bool,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            max_streams: 1,
            auth_timeout_ms: 2_000,
            allow_0rtt: false,
        }
    }
}

impl QuarantineConfig {
    /// Verifies mandatory zero-exposure quarantine security invariants.
    pub const fn validate(&self) -> Result<(), PathError> {
        if self.max_streams != 1 {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "quarantine max_streams must be exactly 1",
            });
        }
        if self.allow_0rtt {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "0-RTT must be disabled in direct-dial quarantine",
            });
        }
        if self.auth_timeout_ms == 0 || self.auth_timeout_ms > 5_000 {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "quarantine auth_timeout_ms must be within 1..=5000",
            });
        }
        Ok(())
    }
}

/// High-level configuration for establishing or accepting a dual-mode `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerConnConfig {
    /// Ephemeral vs Persistent backup-relay policy.
    pub session_policy: SessionPolicy,
    /// Direct-dial quarantine invariants.
    pub quarantine: QuarantineConfig,
    /// Minimum accepted governance `policy_epoch`.
    pub min_policy_epoch: u64,
    /// Enable optional `X25519MLKEM768` hybrid post-quantum key exchange (requires `pq-hybrid` feature).
    pub enable_pq_hybrid: bool,
}

impl Default for PeerConnConfig {
    fn default() -> Self {
        Self {
            session_policy: SessionPolicy::Ephemeral,
            quarantine: QuarantineConfig::default(),
            min_policy_epoch: 0,
            enable_pq_hybrid: false,
        }
    }
}

impl PeerConnConfig {
    /// Validates configuration invariants before creating an endpoint or accepting connections.
    pub const fn validate(&self) -> Result<(), PathError> {
        self.quarantine.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_invariants_reject_unsafe_settings() -> Result<(), Box<dyn std::error::Error>> {
        let default_cfg = PeerConnConfig::default();
        default_cfg.validate()?;

        let bad_0rtt = QuarantineConfig {
            allow_0rtt: true,
            ..QuarantineConfig::default()
        };
        assert!(bad_0rtt.validate().is_err());

        let bad_streams = QuarantineConfig {
            max_streams: 2,
            ..QuarantineConfig::default()
        };
        assert!(bad_streams.validate().is_err());

        let bad_timeout = QuarantineConfig {
            auth_timeout_ms: 10_000,
            ..QuarantineConfig::default()
        };
        assert!(bad_timeout.validate().is_err());
        Ok(())
    }
}
