//! Detection of receive batches that the OS coalesced but did not describe correctly.
//!
//! The known Windows fault (quinn#2041) is not a bad stride: the kernel merges several
//! datagrams and omits `UDP_COALESCED_INFO`. `noq-udp` then reports the whole buffer as one
//! datagram, `stride == len`. The only visible sign is a datagram larger than the peer may
//! send, so the detector needs that limit.
//!
//! Not detectable here, because a healthy batch looks the same:
//! - a merge without stride whose total still fits the limit (two small datagrams);
//! - a last segment cut short, since a short tail is legal.
//!
//! In both cases QUIC packet authentication rejects the bytes and loss recovery resends them.

use std::sync::atomic::{AtomicU32, Ordering};

use noq_udp::RecvMeta;

/// Malformed batches tolerated on one socket before coalescing must be turned off.
/// One stray oversized datagram from the network is not enough to lose the offload.
pub const MAX_BATCH_ANOMALIES: u32 = 3;

/// Why a received batch cannot be split into the datagrams that were sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BatchAnomaly {
    /// The batch claims more bytes than its buffer holds.
    #[error("batch length exceeds the receive buffer")]
    BeyondBuffer,
    /// The batch has data but no datagram size. Splitting it would never end.
    #[error("batch has data but a zero stride")]
    ZeroStride,
    /// The datagram size exceeds the batch, so bytes are missing.
    #[error("batch is shorter than its stride")]
    StrideBeyondLength,
    /// One datagram is larger than any the peer may send: merged without a stride.
    #[error("datagram exceeds the negotiated UDP payload limit")]
    OversizedDatagram,
}

/// Checks receive metadata and counts anomalies. The count never decreases, so
/// [`Self::tripped`] is latched.
#[derive(Debug)]
pub struct BatchDetector {
    max_datagram: Option<usize>,
    anomalies: AtomicU32,
}

impl BatchDetector {
    /// `max_datagram` is the largest UDP payload a peer may send to this socket. `None` skips
    /// that check, for sockets whose OS is trusted to report the stride.
    pub const fn new(max_datagram: Option<usize>) -> Self {
        Self {
            max_datagram,
            anomalies: AtomicU32::new(0),
        }
    }

    /// Checks one batch received into a buffer of `capacity` bytes and counts a failure.
    /// The caller must not deliver a failed batch.
    pub fn inspect(&self, meta: &RecvMeta, capacity: usize) -> Result<(), BatchAnomaly> {
        let anomaly = if meta.len > capacity {
            BatchAnomaly::BeyondBuffer
        } else if meta.stride == 0 && meta.len > 0 {
            BatchAnomaly::ZeroStride
        } else if meta.stride > meta.len {
            BatchAnomaly::StrideBeyondLength
        } else if self.max_datagram.is_some_and(|max| meta.stride > max) {
            BatchAnomaly::OversizedDatagram
        } else {
            return Ok(());
        };
        self.record();
        Err(anomaly)
    }

    /// Counts a batch that the OS itself dropped as too large for the receive buffer.
    pub fn record_truncated(&self) {
        self.record();
    }

    /// Malformed batches seen so far. Saturates.
    pub fn anomalies(&self) -> u32 {
        self.anomalies.load(Ordering::Relaxed)
    }

    /// Whether [`MAX_BATCH_ANOMALIES`] was reached. Never returns to `false`.
    pub fn tripped(&self) -> bool {
        self.anomalies() >= MAX_BATCH_ANOMALIES
    }

    fn record(&self) {
        self.anomalies
            .update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                count.saturating_add(1)
            });
    }
}

#[cfg(test)]
mod tests {
    use noq_udp::RecvMeta;

    use super::{BatchAnomaly, BatchDetector, MAX_BATCH_ANOMALIES};

    const LIMIT: usize = 1472;
    const CAPACITY: usize = LIMIT * 64;

    fn meta(len: usize, stride: usize) -> RecvMeta {
        let mut meta = RecvMeta::default();
        meta.len = len;
        meta.stride = stride;
        meta
    }

    #[test]
    fn healthy_batches_never_trip() {
        let detector = BatchDetector::new(Some(LIMIT));
        for (len, stride) in [
            (0, 0),
            (1, 1),
            (LIMIT, LIMIT),
            // Full tail, one-byte tail, tail one byte short.
            (3 * 1200, 1200),
            (2 * 1200 + 1, 1200),
            (3 * 1200 - 1, 1200),
            (CAPACITY, LIMIT),
        ] {
            for _ in 0..=MAX_BATCH_ANOMALIES {
                assert_eq!(detector.inspect(&meta(len, stride), CAPACITY), Ok(()));
            }
        }
        assert_eq!(detector.anomalies(), 0);
        assert!(!detector.tripped());
    }

    #[test]
    fn each_malformed_shape_is_rejected_and_counted() {
        let detector = BatchDetector::new(Some(LIMIT));
        for (index, (len, stride, expected)) in (1..).zip([
            (CAPACITY + 1, 1200, BatchAnomaly::BeyondBuffer),
            (1, 0, BatchAnomaly::ZeroStride),
            (1199, 1200, BatchAnomaly::StrideBeyondLength),
            (0, 1200, BatchAnomaly::StrideBeyondLength),
            (LIMIT + 1, LIMIT + 1, BatchAnomaly::OversizedDatagram),
            // Sizes reported in quinn#2041: two and three merged 1270-byte datagrams.
            (2540, 2540, BatchAnomaly::OversizedDatagram),
            (3810, 3810, BatchAnomaly::OversizedDatagram),
            (3 * 2540, 2540, BatchAnomaly::OversizedDatagram),
        ]) {
            assert_eq!(
                detector.inspect(&meta(len, stride), CAPACITY),
                Err(expected),
                "len={len} stride={stride}"
            );
            assert_eq!(detector.anomalies(), index);
        }
    }

    #[test]
    fn trips_at_the_threshold_and_stays_tripped() {
        let detector = BatchDetector::new(Some(LIMIT));
        for _ in 1..MAX_BATCH_ANOMALIES {
            assert!(detector.inspect(&meta(2540, 2540), CAPACITY).is_err());
            // A healthy batch in between must not hide an intermittent fault.
            assert_eq!(detector.inspect(&meta(2400, 1200), CAPACITY), Ok(()));
            assert!(!detector.tripped());
        }
        detector.record_truncated();
        assert!(detector.tripped());
        for _ in 0..100 {
            assert_eq!(detector.inspect(&meta(2400, 1200), CAPACITY), Ok(()));
        }
        assert!(detector.tripped());
        assert_eq!(detector.anomalies(), MAX_BATCH_ANOMALIES);
    }

    #[test]
    fn without_a_limit_only_impossible_metadata_is_rejected() {
        let detector = BatchDetector::new(None);
        assert_eq!(detector.inspect(&meta(9000, 9000), CAPACITY), Ok(()));
        assert_eq!(
            detector.inspect(&meta(9000, 0), CAPACITY),
            Err(BatchAnomaly::ZeroStride)
        );
    }
}
