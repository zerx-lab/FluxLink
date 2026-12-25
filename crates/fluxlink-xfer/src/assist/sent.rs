use std::sync::atomic::{AtomicU64, Ordering};

/// Payload that has left this end, over all replies of a session.
///
/// A write only fills the send buffer, and a reset discards what is still in there. QUIC does
/// not tell how much that was. But no payload can have left beyond the bytes of all packets, so
/// the smaller of the two totals is used. It is never less than what the peer has received.
/// After a reset it can be too high by as much as headers and retransmissions take, at most by
/// what was discarded.
#[derive(Debug)]
pub(super) struct Sent {
    /// Bytes of all packets before the first reply.
    start: u64,
    written: AtomicU64,
    counted: AtomicU64,
}

impl Sent {
    pub(super) const fn new(on_wire: u64) -> Self {
        Self {
            start: on_wire,
            written: AtomicU64::new(0),
            counted: AtomicU64::new(0),
        }
    }

    /// Call this before the write, or a peer could verify bytes that are not counted yet.
    pub(super) fn write(&self, bytes: u64) {
        self.written.fetch_add(bytes, Ordering::Relaxed);
    }

    /// What to add to the receipt, given the bytes of all packets so far. Final once every
    /// reply has been delivered or reset.
    pub(super) fn settle(&self, on_wire: u64) -> u64 {
        let on_wire = on_wire.saturating_sub(self.start);
        let total = self.written.load(Ordering::Relaxed).min(on_wire);
        let before = self.counted.fetch_max(total, Ordering::Relaxed);
        total.saturating_sub(before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_can_have_left_is_counted_and_only_once() {
        let sent = Sent::new(5_000);
        sent.write(1_000);
        assert_eq!(sent.settle(5_000), 0, "still in the buffer");
        assert_eq!(sent.settle(5_400), 400);
        assert_eq!(sent.settle(5_400), 0);
        assert_eq!(sent.settle(6_100), 600, "headers are no payload");
        // A reset discards most of this. A later reply is delivered.
        sent.write(1_000_000);
        assert_eq!(sent.settle(6_300), 300);
        sent.write(2_000);
        assert_eq!(sent.settle(8_400), 2_100);
    }
}
