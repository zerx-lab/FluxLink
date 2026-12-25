use std::sync::{Arc, Mutex, PoisonError, Weak};

use fluxlink_proto::assist::ResourceHash;
use fluxlink_proto::ticket::PeerId;

use crate::stream;

/// Shared by requesters, each with several files. The rule is that of [`stream::Budget`].
type Budget = stream::Budget<PeerId, ResourceHash>;
type Share<'b> = stream::Reservation<'b, PeerId, ResourceHash>;

/// Memory of a helper. One half is for replies and the other for what origins read ahead. So
/// no amount of read-ahead keeps another reply from starting.
#[derive(Debug)]
pub(super) struct Memory {
    replies: Budget,
    ahead: Budget,
}

impl Memory {
    pub(super) const fn new(limit: u64) -> Self {
        Self {
            replies: Budget::new(limit / 2),
            ahead: Budget::new(limit / 2),
        }
    }

    /// Reservations beyond a lower limit stay valid until they are dropped.
    pub(super) fn set_limit(&self, limit: u64) {
        self.replies.set_limit(limit / 2);
        self.ahead.set_limit(limit / 2);
    }

    pub(super) fn read_ahead(
        &self,
        peer: PeerId,
        resource: ResourceHash,
        bytes: u64,
    ) -> Option<Reservation<'_>> {
        let share = self.ahead.reserve(peer, resource, bytes)?;
        Some(Reservation { _share: share })
    }
}

/// Part of the memory for read-ahead. Dropping it returns the bytes.
#[derive(Debug)]
#[must_use = "dropping the reservation returns the bytes at once"]
pub struct Reservation<'b> {
    _share: Share<'b>,
}

/// Replies that the first share of a session covers: the current one, and the next one, which a
/// requester asks for before the current one has ended.
const COVERED: usize = 2;

/// The memory of one serving session. Its replies share the send buffer of the connection.
#[derive(Debug)]
pub(super) struct SessionMemory<'b> {
    memory: &'b Memory,
    peer: PeerId,
    resource: ResourceHash,
    buffer_len: u64,
    first: Mutex<Weak<First<'b>>>,
}

/// The send buffer and [`COVERED`] replies, for as long as the session has any reply.
#[derive(Debug)]
pub(super) struct First<'b> {
    _share: Share<'b>,
    /// One more reference for each covered reply in progress.
    covered: Arc<()>,
}

/// The memory of one reply in progress.
#[derive(Debug)]
#[must_use = "dropping this returns the memory at once"]
pub(super) struct Held<'b> {
    first: Arc<First<'b>>,
    _covered: Option<Arc<()>>,
    _further: Option<Share<'b>>,
}

impl<'b> Held<'b> {
    /// Call this before FIN, when the send buffer has the rest of the reply. The requester can
    /// ask for more as soon as it has FIN, before this end learns of that, and the next reply
    /// needs the room then. Keep the result until the reply is delivered.
    pub(super) fn into_buffer(self) -> Arc<First<'b>> {
        self.first
    }
}

impl<'b> SessionMemory<'b> {
    pub(super) const fn new(
        memory: &'b Memory,
        peer: PeerId,
        resource: ResourceHash,
        buffer_len: u64,
    ) -> Self {
        Self {
            memory,
            peer,
            resource,
            buffer_len,
            first: Mutex::new(Weak::new()),
        }
    }

    /// Takes `bytes` for one more reply. The first one also takes the send buffer and the other
    /// covered replies, in one step: the rule prefers the first reservation for a file, and only
    /// that. With many files, a later one would be refused.
    pub(super) fn admit(&self, bytes: u64) -> Option<Held<'b>> {
        let reserve = |bytes| {
            let replies = &self.memory.replies;
            replies.reserve(self.peer, self.resource, bytes)
        };
        let mut first = self.first.lock().unwrap_or_else(PoisonError::into_inner);
        let shared = if let Some(shared) = first.upgrade() {
            shared
        } else {
            let replies = bytes.saturating_mul(COVERED as u64);
            let shared = Arc::new(First {
                _share: reserve(self.buffer_len.saturating_add(replies))?,
                covered: Arc::new(()),
            });
            *first = Arc::downgrade(&shared);
            shared
        };
        // The count includes the reference in `First`.
        let (covered, further) = if Arc::strong_count(&shared.covered) <= COVERED {
            (Some(Arc::clone(&shared.covered)), None)
        } else {
            (None, Some(reserve(bytes)?))
        };
        Some(Held {
            first: shared,
            _covered: covered,
            _further: further,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const REPLY: u64 = MIB / 4;
    const PEER: PeerId = PeerId([1; 32]);

    fn file(number: u8) -> Result<ResourceHash, fluxlink_proto::ProtoError> {
        ResourceHash::new([number; 32])
    }

    /// As a host reads ahead: until nothing more is granted.
    fn read_ahead(memory: &Memory, file: ResourceHash) -> Vec<Reservation<'_>> {
        std::iter::from_fn(|| memory.read_ahead(PEER, file, MIB)).collect()
    }

    #[test]
    fn read_ahead_of_one_file_keeps_no_other_file_from_starting()
    -> Result<(), Box<dyn std::error::Error>> {
        let memory = Memory::new(crate::assist::DEFAULT_MEMORY_BUDGET);
        let mut ahead = read_ahead(&memory, file(1)?);
        assert_eq!(ahead.len(), 64, "MiB for a single file");
        let mut held = Vec::new();
        for number in 1..=50 {
            let session = SessionMemory::new(&memory, PEER, file(number)?, MIB);
            let first = session.admit(REPLY);
            assert!(first.is_some(), "file {number} does not start");
            held.extend(first);
            ahead.extend(read_ahead(&memory, file(number)?));
        }
        // Another requester starts as well.
        let other = SessionMemory::new(&memory, PeerId([2; 32]), file(1)?, MIB);
        assert!(other.admit(REPLY).is_some());
        Ok(())
    }

    #[test]
    fn sixty_files_of_one_requester_always_have_their_next_reply()
    -> Result<(), Box<dyn std::error::Error>> {
        let memory = Memory::new(crate::assist::DEFAULT_MEMORY_BUDGET);
        let mut sessions = Vec::new();
        for number in 1..=60 {
            sessions.push(SessionMemory::new(&memory, PEER, file(number)?, MIB));
        }
        let one_each = || {
            let replies = sessions.iter().map(|session| session.admit(REPLY));
            replies.collect::<Option<Vec<_>>>()
        };
        let first = one_each().ok_or("a file does not start")?;
        let second = one_each().ok_or("a next reply is refused")?;
        // The requester has the first replies, but their acknowledgements are still on the way.
        let delivering: Vec<_> = first.into_iter().map(Held::into_buffer).collect();
        let third = one_each().ok_or("a reply waits for an acknowledgement")?;

        let other = SessionMemory::new(&memory, PeerId([2; 32]), file(1)?, MIB);
        assert!(other.admit(REPLY).is_some(), "another requester starts");
        drop((second, delivering, third));
        Ok(())
    }

    #[test]
    fn replies_of_one_session_share_its_send_buffer() -> Result<(), Box<dyn std::error::Error>> {
        // Room for the first share of one session.
        let memory = Memory::new(2 * (10 * MIB + 2 * REPLY));
        let session = || Ok::<_, Box<dyn std::error::Error>>((file(1)?, 10 * MIB));
        let (resource, buffer) = session()?;
        let other = SessionMemory::new(&memory, PeerId([2; 32]), resource, buffer);
        {
            let running = SessionMemory::new(&memory, PeerId([3; 32]), resource, buffer);
            let first = running.admit(REPLY);
            assert!(first.is_some());
            assert!(other.admit(REPLY).is_none(), "no room for another buffer");
        }
        assert!(other.admit(REPLY).is_some(), "everything came back");

        let memory = Memory::new(100 * MIB);
        let running = SessionMemory::new(&memory, PEER, resource, buffer);
        let first = running.admit(REPLY);
        let second = running.admit(REPLY);
        assert!(first.is_some() && second.is_some());
        let left = |bytes| {
            let peer = PeerId([4; 32]);
            memory.replies.reserve(peer, resource, bytes).is_some()
        };
        let rest = 50 * MIB - buffer - 2 * REPLY;
        assert!(left(rest) && !left(rest + 1), "one buffer for both");
        let third = running.admit(REPLY);
        assert!(third.is_some());
        let less = rest - REPLY;
        assert!(left(less) && !left(less + 1), "only a third one takes more");

        let delivering = first.map(Held::into_buffer);
        let fourth = running.admit(REPLY);
        assert!(fourth.is_some());
        assert!(left(less), "it takes the place of the first one");
        drop((second, third, fourth));
        assert!(left(rest) && !left(rest + 1), "the buffer is still in use");
        drop(delivering);
        assert!(left(50 * MIB));
        Ok(())
    }
}
