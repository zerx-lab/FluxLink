use std::future::poll_fn;
use std::mem;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

/// Any number of futures that run within the task of their owner, so they can borrow from it.
/// A wakeup polls only the futures that it concerns, in turn. Dropping the crowd cancels all.
pub(super) struct Crowd<F> {
    /// By index. Finished ones leave a gap.
    members: Vec<Option<Member<F>>>,
    gaps: Vec<usize>,
    queue: Arc<Queue>,
    /// Members of the current round. Empty between polls, kept for its allocation.
    round: Vec<usize>,
}

struct Member<F> {
    future: Pin<Box<F>>,
    signal: Arc<Signal>,
    waker: Waker,
}

#[derive(Default)]
struct Queue(Mutex<Woken>);

#[derive(Default)]
struct Woken {
    members: Vec<usize>,
    /// Wakes the owner. Taken by the first wakeup after each poll.
    owner: Option<Waker>,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Woken> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A waker can outlive its member. It then causes one needless poll of the next member with
/// the same index.
struct Signal {
    index: usize,
    queued: AtomicBool,
    queue: Arc<Queue>,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let owner = {
            let mut woken = self.queue.lock();
            woken.members.push(self.index);
            woken.owner.take()
        };
        if let Some(owner) = owner {
            owner.wake();
        }
    }
}

impl<F: Future<Output = ()>> Crowd<F> {
    pub(super) fn new() -> Self {
        Self {
            members: Vec::new(),
            gaps: Vec::new(),
            queue: Arc::default(),
            round: Vec::new(),
        }
    }

    /// The future runs whenever [`Self::finished`] is polled.
    pub(super) fn push(&mut self, future: F) {
        let index = self.gaps.pop().unwrap_or_else(|| {
            self.members.push(None);
            self.members.len().saturating_sub(1)
        });
        let signal = Arc::new(Signal {
            index,
            queued: AtomicBool::new(false),
            queue: Arc::clone(&self.queue),
        });
        signal.wake_by_ref();
        if let Some(gap) = self.members.get_mut(index) {
            *gap = Some(Member {
                future: Box::pin(future),
                waker: Waker::from(Arc::clone(&signal)),
                signal,
            });
        }
    }

    /// Waits until at least one member has finished, for ever if there is none. Cancelling this
    /// only pauses the members.
    pub(super) async fn finished(&mut self) {
        poll_fn(|cx| self.poll_finished(cx)).await;
    }

    fn poll_finished(&mut self, cx: &Context<'_>) -> Poll<()> {
        {
            let mut woken = self.queue.lock();
            woken.owner = Some(cx.waker().clone());
            mem::swap(&mut woken.members, &mut self.round);
        }
        let mut finished = Poll::Pending;
        // A member that wakes itself has its next turn after the others and after the owner.
        for index in self.round.drain(..) {
            let Some(place) = self.members.get_mut(index) else {
                continue;
            };
            let Some(member) = place else {
                continue;
            };
            // Before the poll, so that a wakeup during it counts. A swap, not a store, to see
            // everything that happened before the last wakeup.
            member.signal.queued.swap(false, Ordering::AcqRel);
            let mut cx = Context::from_waker(&member.waker);
            if member.future.as_mut().poll(&mut cx).is_ready() {
                *place = None;
                self.gaps.push(index);
                finished = Poll::Ready(());
            }
        }
        finished
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tokio::sync::oneshot;
    use tokio::task::yield_now;

    use super::*;

    async fn counted(polls: &Cell<usize>, mut trigger: oneshot::Receiver<()>) {
        poll_fn(|cx| {
            polls.set(polls.get().saturating_add(1));
            Pin::new(&mut trigger).poll(cx).map(|_| ())
        })
        .await;
    }

    /// Without a runtime, whose budget would cut a long round short.
    #[test]
    fn a_wakeup_polls_only_its_own_member() -> Result<(), Box<dyn std::error::Error>> {
        const MEMBERS: usize = 300;
        let polls = Cell::new(0_usize);
        let mut crowd = Crowd::new();
        let mut triggers = Vec::new();
        for _ in 0..MEMBERS {
            let (trigger, triggered) = oneshot::channel();
            triggers.push(trigger);
            crowd.push(counted(&polls, triggered));
        }
        let cx = Context::from_waker(Waker::noop());
        assert!(crowd.poll_finished(&cx).is_pending());
        assert_eq!(polls.get(), MEMBERS);

        let last = triggers.pop().ok_or("no trigger")?;
        last.send(()).map_err(|()| "member is gone")?;
        assert!(crowd.poll_finished(&cx).is_ready());
        assert_eq!(polls.get(), MEMBERS.saturating_add(1));

        // The place of a finished member is used again.
        let (trigger, triggered) = oneshot::channel();
        crowd.push(counted(&polls, triggered));
        assert!(crowd.poll_finished(&cx).is_pending());
        drop(trigger);
        assert!(crowd.poll_finished(&cx).is_ready());
        assert_eq!(crowd.members.len(), MEMBERS);

        drop(triggers);
        assert!(crowd.poll_finished(&cx).is_ready());
        assert_eq!(crowd.gaps.len(), MEMBERS);
        Ok(())
    }

    #[tokio::test]
    async fn a_busy_member_does_not_hold_up_others() {
        let turns = Cell::new(0_u32);
        let mut crowd = Crowd::new();
        for rounds in [1_000_u32, 1] {
            let turns = &turns;
            crowd.push(async move {
                for _ in 0..rounds {
                    turns.set(turns.get().saturating_add(1));
                    yield_now().await;
                }
            });
        }
        crowd.finished().await;
        assert!(turns.get() < 10, "{} turns", turns.get());
        assert_eq!(crowd.gaps.len(), 1);
        crowd.finished().await;
        assert_eq!(crowd.gaps.len(), 2);
        assert_eq!(turns.get(), 1_001);
    }
}
