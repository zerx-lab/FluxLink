use super::*;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PEER: PeerId = PeerId([1; 32]);
const OTHER: PeerId = PeerId([2; 32]);

fn config() -> Test<NatTraversalConfig> {
    let observer = NatProbeObserver {
        address: "192.0.2.1:9".parse()?,
        public_key: PeerId([9; 32]),
    };
    let binding = LocalBinding {
        local_ip: "192.0.2.2".parse()?,
        interface_index: None,
    };
    Ok(NatTraversalConfig::new(vec![observer], binding))
}

fn traversal() -> Test<NatTraversal> {
    Ok(NatTraversal::new(config()?)?)
}

/// Lets `time` go by for everything that is stored.
fn pass(traversal: &NatTraversal, time: Duration) -> Test {
    let back = |at: &mut Option<Instant>| {
        if let Some(at) = at {
            *at = at.checked_sub(time).ok_or("the clock started too late")?;
        }
        Test::Ok(())
    };
    let mut state = traversal.lock();
    for record in state.peers.values_mut() {
        back(&mut record.until)?;
        back(&mut record.busy_until)?;
        back(&mut record.survey_until)?;
    }
    for entry in &mut state.ledger {
        back(&mut entry.ended)?;
    }
    Ok(())
}

/// The rest of the wait in seconds, rounded up.
fn wait(traversal: &NatTraversal, peer: PeerId, role: Role) -> u64 {
    traversal.wait_for(peer, role).map_or(0, |until| {
        let rest = until.saturating_duration_since(Instant::now());
        rest.as_secs()
            .saturating_add(u64::from(rest.subsec_nanos() > 0))
    })
}

fn attempt(traversal: &NatTraversal, peer: PeerId, repeat: bool) -> Test<Attempt<'_>> {
    let permit = traversal.try_acquire().ok_or("the permit is taken")?;
    Ok(permit.attempt(peer, traversal.generation(), repeat))
}

#[test]
fn a_peer_cannot_have_the_nat_measured_again_and_again() -> Test {
    let traversal = traversal()?;
    for expected in [30, 90, 270, 300, 300] {
        assert!(traversal.may_measure(PEER));
        pass(&traversal, Duration::from_secs(expected - 1))?;
        // Other records do not make this one disappear.
        drop(attempt(&traversal, OTHER, false)?);
        assert!(!traversal.may_measure(PEER));
        pass(&traversal, Duration::from_secs(1))?;
    }
    // It is no obstacle to others, nor to searches with this peer.
    assert!(traversal.may_measure(OTHER));
    assert_eq!(wait(&traversal, PEER, Role::Responder), 0);
    // Nothing is known about a new network.
    traversal.network_changed(config()?.binding);
    assert!(traversal.may_measure(PEER));
    Ok(())
}

#[test]
fn a_configuration_out_of_range_is_refused() -> Test {
    let valid = config()?;
    for min_success in [f64::NAN, -0.1, 1.1, f64::INFINITY] {
        let config = NatTraversalConfig {
            min_success,
            ..valid.clone()
        };
        assert!(NatTraversal::new(config).is_err(), "{min_success}");
    }
    let few = NatTraversalConfig {
        max_pairs: 1023,
        ..valid.clone()
    };
    assert!(NatTraversal::new(few).is_err());
    let blind = NatTraversalConfig {
        observers: Vec::new(),
        ..valid
    };
    assert!(NatTraversal::new(blind).is_err());
    let mut wildcard = config()?;
    wildcard.binding.local_ip = "0.0.0.0".parse()?;
    assert!(NatTraversal::new(wildcard).is_err());

    let one = traversal()?;
    assert_eq!(one, one.clone());
    assert_ne!(one, traversal()?);
    Ok(())
}

#[test]
fn every_attempt_with_the_permit_makes_its_peer_wait_longer() -> Test {
    let traversal = traversal()?;
    for expected in [30, 90, 270, 300, 300] {
        assert_eq!(wait(&traversal, PEER, Role::Initiator), 0);
        drop(attempt(&traversal, PEER, false)?);
        for role in [Role::Initiator, Role::Responder] {
            assert_eq!(wait(&traversal, PEER, role), expected);
        }
        pass(&traversal, Duration::from_secs(expected))?;
    }
    assert_eq!(wait(&traversal, OTHER, Role::Initiator), 0);
    // Taking the permit alone, e.g. to measure, counts for nobody.
    drop(traversal.try_acquire().ok_or("the permit is taken")?);
    assert_eq!(wait(&traversal, PEER, Role::Responder), 0);
    // Five minutes later the peer is forgotten, which any other record shows.
    pass(&traversal, FORGET)?;
    drop(attempt(&traversal, OTHER, false)?);
    assert_eq!(traversal.lock().peers.len(), 1);
    drop(attempt(&traversal, PEER, false)?);
    assert_eq!(wait(&traversal, PEER, Role::Responder), 30);
    Ok(())
}

#[test]
fn a_later_round_restarts_the_wait_without_raising_it() -> Test {
    let traversal = traversal()?;
    drop(attempt(&traversal, PEER, false)?);
    pass(&traversal, Duration::from_secs(20))?;
    assert_eq!(wait(&traversal, PEER, Role::Responder), 10);
    drop(attempt(&traversal, PEER, true)?);
    assert_eq!(wait(&traversal, PEER, Role::Responder), 30);
    Ok(())
}

#[test]
fn a_prompt_refusal_only_delays_own_attempts() -> Test {
    let traversal = traversal()?;
    for (low, high) in [(5, 11), (10, 21), (20, 41), (40, 60), (60, 60)] {
        attempt(&traversal, PEER, false)?.was_refused();
        let busy = wait(&traversal, PEER, Role::Initiator);
        assert!((low..=high).contains(&busy), "{busy} not in {low}..={high}");
        assert_eq!(wait(&traversal, PEER, Role::Responder), 0);
    }
    // It also keeps the record alive.
    drop(attempt(&traversal, PEER, false)?);
    pass(&traversal, Duration::from_secs(320))?;
    traversal.note_busy(PEER);
    pass(&traversal, Duration::from_secs(120))?;
    drop(attempt(&traversal, OTHER, false)?);
    drop(attempt(&traversal, PEER, false)?);
    assert_eq!(wait(&traversal, PEER, Role::Responder), 90);
    Ok(())
}

#[test]
fn a_network_change_forgets_all_waits_even_of_an_attempt_that_it_cancels() -> Test {
    let traversal = traversal()?;
    drop(attempt(&traversal, OTHER, false)?);
    let cancelled = attempt(&traversal, PEER, false)?;
    let binding = LocalBinding {
        local_ip: "192.0.2.3".parse()?,
        interface_index: Some(7),
    };
    traversal.network_changed(binding);
    drop(cancelled);
    for peer in [PEER, OTHER] {
        assert_eq!(wait(&traversal, peer, Role::Initiator), 0);
    }
    // The same if it gets the permit only after the change.
    let permit = traversal.try_acquire().ok_or("the permit is taken")?;
    drop(permit.attempt(PEER, 0, false));
    assert_eq!(wait(&traversal, PEER, Role::Responder), 0);
    assert_eq!(traversal.local_ip(), binding.local_ip);
    assert_eq!(traversal.generation(), 1);
    Ok(())
}

#[tokio::test]
async fn one_permit_goes_to_those_who_wait_before_those_who_only_try() -> Test {
    let traversal = traversal()?;
    let held = traversal.acquire().await?;
    assert!(traversal.try_acquire().is_none());
    let mut waiting = std::pin::pin!(traversal.acquire());
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx)));
    assert!(first.await.is_pending());
    drop(held);
    assert!(traversal.try_acquire().is_none());
    drop(waiting.await?);
    assert!(traversal.try_acquire().is_some());
    Ok(())
}

#[test]
fn peers_can_use_only_half_of_the_ledger() -> Test {
    let traversal = traversal()?;
    let quarter = traversal.max_attempt();
    assert_eq!(quarter, 4096);
    let spend = |pairs, role| {
        let mut reservation = traversal.reserve(pairs, role)?;
        reservation.spend();
        Some(())
    };
    // A small attempt does not keep a full one out.
    assert!(spend(1, Role::Responder).is_some());
    assert!(spend(quarter, Role::Responder).is_some());
    assert!(spend(quarter, Role::Responder).is_none());
    assert!(spend(quarter - MIN_ENTRY, Role::Responder).is_some());
    assert!(spend(1, Role::Responder).is_none());
    for _ in 0..2 {
        assert!(spend(quarter, Role::Initiator).is_some());
    }
    assert!(spend(1, Role::Initiator).is_none());
    pass(&traversal, LEDGER_SPAN)?;
    assert!(spend(quarter, Role::Responder).is_some());
    Ok(())
}

#[test]
fn an_unused_reservation_is_given_back() -> Test {
    let traversal = traversal()?;
    let all = usize::from(NatTraversalConfig::DEFAULT_MAX_PAIRS);
    let reservation = traversal.reserve(all, Role::Initiator);
    assert!(traversal.reserve(1, Role::Initiator).is_none());
    drop(reservation);
    let mut used = traversal.reserve(all, Role::Initiator).ok_or("no room")?;
    used.spend();
    // A running search counts for as long as it runs.
    pass(&traversal, LEDGER_SPAN)?;
    assert!(traversal.reserve(1, Role::Initiator).is_none());
    drop(used);
    assert!(traversal.reserve(1, Role::Initiator).is_none());
    pass(&traversal, LEDGER_SPAN)?;
    assert!(traversal.reserve(1, Role::Initiator).is_some());
    Ok(())
}

#[test]
fn a_profile_is_complete_once_it_tells_how_ports_are_chosen() {
    let profile = |mapping, allocation| Profile {
        mapping,
        filtering: NatFinding::Unknown,
        allocation,
    };
    let random = NatFinding::Observed(PortAllocation::FullRandom);
    let moving = NatFinding::Observed(MappingBehavior::Apdm);
    let stable = NatFinding::Observed(MappingBehavior::Eim);
    assert!(profile(stable, NatFinding::Unknown).is_complete());
    assert!(profile(moving, random.clone()).is_complete());
    assert!(!profile(moving, NatFinding::Unknown).is_complete());
    assert!(!profile(NatFinding::Unknown, random).is_complete());
}
