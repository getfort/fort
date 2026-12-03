//! Verification ownership is bound to one registry insertion, so a retired target's
//! outstanding read can never complete the read of a later registration of the same identity.
//! A new episode also starts its Stop retries afresh.
use super::tests::{identity, observation, observation_for_ready};
use super::*;

#[test]
fn rtm_003_retired_read_owner_cannot_complete_a_reregistered_targets_read() {
    // contract: RTM-003
    // contract: ENF-011
    let mut r = Registry::default();
    let key = identity().key();
    r.register(identity());
    let t = r.targets.get_mut(&key).unwrap();
    let stale = t.begin_read().unwrap();
    // Rearm while that read is still outstanding, then finish a newer absent read.
    t.rearm();
    let newer = t.begin_read().unwrap();
    assert!(t.complete_read(&newer, Ok(None)));
    let candidate = r.targets[&key].candidate(&key).unwrap();
    assert!(r.retire(&candidate));
    // The same identity is registered again: epochs and serial start over.
    r.register(identity());
    let t = r.targets.get_mut(&key).unwrap();
    let current = t.begin_read().unwrap();
    assert_ne!(
        current, stale,
        "a new registration never reuses an old owner"
    );
    let late = Ok(Some(observation_for_ready(&identity())));
    assert!(!t.complete_read(&stale, late), "the stale reply is refused");
    assert_eq!(
        t.reading.as_ref(),
        Some(&current),
        "the current read keeps its owner"
    );
    assert!(t.proof.is_none(), "a stale reply grants no proof");
}

#[test]
fn stp_006_settled_target_up_again_drops_the_stop_backoff() {
    // contract: STP-006
    // After failed Stops the next one may be 30 s away; once the target settles down and then
    // runs again, that is a new episode, and its first Stop is due at once (gate 3 at 496ebe5).
    let mut t = Target::new(identity());
    t.cause = Some(Cause::Switch(None));
    t.rearm();
    t.backoff = Duration::from_secs(30);
    t.next_stop = Instant::now() + Duration::from_secs(30);
    t.observe(Some(&observation(&t.identity, SandboxPhase::Stopped)));
    t.observe(Some(&observation(&t.identity, SandboxPhase::Ready)));
    assert!(t.backoff.is_zero(), "the old failures' backoff is gone");
    assert!(
        t.next_stop <= Instant::now(),
        "the new episode's Stop is due now"
    );
}
