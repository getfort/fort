// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fort_core::ReasonCode;
use fort_core::attest::{AllowClaims, DenyStamp, JsonRpcIds};
use fort_core::ids::{AgentId, Generation};

use super::*;

const PAST: Duration = Duration::from_secs(30);
const FUTURE: Duration = Duration::from_secs(5);

fn did(n: u128) -> DecisionId {
    DecisionId::from_ulid(ulid::Ulid(n))
}

fn allow(n: u128, ts: i64) -> Verified {
    Verified::Allow(AllowClaims {
        did: did(n),
        ts,
        sid: SandboxId::new("s").unwrap(),
        aid: AgentId::from_ulid(ulid::Ulid(1)),
        generation: Generation::FIRST,
        x: None,
    })
}

fn deny(n: u128, sid: &str) -> Verified {
    Verified::HandshakeDenial(DenyStamp {
        did: did(n),
        ts: 100,
        sid: SandboxId::new(sid).unwrap(),
        rc: ReasonCode::new("arc_stop_agent").unwrap(),
        ids: JsonRpcIds::Null,
    })
}

fn cache(capacity: u64) -> Inner {
    let cfg = Config {
        capacity,
        past: PAST,
        future: FUTURE,
    };
    Inner::new(cfg, Marks::EMPTY, 0, i64::MIN)
}

fn wall(secs: i64) -> TimestampMs {
    TimestampMs::from_millis(secs * 1000)
}

fn mono(secs: u64) -> MonotonicInstant {
    MonotonicInstant(secs * 1_000_000_000)
}

/// What `ReplayCache::admit` does, with a writer that always reports what it was asked for.
fn admit(c: &mut Inner, v: &Verified, w: i64, m: u64) -> Result<(), RelayError> {
    c.fresh(v, wall(w), mono(m))?;
    let plan = c.lookup(v)?;
    let durable = plan.write.unwrap_or(c.durable());
    c.commit(plan, durable, mono(m))
}

#[test]
fn replay_capacity_and_expiry() {
    let mut c = cache(2);
    admit(&mut c, &allow(1, 100), 100, 0).unwrap();
    assert_eq!(
        admit(&mut c, &allow(1, 100), 100, 0),
        Err(RelayError::AttestReplay)
    );
    admit(&mut c, &allow(2, 100), 100, 0).unwrap();
    assert_eq!(admit(&mut c, &allow(3, 100), 100, 0), Err(RelayError::Busy));
    // Wall expiry is ts + 30 s + 5 s = 135 s, the monotonic hold 40 s: at 135 s and 40 s of
    // monotonic time both are gone.
    admit(&mut c, &allow(3, 134), 135, 40).unwrap();
    assert_eq!(c.len(), 1);
}

#[test]
fn replay_same_second_entries_all_expire() {
    let mut c = cache(1_000);
    for n in 0..1_000 {
        admit(&mut c, &allow(n, 100), 100, 0).unwrap();
    }
    assert_eq!(
        admit(&mut c, &allow(5_000, 100), 100, 0),
        Err(RelayError::Busy)
    );
    admit(&mut c, &allow(5_001, 200), 200, 100).unwrap();
    assert_eq!(
        c.len(),
        1,
        "every same-second id expired and freed its slot"
    );
}

#[test]
fn replay_deny_cap_is_per_sandbox() {
    let mut c = cache(1);
    for n in 0..u128::from(DENY_PER_SANDBOX) {
        admit(&mut c, &deny(n, "x"), 100, 0).unwrap();
    }
    assert_eq!(
        admit(&mut c, &deny(500, "x"), 100, 0),
        Err(RelayError::Busy)
    );
    admit(&mut c, &deny(501, "y"), 100, 0).unwrap();
    admit(&mut c, &allow(502, 100), 100, 0).unwrap();
    // A deny id is single-use across both caches.
    assert_eq!(
        admit(&mut c, &allow(0, 100), 100, 0),
        Err(RelayError::AttestReplay)
    );
}

// contract: TLH-006 (the monotonic hold alone: a wall clock stepped an hour forward and back
// cannot make a used id acceptable again)
#[test]
fn tlh_006_replay_survives_clock_step_forward_then_back() {
    let mut c = cache(10);
    admit(&mut c, &allow(1, 100), 100, 0).unwrap();
    // The wall reading jumps an hour forward while only 1 s of monotonic time passes: the sweep
    // that runs finds the wall expiry passed but the hold not over, and keeps the id.
    admit(&mut c, &allow(2, 3_700), 3_700, 1).unwrap();
    assert_eq!(c.len(), 2);
    // The raw reading steps back inside the window (the cache is fed raw readings here; the
    // handler's `eff_now` is tested at the relay): the id is still there.
    let mut raw = cache(10);
    admit(&mut raw, &allow(1, 100), 100, 0).unwrap();
    raw.sweep(TimestampMs::from_millis(3_700_000), mono(1));
    assert_eq!(
        admit(&mut raw, &allow(1, 100), 100, 2),
        Err(RelayError::AttestReplay),
        "the wall clock stepped back inside the window: still a replay"
    );
}

// contract: TLH-006 (an id is dropped only when its wall expiry and its monotonic hold have
// both passed)
#[test]
fn tlh_006_replay_kept_until_wall_and_monotonic_both_pass() {
    let hold = 40; // past + future + margin
    // Wall expired (135 s), hold not over: held.
    let mut c = cache(1);
    admit(&mut c, &allow(1, 100), 100, 0).unwrap();
    c.sweep(wall(135), mono(hold - 1));
    assert_eq!(c.len(), 1, "wall expired, hold not over");
    // The hold over a moment later: now both have passed.
    c.sweep(wall(135), mono(hold));
    assert_eq!(c.len(), 0);
    // Hold over (40 s), wall not expired (134 s): held in stage 2, until the wall passes.
    let mut c = cache(1);
    admit(&mut c, &allow(1, 100), 100, 0).unwrap();
    c.sweep(wall(134), mono(hold));
    assert_eq!(c.len(), 1, "hold over, wall not expired");
    assert_eq!(
        admit(&mut c, &allow(2, 134), 134, hold),
        Err(RelayError::Busy),
        "its capacity slot is still taken"
    );
    c.sweep(wall(135), mono(hold));
    assert_eq!(c.len(), 0, "both passed: dropped");
    admit(&mut c, &allow(2, 135), 135, hold).unwrap();
}

// contract: TLH-006 (the upper bound of freshness is the real clock, the lower bound the
// high-water mark)
#[test]
fn tlh_006_upper_bound_uses_the_wall_clock() {
    let mut c = cache(10);
    // The high-water mark reaches 110 s, then the wall clock reads 100 s.
    admit(&mut c, &allow(1, 110), 110, 0).unwrap();
    assert_eq!(
        admit(&mut c, &allow(2, 110), 100, 1),
        Err(RelayError::AttestStale),
        "dated 110 at a wall clock of 100: beyond wall + 5"
    );
    admit(&mut c, &allow(3, 105), 100, 2).unwrap();
}

// contract: TLH-006 (a wall clock stepped back is absorbed up to max_skew_past, then refused
// until it catches up; the mark never moves back)
#[test]
fn tlh_006_fresh_calls_refused_until_clock_catches_up() {
    let mut c = cache(10);
    admit(&mut c, &allow(1, 1_000), 1_000, 0).unwrap();
    // 10 s behind: a stamp made at the stepped-back time is within `eff_now - 30`.
    admit(&mut c, &allow(2, 990), 990, 1).unwrap();
    // 100 s behind: stale.
    assert_eq!(
        admit(&mut c, &allow(3, 900), 900, 2),
        Err(RelayError::AttestStale)
    );
    // 31 s behind: stale; 30 s: the edge, accepted.
    assert_eq!(
        admit(&mut c, &allow(4, 969), 969, 3),
        Err(RelayError::AttestStale)
    );
    admit(&mut c, &allow(5, 970), 970, 4).unwrap();
    // Caught up: accepted.
    admit(&mut c, &allow(6, 1_001), 1_001, 5).unwrap();
    assert!(c.high_water_ms >= 1_001_000, "the mark never moved back");
}

// contract: TLH-006 (the start guard: nothing at or below it is accepted)
#[test]
fn tlh_006_start_guard_edges() {
    let cfg = Config {
        capacity: 10,
        past: PAST,
        future: FUTURE,
    };
    let guard = 105;
    let mut c = Inner::new(cfg, Marks::EMPTY, 100_000, guard);
    assert_eq!(
        admit(&mut c, &allow(1, guard), 105, 0),
        Err(RelayError::AttestStale)
    );
    admit(&mut c, &allow(2, guard + 1), 106, 0).unwrap();
}

// contract: TLH-006 (the horizon is raised before a stamp above it is accepted, and only then)
#[test]
fn tlh_006_horizon_plan() {
    let mut c = cache(10);
    c.fresh(&allow(1, 100), wall(100), mono(0)).unwrap();
    let plan = c.lookup(&allow(1, 100)).unwrap();
    assert_eq!(plan.write.map(|m| m.horizon), Some(102));
    c.commit(
        plan,
        Marks {
            wall_ms: 100_000,
            horizon: 102,
        },
        mono(0),
    )
    .unwrap();
    // ts at or below the horizon, wall mark not due: nothing to write.
    c.fresh(&allow(2, 102), wall(100), mono(0)).unwrap();
    assert_eq!(c.lookup(&allow(2, 102)).unwrap().write, None);
    // Above it: written again, with the wall mark.
    c.fresh(&allow(3, 103), wall(103), mono(0)).unwrap();
    let w = c.lookup(&allow(3, 103)).unwrap().write.unwrap();
    assert_eq!((w.horizon, w.wall_ms), (105, 103_000));
    // A reported horizon below the stamp refuses it.
    let plan = c.lookup(&allow(3, 103)).unwrap();
    assert_eq!(c.commit(plan, Marks::EMPTY, mono(0)), Err(RelayError::Busy));
}
