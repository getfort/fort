use super::*;

fn id(n: u8) -> PrincipalId {
    PrincipalId::from_ulid(ulid::Ulid::from_bytes([n; 16]))
}

const EXP: TimestampMs = TimestampMs::from_millis(10_000_000);
const WALL: TimestampMs = TimestampMs::from_millis(1_000);
const T0: MonotonicInstant = MonotonicInstant(0);

fn at(secs: u64) -> MonotonicInstant {
    T0.saturating_add(Duration::from_secs(secs))
}

#[test]
fn cache_good_until_earlier_of_exp_and_300s() {
    let c = VerifiedCache::default();
    let k = TokenKey::of("t1");
    c.remember(k, id(1), EXP, T0, c.begin());
    assert_eq!(c.get(k, WALL, at(299)), Some(id(1)));
    assert_eq!(
        c.get(k, WALL, at(300)),
        None,
        "300 s after the store lookup"
    );
    // A later lookup restarts the 300 s.
    c.remember(k, id(1), EXP, at(400), c.begin());
    assert_eq!(c.get(k, WALL, at(650)), Some(id(1)));
    // The token's own expiry wins when it is earlier.
    assert_eq!(c.get(k, EXP, at(401)), None);
    assert_eq!(c.get(TokenKey::of("other"), WALL, at(401)), None);
}

#[test]
fn cache_forget_drops_and_blocks_lookups_in_flight() {
    let c = VerifiedCache::default();
    let (a, b) = (TokenKey::of("a1"), TokenKey::of("a2"));
    c.remember(a, id(1), EXP, T0, c.begin());
    c.remember(b, id(1), EXP, T0, c.begin());
    c.remember(TokenKey::of("bob"), id(2), EXP, T0, c.begin());
    let in_flight = c.begin();
    c.forget(id(1));
    assert_eq!(c.get(a, WALL, T0), None);
    assert_eq!(c.get(b, WALL, T0), None);
    assert_eq!(c.get(TokenKey::of("bob"), WALL, T0), Some(id(2)));
    // A lookup that started before the disable cannot bring the entry back.
    c.remember(a, id(1), EXP, T0, in_flight);
    assert_eq!(c.get(a, WALL, T0), None);
    // One that started after it (the principal was re-enabled and looked up again) can.
    c.remember(a, id(1), EXP, T0, c.begin());
    assert_eq!(c.get(a, WALL, T0), Some(id(1)));
}

#[test]
fn cache_is_bounded() {
    let c = VerifiedCache::default();
    let ms = |n: usize| T0.saturating_add(Duration::from_millis(n as u64));
    for n in 0..CAPACITY + 10 {
        c.remember(TokenKey::of(&format!("t{n}")), id(1), EXP, ms(n), c.begin());
    }
    assert_eq!(c.len(), CAPACITY);
    // None is stale yet: the ones that go stale soonest (the oldest) made room.
    let now = ms(CAPACITY + 10);
    let newest = TokenKey::of(&format!("t{}", CAPACITY + 9));
    assert!(c.get(newest, WALL, now).is_some());
    assert!(c.get(TokenKey::of("t9"), WALL, now).is_none());
    assert!(c.get(TokenKey::of("t10"), WALL, now).is_some());
    // Stale entries are dropped first.
    c.remember(TokenKey::of("late"), id(1), EXP, at(400), c.begin());
    assert_eq!(c.len(), 1);
}

#[test]
fn cache_evicted_disable_marker_still_blocks_older_lookups() {
    // AUTH-012: a lookup that read A as enabled stalls; A is disabled, then enough others are
    // disabled to evict A's marker. The stalled lookup still cannot cache A.
    let c = VerifiedCache::default();
    let stalled = c.begin();
    c.forget(id(1));
    for n in 0..=CAPACITY {
        let other = PrincipalId::from_ulid(ulid::Ulid::from_parts(7, n as u128));
        c.forget(other);
    }
    let k = TokenKey::of("a");
    c.remember(k, id(1), EXP, T0, stalled);
    assert_eq!(c.get(k, WALL, T0), None);
    // A lookup that starts now is remembered as usual.
    c.remember(k, id(1), EXP, T0, c.begin());
    assert_eq!(c.get(k, WALL, T0), Some(id(1)));
}
