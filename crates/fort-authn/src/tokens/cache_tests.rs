//! The verified-token cache's LRU order and the work each operation does (SPA-344).

use super::*;

fn key(n: usize) -> Key {
    let mut k = [0u8; 32];
    k[..8].copy_from_slice(&(n as u64).to_le_bytes());
    k
}

fn entry(n: usize, now: TimestampMs) -> Entry {
    let id = ulid::Ulid::from_parts(1, n as u128);
    Entry {
        token_id: TokenId::from_ulid(id),
        principal_id: PrincipalId::from_ulid(id),
        expires_at: TimestampMs::from_millis(now.as_millis() + 3_600_000),
        inserted_at: now,
    }
}

const NOW: TimestampMs = TimestampMs::from_millis(1_800_000_000_000);

#[test]
fn cache_lru_order_kept() {
    let mut c = VerifiedCache::default();
    for n in 0..CAPACITY {
        c.insert(key(n), entry(n, NOW), c.epoch());
    }
    // 0 is the oldest; a hit makes 1 the oldest instead.
    assert!(c.get(&key(0), NOW).is_some());
    c.insert(key(CAPACITY), entry(CAPACITY, NOW), c.epoch());
    assert_eq!(c.len(), CAPACITY);
    assert!(c.get(&key(0), NOW).is_some(), "the hit kept it");
    assert!(
        c.get(&key(1), NOW).is_none(),
        "the least recently used went"
    );
    // A stale entry misses and is removed; an eviction bumps the epoch (AUTH-007).
    let late = TimestampMs::from_millis(NOW.as_millis() + 301_000);
    assert!(c.get(&key(2), late).is_none());
    let before = c.epoch();
    c.evict_token(&entry(3, NOW).token_id);
    assert!(c.get(&key(3), NOW).is_none());
    assert_ne!(c.epoch(), before);
    c.insert(key(3), entry(3, NOW), before);
    assert!(
        c.get(&key(3), NOW).is_none(),
        "no re-cache after an eviction"
    );
}

#[test]
fn cache_hit_work_is_bounded() {
    let mut c = VerifiedCache::default();
    for n in 0..CAPACITY {
        c.insert(key(n), entry(n, NOW), c.epoch());
    }
    c.touched = 0;
    assert!(c.get(&key(17), NOW).is_some());
    assert!(c.touched <= 2, "a hit touched {} order entries", c.touched);
    c.touched = 0;
    c.insert(key(CAPACITY), entry(CAPACITY, NOW), c.epoch());
    assert!(
        c.touched <= 3,
        "an insert at capacity touched {}",
        c.touched
    );
}
