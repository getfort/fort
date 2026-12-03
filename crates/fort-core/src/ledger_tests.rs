use proptest::prelude::*;
use ulid::Ulid;

use super::{KeyId, Seq, StreamId, StreamRef, ts};
use crate::ids::AgentId;
use crate::time::TimestampMs;

/// `9999-12-31T23:59:59.999Z`.
const MAX_MS: i64 = 253_402_300_799_999;
/// `0000-01-01T00:00:00.000Z`.
const MIN_MS: i64 = -62_167_219_200_000;

proptest! {
    #[test]
    fn rfc3339_round_trips(ms in MIN_MS..=MAX_MS) {
        let t = TimestampMs::from_millis(ms);
        let text = ts::format(t).unwrap();
        prop_assert_eq!(text.len(), 24);
        prop_assert_eq!(ts::parse(&text).unwrap(), t);
    }
}

#[test]
fn rfc3339_known_values() {
    let cases = [
        (0, "1970-01-01T00:00:00.000Z"),
        (1_792_659_605_250, "2026-10-22T09:00:05.250Z"),
        (951_782_400_000, "2000-02-29T00:00:00.000Z"),
        (-1, "1969-12-31T23:59:59.999Z"),
        (MAX_MS, "9999-12-31T23:59:59.999Z"),
        (MIN_MS, "0000-01-01T00:00:00.000Z"),
    ];
    for (ms, text) in cases {
        assert_eq!(ts::format(TimestampMs::from_millis(ms)).unwrap(), text);
        assert_eq!(ts::parse(text).unwrap(), TimestampMs::from_millis(ms));
    }
    assert!(ts::format(TimestampMs::from_millis(MAX_MS + 1)).is_err());
    assert!(ts::format(TimestampMs::from_millis(MIN_MS - 1)).is_err());
}

#[test]
fn rfc3339_rejects_other_forms() {
    for bad in [
        "",
        "2026-10-22T09:00:05Z",
        "2026-10-22T09:00:05.25Z",
        "2026-10-22T09:00:05.250+00:00",
        "2026-10-22 09:00:05.250Z",
        "2026-10-22T09:00:05.250z",
        "2026-02-29T00:00:00.000Z",
        "1900-02-29T00:00:00.000Z",
        "2026-13-01T00:00:00.000Z",
        "2026-04-31T00:00:00.000Z",
        "2026-10-22T24:00:00.000Z",
        "2026-10-22T09:60:00.000Z",
        "2026-10-22T09:00:60.000Z",
        "+026-10-22T09:00:05.250Z",
        "2026-10-22T09:00:05.2５0Z",
    ] {
        assert!(ts::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn stream_ids_validate_and_type() {
    let agent = AgentId::from_ulid(Ulid::from_parts(1 << 40, u128::MAX));
    let id = StreamRef::Agent(agent).id();
    assert_eq!(id.as_str(), format!("agent:{agent}"));
    assert_eq!(StreamRef::from(&id), StreamRef::Agent(agent));
    for good in ["system", "gateway"] {
        let s = StreamId::new(good).unwrap();
        assert_eq!(StreamRef::from(&s).id(), s);
    }
    let lower = format!("agent:{}", agent.to_lowercase());
    for bad in [
        "",
        "System",
        "agent:",
        "tools:x",
        "plugin:x",
        lower.as_str(),
    ] {
        assert!(StreamId::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn seq_and_key_id_validate() {
    assert!(Seq::new(0).is_err());
    assert_eq!(Seq::FIRST.next().unwrap().get(), 2);
    assert!(serde_json::from_str::<Seq>("0").is_err());
    assert!(KeyId::new(format!("ed25519:{}", "ab".repeat(16))).is_ok());
    assert!(KeyId::new(format!("ed25519:{}", "AB".repeat(16))).is_err());
    assert!(KeyId::new("ed25519:ab").is_err());
}

#[test]
fn json_safe_integers() {
    use super::{I53, U53};
    assert!(U53::new(U53::MAX).is_ok());
    assert!(U53::new(U53::MAX + 1).is_err());
    assert!(I53::new(-I53::MAX).is_ok());
    assert!(I53::new(i64::MIN).is_err());
    assert!(serde_json::from_str::<U53>("9007199254740992").is_err());
    assert!(Seq::new(Seq::MAX + 1).is_err());
    assert_eq!(Seq::new(Seq::MAX).unwrap().next(), None);
}
