//! Ledger domain types (design/04 §1, §2.1, §2.2).
//!
//! Hashing, sealing, the writer and the verifier live in `fort-ledger`; these types are here so
//! the store can return them (ARC-009) and every writer can name them (R22, R78). The payload of
//! every entry kind is in [`payload`]; the entry object is [`EntryCore`] and the sinks are
//! [`DecisionSink`], [`DurableSink`] and [`EvidenceIngest`].

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::InvalidValue;
use crate::ids::{AgentId, digest_newtype, validated_string};
use crate::toolhost::ToolServerId;

mod check;
mod entry;
mod health;
mod sink;

pub use entry::*;
pub use health::*;
pub use sink::*;

pub use crate::ledger_payload as payload;
pub use crate::ledger_payload::{CheckpointBody, LedgerId, PrevCheckpoint, SignedCheckpoint};
pub use crate::time::TimestampMs;

validated_string!(
    /// One hash chain: `system`, `gateway`, `agent:<ULID>` or `tools:<ULID>` (uppercase ULID).
    StreamId,
    "must be system, gateway, agent:<ULID> or tools:<ULID>",
    is_stream_id
);

/// A stream, typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StreamRef {
    /// Daemon, apply, identity, global stop, providers, keys, exports.
    System,
    /// OpenShell events with no sandbox, or one Fort does not know.
    Gateway,
    /// One agent.
    Agent(AgentId),
    /// One tool server.
    Tools(ToolServerId),
}

impl StreamRef {
    /// The stream's id.
    pub fn id(&self) -> StreamId {
        StreamId(self.to_string())
    }
}

impl fmt::Display for StreamRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => f.write_str("system"),
            Self::Gateway => f.write_str("gateway"),
            Self::Agent(id) => write!(f, "agent:{id}"),
            Self::Tools(id) => write!(f, "tools:{id}"),
        }
    }
}

impl From<&StreamId> for StreamRef {
    fn from(s: &StreamId) -> Self {
        // `StreamId` is validated, so the fallback arm is unreachable.
        match s.as_str().split_once(':') {
            Some(("agent", id)) => id.parse().map_or(Self::Gateway, Self::Agent),
            Some(("tools", id)) => id.parse().map_or(Self::Gateway, Self::Tools),
            _ if s.as_str() == "system" => Self::System,
            _ => Self::Gateway,
        }
    }
}

fn is_stream_id(s: &str) -> bool {
    match s.split_once(':') {
        Some(("agent", id)) => AgentId::parse_upper(id).is_ok(),
        Some(("tools", id)) => ToolServerId::parse_upper(id).is_ok(),
        Some(_) => false,
        None => s == "system" || s == "gateway",
    }
}

/// A position in a stream: the first entry is 1, gapless.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Seq(NonZeroU64);

impl Seq {
    /// The first entry of a stream.
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    /// The last position a stream can reach (`2^53 - 1`, exact in JSON, design/04 §2.1).
    pub const MAX: u64 = U53::MAX;

    /// Validates `1 <= n <= 2^53 - 1`.
    pub fn new(n: u64) -> Result<Self, InvalidValue> {
        NonZeroU64::new(n)
            .filter(|n| n.get() <= Self::MAX)
            .map(Self)
            .ok_or(InvalidValue::new("Seq", "must be in 1..=2^53-1"))
    }

    /// The number.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The next position, or `None` past [`Seq::MAX`].
    pub fn next(self) -> Option<Self> {
        Self::new(self.0.get().checked_add(1)?).ok()
    }
}

impl TryFrom<u64> for Seq {
    type Error = InvalidValue;

    fn try_from(n: u64) -> Result<Self, Self::Error> {
        Self::new(n)
    }
}

impl From<Seq> for u64 {
    fn from(s: Seq) -> u64 {
        s.get()
    }
}

impl fmt::Display for Seq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A JSON-safe unsigned integer, at most `2^53 - 1` (design/04 §2.1). RFC 8785 writes every
/// number as an IEEE double, so a larger value would be sealed rounded; it is refused instead.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u64", into = "u64")]
pub struct U53(u64);

impl U53 {
    /// The largest value, `2^53 - 1`.
    pub const MAX: u64 = (1 << 53) - 1;

    /// Validates `n <= 2^53 - 1`.
    pub fn new(n: u64) -> Result<Self, InvalidValue> {
        if n <= Self::MAX {
            Ok(Self(n))
        } else {
            Err(InvalidValue::new("U53", "must be at most 2^53-1"))
        }
    }

    /// The number.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<u32> for U53 {
    fn from(n: u32) -> Self {
        Self(u64::from(n))
    }
}

impl TryFrom<u64> for U53 {
    type Error = InvalidValue;

    fn try_from(n: u64) -> Result<Self, Self::Error> {
        Self::new(n)
    }
}

impl From<U53> for u64 {
    fn from(n: U53) -> u64 {
        n.0
    }
}

/// A JSON-safe signed integer, within `±(2^53 - 1)` (design/04 §2.1); see [`U53`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "i64", into = "i64")]
pub struct I53(i64);

impl I53 {
    /// The largest magnitude, `2^53 - 1`.
    pub const MAX: i64 = (1 << 53) - 1;

    /// Validates `|n| <= 2^53 - 1`.
    pub fn new(n: i64) -> Result<Self, InvalidValue> {
        if (-Self::MAX..=Self::MAX).contains(&n) {
            Ok(Self(n))
        } else {
            Err(InvalidValue::new("I53", "must be within +-(2^53-1)"))
        }
    }

    /// The number.
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl From<i32> for I53 {
    fn from(n: i32) -> Self {
        Self(i64::from(n))
    }
}

impl TryFrom<i64> for I53 {
    type Error = InvalidValue;

    fn try_from(n: i64) -> Result<Self, Self::Error> {
        Self::new(n)
    }
}

impl From<I53> for i64 {
    fn from(n: I53) -> i64 {
        n.0
    }
}

/// Serde for a [`TimestampMs`] written as an integer (`*_ms` payload fields), refused outside
/// the JSON-safe range ([`I53`]).
pub mod ms {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::I53;
    use crate::time::TimestampMs;

    /// Serialises the integer, or fails outside the safe range.
    pub fn serialize<S: Serializer>(t: &TimestampMs, s: S) -> Result<S::Ok, S::Error> {
        let n = I53::new(t.as_millis()).map_err(serde::ser::Error::custom)?;
        s.serialize_i64(n.get())
    }

    /// Deserialises a safe-range integer.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<TimestampMs, D::Error> {
        I53::deserialize(d).map(|n| TimestampMs::from_millis(n.get()))
    }
}

digest_newtype!(
    /// A SHA-256 value in the ledger: entry hashes, `prev_hash`, call hashes, file digests.
    Hash32
);

impl Hash32 {
    /// All zeros.
    pub const ZERO: Self = Self([0; 32]);
}

validated_string!(
    /// A ledger key: `ed25519:` and the first 16 bytes of `sha256(public key)` as lowercase hex.
    KeyId,
    "must be ed25519:<32 lowercase hex>",
    |s| s.strip_prefix("ed25519:").is_some_and(|h| {
        h.len() == 32 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
);

/// The ledger's allow/ask/deny (not warden-policy's `Verdict`, R78). For gate entries, the
/// combined verdict of every item (ENF-012).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionVerdict {
    /// Allowed.
    Allow,
    /// Sent to a human.
    Ask,
    /// Refused.
    Deny,
}

/// Serde for [`TimestampMs`] as RFC 3339 UTC with exactly millisecond precision and a `Z`
/// suffix (`YYYY-MM-DDTHH:MM:SS.mmmZ`), the form every `Ts` takes in an entry (design/04 §2.1).
/// Years outside 0000–9999 do not serialise; nothing else parses.
pub mod ts {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::error::InvalidValue;
    use crate::time::TimestampMs;

    const MS_PER_DAY: i64 = 86_400_000;
    const BAD: InvalidValue = InvalidValue::new(
        "TimestampMs",
        "must be RFC 3339 YYYY-MM-DDTHH:MM:SS.mmmZ, years 0-9999",
    );

    /// The RFC 3339 text of `t`.
    #[expect(
        clippy::many_single_char_names,
        reason = "y, m, d, h are the calendar's own names"
    )]
    pub fn format(t: TimestampMs) -> Result<String, InvalidValue> {
        let ms = t.as_millis();
        let (days, in_day) = (ms.div_euclid(MS_PER_DAY), ms.rem_euclid(MS_PER_DAY));
        let (y, m, d) = civil_from_days(days);
        if !(0..=9999).contains(&y) {
            return Err(BAD);
        }
        let (h, rest) = (in_day / 3_600_000, in_day % 3_600_000);
        let (min, rest) = (rest / 60_000, rest % 60_000);
        let (s, milli) = (rest / 1000, rest % 1000);
        Ok(format!(
            "{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{milli:03}Z"
        ))
    }

    /// Parses exactly the form [`format()`] writes.
    #[expect(
        clippy::many_single_char_names,
        reason = "y, m, d, h are the calendar's own names"
    )]
    pub fn parse(s: &str) -> Result<TimestampMs, InvalidValue> {
        let b = s.as_bytes();
        let shape = b.len() == 24
            && b.iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'-',
                10 => *c == b'T',
                13 | 16 => *c == b':',
                19 => *c == b'.',
                23 => *c == b'Z',
                _ => c.is_ascii_digit(),
            });
        let num = |from: usize, to: usize| -> i64 {
            s.get(from..to).and_then(|t| t.parse().ok()).unwrap_or(-1)
        };
        let (y, m, d) = (num(0, 4), num(5, 7), num(8, 10));
        let (h, min, sec, ms) = (num(11, 13), num(14, 16), num(17, 19), num(20, 23));
        let valid = shape
            && (1..=12).contains(&m)
            && (1..=days_in_month(y, m)).contains(&d)
            && h < 24
            && min < 60
            && sec < 60;
        if !valid {
            return Err(BAD);
        }
        let day_ms = ((h * 60 + min) * 60 + sec) * 1000 + ms;
        Ok(TimestampMs::from_millis(
            days_from_civil(y, m, d) * MS_PER_DAY + day_ms,
        ))
    }

    /// Serialises `t` as RFC 3339 (for `#[serde(with = "ts")]`).
    pub fn serialize<S: Serializer>(t: &TimestampMs, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format(*t).map_err(serde::ser::Error::custom)?)
    }

    /// Deserialises RFC 3339 text.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<TimestampMs, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        parse(&s).map_err(serde::de::Error::custom)
    }

    /// The same for `Option<TimestampMs>` fields that are omitted when absent.
    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::time::TimestampMs;

        /// Serialises a present value (absent ones are skipped by the field attribute).
        pub fn serialize<S: Serializer>(t: &Option<TimestampMs>, s: S) -> Result<S::Ok, S::Error> {
            match t {
                Some(t) => super::serialize(t, s),
                None => s.serialize_none(),
            }
        }

        /// Deserialises a present value.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<TimestampMs>, D::Error> {
            let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
            super::parse(&s).map(Some).map_err(serde::de::Error::custom)
        }
    }

    fn days_in_month(y: i64, m: i64) -> i64 {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        match m {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    // Proleptic Gregorian day count from 1970-01-01 (H. Hinnant's algorithm).
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    fn civil_from_days(z: i64) -> (i64, i64, i64) {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400;
        (if m <= 2 { y + 1 } else { y }, m, d)
    }
}

impl FromStr for StreamRef {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        StreamId::new(s).map(|id| Self::from(&id))
    }
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
