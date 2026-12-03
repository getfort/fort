//! `fortd.toml` durations: `<int>(ms|s|m|h|d)` (design/06 §5; design/05 §5 uses days).

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A configuration duration. Written as an integer and a unit (`400ms`, `30s`, `15m`, `24h`,
/// `7d`); printed with the largest of `h`, `m`, `s`, `ms` that divides it exactly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigDuration(Duration);

/// A duration string that does not parse.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("invalid duration `{0}`: expected <integer>(ms|s|m|h|d), e.g. `30s`")]
pub struct DurationError(pub String);

const MS_PER: [(&str, u64); 5] = [
    ("ms", 1),
    ("s", 1_000),
    ("m", 60_000),
    ("h", 3_600_000),
    ("d", 86_400_000),
];

impl ConfigDuration {
    /// From milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(Duration::from_millis(ms))
    }

    /// From seconds.
    pub const fn from_secs(s: u64) -> Self {
        Self(Duration::from_secs(s))
    }

    /// From minutes.
    pub const fn from_mins(m: u64) -> Self {
        Self(Duration::from_secs(m * 60))
    }

    /// From hours.
    pub const fn from_hours(h: u64) -> Self {
        Self(Duration::from_secs(h * 3600))
    }

    /// From days.
    pub const fn from_days(d: u64) -> Self {
        Self(Duration::from_secs(d * 86_400))
    }

    /// The value.
    pub const fn get(self) -> Duration {
        self.0
    }

    fn as_millis(self) -> u64 {
        u64::try_from(self.0.as_millis()).unwrap_or(u64::MAX)
    }
}

impl From<ConfigDuration> for Duration {
    fn from(d: ConfigDuration) -> Duration {
        d.0
    }
}

impl FromStr for ConfigDuration {
    type Err = DurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || DurationError(s.to_owned());
        let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(err)?;
        let (digits, unit) = s.split_at(split);
        if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
            return Err(err());
        }
        let n: u64 = digits.parse().map_err(|_| err())?;
        let per = MS_PER
            .iter()
            .find(|(u, _)| *u == unit)
            .map(|(_, per)| *per)
            .ok_or_else(err)?;
        n.checked_mul(per).map(Self::from_millis).ok_or_else(err)
    }
}

impl fmt::Display for ConfigDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.as_millis();
        if ms == 0 {
            return f.write_str("0s");
        }
        let (unit, per) = MS_PER
            .iter()
            .rev()
            .skip(1)
            .find(|(_, per)| ms.is_multiple_of(*per))
            .copied()
            .unwrap_or(("ms", 1));
        write!(f, "{}{unit}", ms / per)
    }
}

impl Serialize for ConfigDuration {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ConfigDuration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Cow::<str>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for ConfigDuration {
    fn schema_name() -> Cow<'static, str> {
        "ConfigDuration".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^(0|[1-9][0-9]*)(ms|s|m|h|d)$",
            "description": "A duration: an integer and a unit (ms, s, m, h, d)."
        })
    }
}

#[cfg(test)]
#[path = "duration_tests.rs"]
mod tests;
