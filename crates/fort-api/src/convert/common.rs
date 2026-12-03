//! Conversions every service uses (design/06 §2.1).

use std::str::FromStr;

use fort_core::TimestampMs;

use crate::error::ApiError;

/// A store timestamp as a protobuf `Timestamp`.
pub fn ts(t: TimestampMs) -> prost_types::Timestamp {
    let ms = t.as_millis();
    prost_types::Timestamp {
        seconds: ms.div_euclid(1000),
        nanos: i32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0),
    }
}

/// An id field, in either case: a value that does not parse is `INVALID_ARGUMENT` on `field`;
/// the description never echoes the value.
pub fn parse_id<T: FromStr>(field: &str, s: &str) -> Result<T, ApiError> {
    s.parse()
        .map_err(|_| ApiError::invalid(field, "must be a 26-character ULID"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use fort_core::AgentId;

    use super::*;

    #[test]
    fn timestamps_and_ids() {
        let t = ts(TimestampMs::from_millis(-1));
        assert_eq!((t.seconds, t.nanos), (-1, 999_000_000));
        let t = ts(TimestampMs::from_millis(1_500));
        assert_eq!((t.seconds, t.nanos), (1, 500_000_000));
        assert!(parse_id::<AgentId>("agent_id", "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH").is_ok());
        let ApiError::Validation(v) = parse_id::<AgentId>("agent_id", "secret").unwrap_err() else {
            panic!("not a validation error");
        };
        assert_eq!(v[0].field, "agent_id");
        assert!(!v[0].description.contains("secret"));
    }
}
