//! The policy entry's `config` (design/02 §2.3, R34): exactly four keys, each validated. Errors
//! name the field and the problem, never the value.

use std::fmt;

use fort_core::gate::{EntryConfig, EntryKind};
use fort_core::{AgentId, BundleHash, Generation};
use prost_types::Struct;
use prost_types::value::Kind;

/// Why an entry config was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EntryError {
    /// A required key is absent.
    Missing(&'static str),
    /// A key the entry config does not define.
    Unknown,
    /// A value of the wrong kind (string vs number).
    Kind(&'static str),
    /// A value of the right kind that is out of range or malformed.
    Value(&'static str),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(k) => write!(f, "entry config: {k} missing"),
            Self::Unknown => f.write_str("entry config: unknown key"),
            Self::Kind(k) => write!(f, "entry config: {k} has the wrong type"),
            Self::Value(k) => write!(f, "entry config: {k} invalid"),
        }
    }
}

/// The four keys (design/02 §2.3).
const KEYS: [&str; 4] = ["agent_id", "generation", "bundle_hash", "kind"];

/// The largest generation (`2^53 − 1`): Struct numbers are doubles.
const MAX_GENERATION: f64 = 9_007_199_254_740_991.0;

/// Parses the entry config: exactly `agent_id` (uppercase ULID), `generation` (integral,
/// `1..=2^53 − 1`), `bundle_hash` (64 lowercase hex) and `kind` (`"mcp"`; `"model"` is not
/// enabled in v0).
pub(crate) fn parse(config: Option<&Struct>) -> Result<EntryConfig, EntryError> {
    let fields = config.map(|c| &c.fields);
    if let Some(fields) = fields
        && fields.keys().any(|k| !KEYS.contains(&k.as_str()))
    {
        return Err(EntryError::Unknown);
    }
    let get = |k: &'static str| {
        fields
            .and_then(|f| f.get(k))
            .and_then(|v| v.kind.as_ref())
            .ok_or(EntryError::Missing(k))
    };
    let agent_id = match get("agent_id")? {
        Kind::StringValue(s) => {
            AgentId::parse_upper(s).map_err(|_| EntryError::Value("agent_id"))?
        }
        _ => return Err(EntryError::Kind("agent_id")),
    };
    let generation = match get("generation")? {
        Kind::NumberValue(n) => generation(*n)?,
        _ => return Err(EntryError::Kind("generation")),
    };
    let bundle_hash = match get("bundle_hash")? {
        Kind::StringValue(s) => s
            .parse::<BundleHash>()
            .map_err(|_| EntryError::Value("bundle_hash"))?,
        _ => return Err(EntryError::Kind("bundle_hash")),
    };
    let kind = match get("kind")? {
        Kind::StringValue(s) if s == EntryKind::Mcp.as_str() => EntryKind::Mcp,
        Kind::StringValue(_) => return Err(EntryError::Value("kind")),
        _ => return Err(EntryError::Kind("kind")),
    };
    Ok(EntryConfig {
        agent_id,
        generation,
        bundle_hash,
        kind,
    })
}

/// An integral double within `1..=2^53 − 1`.
fn generation(n: f64) -> Result<Generation, EntryError> {
    let invalid = EntryError::Value("generation");
    if !(1.0..=MAX_GENERATION).contains(&n) || n.fract() != 0.0 {
        return Err(invalid);
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an integral double within 1..=2^53 − 1 converts exactly"
    )]
    let g = n as u64;
    Generation::new(g).map_err(|_| invalid)
}

#[cfg(test)]
#[path = "entry_config_tests.rs"]
mod tests;
