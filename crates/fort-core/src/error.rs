//! Shared error types.
//!
//! Every validated core newtype (ids, names, reason codes, actors) rejects bad input with
//! [`InvalidValue`]. It names the type and the rule that failed, never the offending value, so a
//! rejected token or secret-looking string cannot reach a log through an error message (SEC-002).

/// A value did not pass the validation of a core newtype.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("invalid {what}: {why}")]
pub struct InvalidValue {
    /// The type that rejected the value, e.g. `"ProjectName"`.
    pub what: &'static str,
    /// The rule that failed, e.g. `"must match ^[a-z][a-z0-9-]{0,18}$"`.
    pub why: &'static str,
}

impl InvalidValue {
    /// An error for type `what` failing rule `why`.
    pub const fn new(what: &'static str, why: &'static str) -> Self {
        Self { what, why }
    }
}
