//! The `Limiter` seam (architecture §I): rate, count and budget limits, later. Like signals, a
//! limiter can only keep or raise risk: it reserves capacity, asks, or denies. v0 uses
//! [`NoopLimiter`].

use crate::ids::{ascii_name, validated_string};
use crate::signal::DecisionContext;

validated_string!(
    /// Why a limiter refused: `^[a-z0-9_]{1,40}$`, used in `arc_deny_limit_<reason>`.
    LimitReason,
    "must match ^[a-z0-9_]{1,40}$",
    |s| ascii_name(s, 40, is_reason_char, is_reason_char)
);

fn is_reason_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'
}

/// Capacity a limiter reserved for one decision; released if the decision is not an allow.
#[derive(Debug, PartialEq, Eq, Hash)]
#[must_use = "a reservation must be released when the decision is not an allow"]
pub struct Reservation(u64);

impl Reservation {
    /// A reservation with the limiter-defined handle `id`.
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The limiter-defined handle.
    pub const fn id(&self) -> u64 {
        self.0
    }
}

/// What a limiter decided.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum LimitOutcome {
    /// Within limits; capacity reserved.
    Within(Reservation),
    /// Over a soft limit: ask a human.
    Ask {
        /// Shown to the approver.
        reason: String,
    },
    /// Over a hard limit: deny `arc_deny_limit_<reason>`.
    Deny {
        /// Used in the reason code.
        reason: LimitReason,
    },
}

/// A limiter consulted by the gate after signals (design/02 §4.2 step 5).
pub trait Limiter: Send + Sync {
    /// Checks the limits for this decision and reserves capacity if within them.
    fn check_and_reserve(&self, c: &DecisionContext) -> LimitOutcome;
    /// Returns the capacity of a decision that did not end in an allow.
    fn release(&self, r: Reservation);
}

/// The v0 limiter: everything is within limits.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopLimiter;

impl Limiter for NoopLimiter {
    fn check_and_reserve(&self, _c: &DecisionContext) -> LimitOutcome {
        LimitOutcome::Within(Reservation(0))
    }

    fn release(&self, _r: Reservation) {}
}
