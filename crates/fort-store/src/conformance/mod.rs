//! The repository conformance suite: the behavioural spec every implementation passes, the
//! SQLite repos and the `fort-testkit` fakes alike (engineering-standards §2, design/15 §7).
//!
//! Each module has `run(fresh)`: `fresh` builds an empty store, one per case, and the suite
//! drives it through the public traits only. A case that fails returns a [`Failure`] naming
//! it; the suite never panics, so callers assert on the result:
//!
//! ```ignore
//! fort_store::conformance::approvals::run(async || FakeStore::default()).await?;
//! ```
//!
//! Cases that need rows of other tables create them through those tables' traits, so a suite
//! needs a store that implements every trait in its bounds over one shared state.

use std::fmt;

pub mod agents;
pub mod api_requests;
mod applies;
pub mod apply_step_up;
pub mod apply_step_up_stage;
pub mod approvals;
pub mod bundles;
pub mod checkpoint_heads;
mod decisions;
mod fixtures;
mod grants;
pub mod identity;
pub mod identity_bindings;
pub mod identity_placeholder;
pub mod identity_roles;
pub mod identity_tokens;
pub mod labels;
pub mod ledger;
pub mod local_accounts;
pub mod meta;
pub mod outbox;
pub mod probe;
pub mod projects;
mod provider_settle;
pub mod providers;
mod quorum;
pub mod runtime_ops;
pub mod runtime_stop;
mod runtime_stop_debt;
mod runtime_stop_owners;
pub mod sandboxes;
pub mod stepup;
pub mod stops;
pub mod tool_secrets;
pub mod tool_servers;
pub mod widening_history;

/// A conformance case that did not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The case, e.g. `decide_rechecks_challenge_binding`.
    pub case: &'static str,
    /// What differed.
    pub detail: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conformance case {} failed: {}", self.case, self.detail)
    }
}

impl std::error::Error for Failure {}

/// The result of one suite.
pub type Outcome = Result<(), Failure>;

/// `Err(Failure)` unless `got == want`.
pub(crate) fn check_eq<T: PartialEq + fmt::Debug>(
    case: &'static str,
    what: &str,
    got: &T,
    want: &T,
) -> Outcome {
    if got == want {
        Ok(())
    } else {
        Err(Failure {
            case,
            detail: format!("{what}: got {got:?}, want {want:?}"),
        })
    }
}

/// Turns any error into a [`Failure`] of `case`.
pub(crate) trait Ctx<T> {
    /// The value, or a failure naming `case`.
    fn ctx(self, case: &'static str) -> Result<T, Failure>;
}

impl<T, E: fmt::Debug> Ctx<T> for Result<T, E> {
    fn ctx(self, case: &'static str) -> Result<T, Failure> {
        self.map_err(|e| Failure {
            case,
            detail: format!("unexpected error: {e:?}"),
        })
    }
}

impl<T> Ctx<T> for Option<T> {
    fn ctx(self, case: &'static str) -> Result<T, Failure> {
        self.ok_or(Failure {
            case,
            detail: "expected a row, found none".to_owned(),
        })
    }
}

#[cfg(test)]
#[path = "self_test.rs"]
mod self_test;
