//! Warden's approval state machine, grants (in-memory authoritative, write-through) and the stop set.
//!
//! Architecture §B; module layout design/03 §2.8. The domain types and the `StopSwitch`,
//! `GenerationListener`, `PermissionCheck` and `ReconcileTrigger` traits are `fort-core`'s
//! (R78). Until M05d lands, stop and release fail and every agent counts as stopped, so
//! nothing is ever allowed by this crate (fail closed).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod book;
mod decide;
mod eligibility;
#[cfg(test)]
mod local_tests;
mod model;
mod notify;
mod outbox;
pub mod probe;
mod quorum;
mod rebase;
mod refuse;
pub mod render;
pub mod stop;
mod sweeper;
#[cfg(test)]
mod test_perms;
#[cfg(test)]
mod test_proofs;
#[cfg(test)]
mod test_stall;
#[cfg(test)]
mod test_world;

pub use book::{
    ApprovalBook, BookDeps, BookError, ConsumeOutcome, CurrentAsk, CurrentAskResult, DecideOutcome,
    DecisionInput, GrantRef, Ineligibility, OpenApproval, OpenOutcome, RebaseReport, RebuildReport,
    SweepReport,
};
pub use eligibility::PrecheckOk;
pub use fort_core::approval::StopSet;
pub use probe::ProbeDecider;
pub use stop::{Stops, StopsDeps};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
