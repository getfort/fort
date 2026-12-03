//! Proto ↔ core conversions; `common.rs` is shared, `<x>.rs` belongs to the card owning
//! service `<x>` (build-plan §2.3).

pub mod agent;
pub mod apply_stepup;
pub mod approval;
pub mod card;
pub mod common;
pub mod diff;
pub mod identity;
pub mod ledger;
pub mod provider;
pub mod tool;
pub mod tool_secrets;
