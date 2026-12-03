//! Repository traits and the SQLite implementation over `state.db` and `ledger.db`. The only crate with SQL (ARC-009).
//!
//! Architecture §B. [`repos`] holds every repository trait (design/15 §2.5.3), [`types`] the
//! store-local records (design/15 §2.5.2), [`error`] the single [`StoreError`], [`conformance`]
//! the behavioural suite every implementation passes, and [`sqlite`] the SQLite opener (M01f),
//! the `migrate`/`backup` skeletons (M08i) and the repository types whose bodies land with the
//! tasks that own each module (build-plan §2, "Shared crate").

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod conformance;
pub mod error;
pub mod maintenance;
pub mod plugin;
pub mod repos;
pub mod sqlite;
pub mod types;

pub use error::StoreError;
pub use maintenance::{Maintenance, PageCounts};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
