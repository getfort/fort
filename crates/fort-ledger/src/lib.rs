//! The evidence ledger: writer, hash chain, checkpoints, outbox drain, verifier (also offline)
//! and export (design/04; module layout design/04 §1).
//!
//! [`writer::LedgerWriter`] is the single writer (M06b): bounded decision queue with reservable
//! slots, a lower-priority ingest queue, batching, heads that move only after commit, the
//! `state.db` outbox drain, the free-disk thresholds and the checkpointer. A writer that is not
//! running ([`writer::LedgerWriter::stopped`]) refuses everything, so the gate and the
//! control-plane guard deny unrecorded (LED-005). [`verify::verify`] returns
//! [`verify::VerifyError::NotImplemented`] and never reports a ledger as valid. Canonical bytes,
//! hashing, sealing and the signing key ([`jcs`], [`hash`], [`seal`], [`keys`]) are M06a's;
//! ingest is M06d's, the verifier M06f's. [`export`], [`retention`] and [`startup`] (M06e) are
//! the export an auditor verifies offline, the opt-in purge of old history and the start-up
//! checks that refuse a corrupt ledger and flag a rolled-back one. [`query`] (M06g) is what the
//! API reads: entries, streams, checkpoints and online `VerifyRange`.
//!
//! Features: `store` (default) builds the writer over `fort-store`; `verify-only` builds the
//! offline verifier on `fort-core` alone (architecture §B, R78).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "store")]
pub mod export;
pub mod hash;
#[cfg(feature = "store")]
pub mod ingest;
pub mod jcs;
pub mod keys;
#[cfg(feature = "store")]
pub mod query;
#[cfg(feature = "store")]
pub mod retention;
pub mod seal;
#[cfg(feature = "store")]
pub mod startup;
#[cfg(feature = "store")]
mod startup_heads;
pub mod verify;
#[cfg(feature = "store")]
pub mod writer;

#[cfg(feature = "store")]
mod checkpoint;

/// `[ledger]` (design/04 §5), declared in `fort-config`.
#[cfg(feature = "store")]
pub use fort_config::ledger::LedgerConfig;
