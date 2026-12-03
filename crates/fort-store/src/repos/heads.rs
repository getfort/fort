//! `ledger_checkpoint_heads`: the latest checkpoint head of each ledger stream, kept in
//! `state.db` (design/15, SEC-007).

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::ledger::CheckpointRef;

use crate::error::StoreError;
use crate::types::{SavedHeads, TimestampMs};

/// The latest checkpoint head of each ledger stream, kept in `state.db` so that a `ledger.db`
/// restored from an older copy shows up as behind it (SEC-007, design/04 §3.7). The saver
/// decides what is worth saving: a save replaces what is there, a lower head included, and the
/// daemon never saves while a rollback is suspected.
#[async_trait]
pub trait CheckpointHeadRepo: Send + Sync {
    /// Every saved head of `org`, ordered by stream id. A stored row that is not a valid head
    /// (a bad stream id, a sequence below 1, a hash that is not 32 bytes) fails the whole read
    /// with `Corrupt`: a rollback check must not run on evidence with a row silently missing.
    async fn all(&self, org: &OrgId) -> Result<Vec<CheckpointRef>, StoreError>;
    /// In one transaction, saves each head of `heads` for its stream in `org`, replacing the
    /// one there, at `at`. A batch that names a stream twice is
    /// `Constraint("ledger_checkpoint_heads")` and writes nothing.
    async fn save(
        &self,
        org: &OrgId,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError>;
    /// The heads of `org` and their epoch, in one read transaction. A stored value that is not
    /// valid fails the read with `Corrupt`.
    async fn saved(&self, org: &OrgId) -> Result<SavedHeads, StoreError>;
    /// In one transaction: refuses with `Constraint("ledger_rollback_suspected")` while the
    /// rollback flag is set; otherwise makes `heads` exactly the saved set of `org` (every other
    /// row is deleted) and records `epoch` as theirs. All of it or none. A batch that names a
    /// stream twice is `Constraint("ledger_checkpoint_heads")` and writes nothing.
    async fn replace_all(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError>;
    /// The operator's acceptance of a flagged rollback (SEC-007, SPA-474), in one transaction:
    /// refuses with `Constraint("ledger_rollback_not_suspected")` unless the rollback flag is
    /// set; otherwise makes `heads` exactly the saved set of `org` (every other row is deleted),
    /// records `epoch` as theirs and clears the flag. All of it or none, so a failure anywhere
    /// leaves the flag set and the saved heads as they were. A batch that names a stream twice
    /// is `Constraint("ledger_checkpoint_heads")` and writes nothing.
    async fn accept_heads(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError>;
    /// Sets the rollback flag to `at` if it is not set yet (the first time is kept). Only
    /// `accept_heads` clears it (SEC-007, SPA-466, SPA-474).
    async fn mark_rollback_suspected(&self, at: TimestampMs) -> Result<(), StoreError>;
    /// When a rollback was first suspected, or `None`. A stored value that is not a time is
    /// `Corrupt`.
    async fn rollback_suspected(&self) -> Result<Option<TimestampMs>, StoreError>;
}
