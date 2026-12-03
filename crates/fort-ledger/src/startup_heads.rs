//! Which checkpoint heads saved in `state.db` the start-up check compares (SEC-007, SPA-466).
//! fortd only reads the saved heads and acts on the answer (ARC-004): the rules are here, next
//! to `startup_check`.

use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_core::ledger::{CheckpointRef, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{EntryQuery, SavedHeads};

use crate::startup::StartupError;

/// What to do with the saved heads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadsCheck {
    /// Compare these with `ledger.db`: the same epoch, or none recorded (an install from before
    /// SPA-466, whose rows are treated as the current epoch).
    Compare(Vec<CheckpointRef>),
    /// A recovery's old heads (`ledger.db` is a later epoch, recovered from theirs): nothing is
    /// compared, and the first save replaces them.
    Recovered,
    /// `ledger.db` is from an epoch before the heads': an older copy put back. Every head is
    /// compared, and the rollback is suspected whatever the comparison says.
    EarlierEpoch(Vec<CheckpointRef>),
}

/// The rules for `saved` against `ledger.db`'s epoch. A storage error refuses (`Storage`).
pub async fn saved_heads_check(
    repo: &dyn LedgerRepo,
    saved: SavedHeads,
) -> Result<HeadsCheck, StartupError> {
    let SavedHeads { epoch, heads } = saved;
    let Some(saved_epoch) = epoch else {
        return Ok(HeadsCheck::Compare(heads));
    };
    let ledger_epoch = match repo.meta().await {
        Ok(m) => m.epoch,
        // No `ledger_meta` yet: nothing to be behind of; `startup_check` judges the rest.
        Err(StoreError::NotFound) => return Ok(HeadsCheck::Compare(heads)),
        Err(_) => return Err(StartupError::Storage),
    };
    if saved_epoch == ledger_epoch {
        return Ok(HeadsCheck::Compare(heads));
    }
    if saved_epoch > ledger_epoch {
        return Ok(HeadsCheck::EarlierEpoch(heads));
    }
    // A later ledger epoch lets the old heads go only if it records the recovery from theirs;
    // otherwise they are compared, and a chain of another epoch never matches them.
    if recovered_from(repo).await? == Some(saved_epoch) {
        Ok(HeadsCheck::Recovered)
    } else {
        Ok(HeadsCheck::Compare(heads))
    }
}

/// The `previous_epoch` of the latest `ledger_recovered` on `system`, if any.
async fn recovered_from(repo: &dyn LedgerRepo) -> Result<Option<u32>, StartupError> {
    let system = StreamId::new("system").map_err(|_| StartupError::Storage)?;
    let q = EntryQuery {
        streams: Some(vec![system]),
        kinds: vec![EntryKind::LedgerRecovered],
        descending: true,
        limit: 1,
        ..EntryQuery::default()
    };
    let page = repo.query(&q).await.map_err(|_| StartupError::Storage)?;
    Ok(page.entries.into_iter().find_map(|e| match e.core.body {
        EntryBody::LedgerRecovered(r) => Some(r.previous_epoch),
        _ => None,
    }))
}
