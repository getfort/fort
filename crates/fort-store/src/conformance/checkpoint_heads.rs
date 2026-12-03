//! `CheckpointHeadRepo` (SEC-007): the latest checkpoint head of each ledger stream is read as
//! a whole, saved in one transaction, replaced by a later save (a lower head too) and kept per
//! org.

use fort_core::OrgId;
use fort_core::ledger::{CheckpointRef, Hash32, Seq, StreamId};

use super::fixtures::{T0, at, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::CheckpointHeadRepo;
use crate::types::SavedHeads;

/// Runs every `CheckpointHeadRepo` case, each on a fresh store.
#[allow(
    clippy::cognitive_complexity,
    reason = "one line per case, run in order"
)]
pub async fn run<S: CheckpointHeadRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    empty(&fresh().await).await?;
    round_trip(&fresh().await).await?;
    overwrite(&fresh().await).await?;
    orgs_are_separate(&fresh().await).await?;
    batch_is_all_or_nothing(&fresh().await).await?;
    saved_without_epoch(&fresh().await).await?;
    replace_all_exact(&fresh().await).await?;
    replace_all_refused_while_flagged(&fresh().await).await?;
    mark_rollback_idempotent(&fresh().await).await?;
    accept_heads_replaces_and_clears(&fresh().await).await?;
    accept_heads_refused_without_flag(&fresh().await).await?;
    accept_heads_duplicate_stream_writes_nothing(&fresh().await).await
}

/// The head of `stream` at `seq`, with a hash made from `tag`.
fn head(stream: &str, seq: u64, tag: u8, case: &'static str) -> Result<CheckpointRef, Failure> {
    Ok(CheckpointRef {
        stream_id: StreamId::new(stream).ctx(case)?,
        head_seq: Seq::new(seq).ctx(case)?,
        head_hash: Hash32::from_bytes([tag; 32]),
    })
}

fn other_org(case: &'static str) -> Result<OrgId, Failure> {
    OrgId::new("other").ctx(case)
}

async fn empty<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_empty";
    // contract: SEC-007 — nothing saved reads as no heads, in any org.
    for org in [OrgId::default(), other_org(CASE)?] {
        check_eq(
            CASE,
            "a fresh store",
            &s.all(&org).await.ctx(CASE)?,
            &Vec::new(),
        )?;
    }
    s.save(&OrgId::default(), &[], at(T0)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "after an empty save",
        &s.all(&OrgId::default()).await.ctx(CASE)?,
        &Vec::new(),
    )
}

async fn round_trip<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_round_trip";
    // contract: SEC-007 — every stream's head comes back as saved, in stream-id order.
    let agent = format!("agent:{}", ulid(9));
    let saved = [
        head(&agent, 9, 3, CASE)?,
        head("system", 5, 1, CASE)?,
        head("gateway", 2, 2, CASE)?,
    ];
    let org = OrgId::default();
    s.save(&org, &saved, at(T0)).await.ctx(CASE)?;
    let want = vec![
        head(&agent, 9, 3, CASE)?,
        head("gateway", 2, 2, CASE)?,
        head("system", 5, 1, CASE)?,
    ];
    check_eq(CASE, "all", &s.all(&org).await.ctx(CASE)?, &want)?;
    check_eq(
        CASE,
        "another org",
        &s.all(&other_org(CASE)?).await.ctx(CASE)?,
        &Vec::new(),
    )
}

async fn overwrite<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_overwrite";
    // contract: SEC-007 — a save replaces the head of a stream, a lower head included.
    let org = OrgId::default();
    s.save(
        &org,
        &[head("system", 10, 1, CASE)?, head("gateway", 7, 2, CASE)?],
        at(T0),
    )
    .await
    .ctx(CASE)?;
    s.save(&org, &[head("system", 4, 9, CASE)?], at(T0 + 1))
        .await
        .ctx(CASE)?;
    let want = vec![head("gateway", 7, 2, CASE)?, head("system", 4, 9, CASE)?];
    check_eq(CASE, "all", &s.all(&org).await.ctx(CASE)?, &want)
}

async fn orgs_are_separate<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_orgs_are_separate";
    // contract: SEC-007, ARC-012 — the same stream keeps its own head in each org.
    let (default, other) = (OrgId::default(), other_org(CASE)?);
    s.save(&default, &[head("system", 3, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    s.save(&other, &[head("system", 8, 2, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "default org",
        &s.all(&default).await.ctx(CASE)?,
        &vec![head("system", 3, 1, CASE)?],
    )?;
    check_eq(
        CASE,
        "other org",
        &s.all(&other).await.ctx(CASE)?,
        &vec![head("system", 8, 2, CASE)?],
    )?;
    s.save(&other, &[head("system", 2, 3, CASE)?], at(T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "default org after the other's overwrite",
        &s.all(&default).await.ctx(CASE)?,
        &vec![head("system", 3, 1, CASE)?],
    )?;
    check_eq(
        CASE,
        "other org after its overwrite",
        &s.all(&other).await.ctx(CASE)?,
        &vec![head("system", 2, 3, CASE)?],
    )
}

async fn batch_is_all_or_nothing<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_batch_is_all_or_nothing";
    // contract: SEC-007 — a batch naming a stream twice is refused and writes nothing.
    let org = OrgId::default();
    s.save(&org, &[head("system", 1, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    let twice = [
        head("gateway", 2, 2, CASE)?,
        head(&format!("agent:{}", ulid(3)), 3, 3, CASE)?,
        head("gateway", 5, 4, CASE)?,
    ];
    check_eq(
        CASE,
        "the batch",
        &s.save(&org, &twice, at(T0 + 1)).await,
        &Err(StoreError::Constraint("ledger_checkpoint_heads")),
    )?;
    check_eq(
        CASE,
        "all",
        &s.all(&org).await.ctx(CASE)?,
        &vec![head("system", 1, 1, CASE)?],
    )
}

async fn saved_without_epoch<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_saved_without_epoch";
    // contract: SEC-007 — rows saved before any `replace_all` (an install from before SPA-466)
    // read back with no epoch, so the caller can treat them as the current one.
    let org = OrgId::default();
    s.save(&org, &[head("system", 4, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    let want = SavedHeads {
        epoch: None,
        heads: vec![head("system", 4, 1, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)
}

async fn replace_all_exact<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_replace_all_exact";
    // contract: SEC-007 — the batch becomes exactly the saved set of its org, with its epoch;
    // rows not in it are gone, and another org is untouched.
    let (org, other) = (OrgId::default(), other_org(CASE)?);
    let three = [
        head("system", 5, 1, CASE)?,
        head("gateway", 2, 2, CASE)?,
        head(&format!("agent:{}", ulid(9)), 9, 3, CASE)?,
    ];
    s.save(&org, &three, at(T0)).await.ctx(CASE)?;
    s.save(&other, &[head("gateway", 7, 7, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    s.replace_all(&org, 2, &[head("system", 6, 4, CASE)?], at(T0 + 1))
        .await
        .ctx(CASE)?;
    let want = SavedHeads {
        epoch: Some(2),
        heads: vec![head("system", 6, 4, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)?;
    check_eq(
        CASE,
        "the other org",
        &s.all(&other).await.ctx(CASE)?,
        &vec![head("gateway", 7, 7, CASE)?],
    )
}

async fn replace_all_refused_while_flagged<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_replace_all_refused_while_flagged";
    // contract: SEC-007 — once a rollback is suspected, no save may lower the evidence: the
    // refusal comes from inside the store's own transaction, and nothing changes.
    let org = OrgId::default();
    s.replace_all(&org, 1, &[head("system", 9, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    s.mark_rollback_suspected(at(T0 + 1)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "replace_all while flagged",
        &s.replace_all(&org, 2, &[head("system", 3, 2, CASE)?], at(T0 + 2))
            .await,
        &Err(StoreError::Constraint("ledger_rollback_suspected")),
    )?;
    let want = SavedHeads {
        epoch: Some(1),
        heads: vec![head("system", 9, 1, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)
}

async fn mark_rollback_idempotent<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_checkpoint_heads_mark_rollback_idempotent";
    // contract: SEC-007 — the flag is set once and keeps the first time it was suspected.
    check_eq(
        CASE,
        "unset",
        &s.rollback_suspected().await.ctx(CASE)?,
        &None,
    )?;
    s.mark_rollback_suspected(at(T0)).await.ctx(CASE)?;
    s.mark_rollback_suspected(at(T0 + 5)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "the first time",
        &s.rollback_suspected().await.ctx(CASE)?,
        &Some(at(T0)),
    )
}

async fn accept_heads_replaces_and_clears<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_accept_heads_replaces_and_clears";
    // contract: SEC-007 — accepting a flagged rollback makes the batch exactly the saved set of
    // its org, records its epoch and clears the flag, all together; another org is untouched.
    let (org, other) = (OrgId::default(), other_org(CASE)?);
    s.replace_all(
        &org,
        1,
        &[head("system", 9, 1, CASE)?, head("gateway", 4, 2, CASE)?],
        at(T0),
    )
    .await
    .ctx(CASE)?;
    s.save(&other, &[head("gateway", 7, 7, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    s.mark_rollback_suspected(at(T0 + 1)).await.ctx(CASE)?;
    s.accept_heads(&org, 2, &[head("system", 3, 4, CASE)?], at(T0 + 2))
        .await
        .ctx(CASE)?;
    let want = SavedHeads {
        epoch: Some(2),
        heads: vec![head("system", 3, 4, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)?;
    check_eq(
        CASE,
        "the flag",
        &s.rollback_suspected().await.ctx(CASE)?,
        &None,
    )?;
    check_eq(
        CASE,
        "the other org",
        &s.all(&other).await.ctx(CASE)?,
        &vec![head("gateway", 7, 7, CASE)?],
    )?;
    // Cleared, the saver may replace again.
    s.replace_all(&org, 2, &[head("system", 4, 5, CASE)?], at(T0 + 3))
        .await
        .ctx(CASE)
}

async fn accept_heads_refused_without_flag<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_accept_heads_refused_without_flag";
    // contract: SEC-007 — nothing to accept means nothing is written.
    let org = OrgId::default();
    s.replace_all(&org, 1, &[head("system", 9, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "accept_heads with no flag",
        &s.accept_heads(&org, 2, &[head("system", 3, 2, CASE)?], at(T0 + 1))
            .await,
        &Err(StoreError::Constraint("ledger_rollback_not_suspected")),
    )?;
    let want = SavedHeads {
        epoch: Some(1),
        heads: vec![head("system", 9, 1, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)
}

async fn accept_heads_duplicate_stream_writes_nothing<S: CheckpointHeadRepo>(s: &S) -> Outcome {
    const CASE: &str = "conformance_accept_heads_duplicate_stream_writes_nothing";
    // contract: SEC-007 — a batch that names a stream twice is refused whole: the flag stays set
    // and the saved heads and epoch are as before.
    let org = OrgId::default();
    s.replace_all(&org, 1, &[head("system", 9, 1, CASE)?], at(T0))
        .await
        .ctx(CASE)?;
    s.mark_rollback_suspected(at(T0 + 1)).await.ctx(CASE)?;
    let twice = [head("system", 3, 2, CASE)?, head("system", 4, 3, CASE)?];
    check_eq(
        CASE,
        "a stream twice",
        &s.accept_heads(&org, 2, &twice, at(T0 + 2)).await,
        &Err(StoreError::Constraint("ledger_checkpoint_heads")),
    )?;
    check_eq(
        CASE,
        "the flag",
        &s.rollback_suspected().await.ctx(CASE)?,
        &Some(at(T0 + 1)),
    )?;
    let want = SavedHeads {
        epoch: Some(1),
        heads: vec![head("system", 9, 1, CASE)?],
    };
    check_eq(CASE, "saved", &s.saved(&org).await.ctx(CASE)?, &want)
}
