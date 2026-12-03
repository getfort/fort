//! `BundleRepo::commit_apply` (design/15 §2.2, design/06 §2.9, R53): one transaction swaps the
//! active bundle, upserts the declared rows, replaces the bundle labels, commits the apply and
//! writes its outbox rows. A re-added name is a new row with a new id once its removal has
//! finished, and refuses the apply while it has not (S9, R55).

pub(in crate::sqlite) mod backfill;
mod backfill_rules;
pub(in crate::sqlite) mod backfill_widening;
pub(in crate::sqlite) mod live;
mod upsert;

use fort_core::gate::AgentIds;
use fort_core::ledger::LedgerDraft;
use fort_core::policy_ir::ProjectName;

pub(super) use live::{live_agent, live_project, live_tool_server};
pub(super) use upsert::{Src, upsert_agent, upsert_project, upsert_tool_server};

use super::approvals::rows::{Tx, begin, commit as commit_tx, constraint, db_error};
use super::bundles::{active_hash, get_apply};
use super::labels::replace_bundle;
use super::outbox;
use super::pool::SqliteDb;
use crate::error::StoreError;
use crate::types::{ApplyRecord, ApplyState, CommitApply, LabelTarget};

/// Any row or label in `fort-probe`: `ProbeRepo` is its only writer (R79).
fn names_probe(c: &CommitApply) -> bool {
    let labels = c.labels.iter().map(|l| match &l.target {
        LabelTarget::Project(p) | LabelTarget::ToolServer(p, _) => p,
        LabelTarget::Agent(k) => &k.project,
    });
    let mut names = c
        .projects
        .iter()
        .map(|p| &p.name)
        .chain(labels)
        .chain(c.agents.iter().map(|a| &a.key.project))
        .chain(c.tool_servers.iter().map(|t| &t.project));
    names.any(ProjectName::is_probe)
}

/// The staged apply `c` names, checked against the active bundle it was staged on.
async fn staged(tx: &mut Tx, c: &CommitApply) -> Result<ApplyRecord, StoreError> {
    let apply = get_apply(tx, c.apply_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let active = active_hash(tx, &c.org_id).await?;
    if apply.state != ApplyState::Staged
        || apply.org_id != c.org_id
        || active != apply.previous_hash
    {
        return Err(StoreError::Conflict);
    }
    if names_probe(c) {
        return Err(StoreError::Constraint("fort_probe_only"));
    }
    Ok(apply)
}

/// The rows and labels of `c`; its `AgentIds` and outbox drafts (the apply's record first).
async fn write_rows(
    tx: &mut Tx,
    src: &Src<'_>,
    c: &CommitApply,
) -> Result<(AgentIds, Vec<LedgerDraft>), StoreError> {
    for p in &c.projects {
        upsert_project(tx, src, p).await?;
    }
    let (mut ids, mut drafts) = (AgentIds::new(), vec![c.record.clone()]);
    for a in &c.agents {
        let (rec, draft) = upsert_agent(tx, src, a).await?;
        if let Some(rec) = rec {
            ids.insert(a.key.clone(), rec.agent);
        }
        drafts.extend(draft);
    }
    for t in &c.tool_servers {
        upsert_tool_server(tx, src, t).await?;
    }
    replace_bundle(tx, src.org, &c.labels, c.now).await?;
    Ok((ids, drafts))
}

/// Makes the apply's bundle active and marks the apply committed, recording who authorised it.
async fn activate(
    tx: &mut Tx,
    src: &Src<'_>,
    authorised_by: Option<&str>,
) -> Result<(), StoreError> {
    let (org, bundle, id, now) = (
        src.org.as_str(),
        src.bundle.as_bytes().as_slice(),
        src.apply.to_string(),
        src.now,
    );
    sqlx::query!(
        "INSERT INTO active_bundle (org_id, bundle_hash, apply_id, activated_at)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT (org_id) DO UPDATE SET
           bundle_hash = excluded.bundle_hash, apply_id = excluded.apply_id,
           activated_at = excluded.activated_at",
        org,
        bundle,
        id,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("active_bundle"))?;
    sqlx::query!(
        "UPDATE applies SET state = 'committed', finished_at = ?1, authorised_by = ?3
         WHERE id = ?2 AND state = 'staged'",
        now,
        id,
        authorised_by,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// `BundleRepo::commit_apply`, one transaction: any error returns before the commit, so the
/// transaction rolls back and nothing is written.
pub(super) async fn commit(
    db: &SqliteDb,
    c: CommitApply,
) -> Result<(ApplyRecord, AgentIds), StoreError> {
    let mut tx = begin(db).await?;
    let mut apply = staged(&mut tx, &c).await?;
    let authorised_by = c.authorised_by();
    let src = Src {
        org: &c.org_id,
        apply: c.apply_id,
        bundle: apply.bundle_hash,
        policy_apply: Some(c.apply_id),
        // A widening cannot commit without the proof that names `authorised_by` (O1), so an
        // apply that names one is the agents' last widening (APR-003 rule a', SPA-636).
        widening_apply: authorised_by.is_some().then_some(c.apply_id),
        now: c.now.as_millis(),
    };
    let (ids, drafts) = write_rows(&mut tx, &src, &c).await?;
    let by = authorised_by.map(|p| p.to_string());
    activate(&mut tx, &src, by.as_deref()).await?;
    outbox::insert(&mut tx, &drafts).await?;
    commit_tx(tx).await?;
    apply.state = ApplyState::Committed;
    apply.finished_at = Some(c.now);
    apply.authorised_by = authorised_by;
    Ok((apply, ids))
}
