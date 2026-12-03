//! The one-time backfill of `agents.widening_apply_id` (SPA-636, APR-003 rule a'), run by
//! [`crate::sqlite::migrate`] on every start of `state.db` once its migrations are current and
//! `applies.authorised_by` is filled, before anything is served.
//!
//! Migration 0013 adds the column empty. `commit_apply` sets it from then on; for agents that
//! existed before, this names the last widening apply that widened each one, read from the
//! applies' own stored diffs (`diff_json`, envelope version 1, whose `diff.changes` keep every
//! widening: POL-017 never truncates them). JSON is read in Rust (design/15 §2.1.4).
//!
//! How the history is read is [`super::backfill_rules`]: commit order from the bundle chain,
//! never a clock; the agent's certain widener goes to `agents.widening_apply_id`, and every other
//! the history cannot rule out to `agent_legacy_wideners`, so APR-003 rule a' bars each one's
//! applier and pre-approver (Codex P0s on #441, coordinator: fail toward more bar). A
//! proof-bearing apply's diff that does not read at all (another envelope version, not JSON, no
//! `diff` object, a `changes` that is not a list of changes with a string `class` and
//! string-or-null names) is `Corrupt`: nothing is written and no marker either, so fortd does not
//! start, and the error log names the apply id and what to do, never the envelope (coordinator
//! decision on #441).
//!
//! One transaction reads the marker, fills the rows and writes the marker, so a crash or a
//! failure leaves neither and the next start does it all again.

use super::super::approvals::rows::{Tx, begin, commit, constraint, db_error};
use super::super::pool::SqliteDb;
use super::backfill_rules::{Apply, Order, parse, wideners};
use crate::error::StoreError;
use crate::types::{MetaKey, TimestampMs};

/// Fills `agents.widening_apply_id` from the committed widening applies, once per database.
pub(in crate::sqlite) async fn widening_apply(
    db: &SqliteDb,
    now: TimestampMs,
) -> Result<(), StoreError> {
    let key = MetaKey::AgentsWideningApplyBackfilled.as_str();
    let mut tx = begin(db).await?;
    let done = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    if done.is_some() {
        return commit(tx).await;
    }
    let filled = fill(&mut tx).await?;
    let at = now.as_millis().to_string();
    sqlx::query!(
        "INSERT INTO schema_meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO NOTHING",
        key,
        at
    )
    .execute(&mut *tx)
    .await
    .map_err(constraint("schema_meta"))?;
    commit(tx).await?;
    tracing::info!(filled, "agents.widening_apply_id backfilled");
    Ok(())
}

/// Names each agent's wideners; returns how many agents got one or more.
async fn fill(tx: &mut Tx) -> Result<usize, StoreError> {
    let applies = committed(tx).await?;
    let active = sqlx::query!("SELECT org_id, apply_id FROM active_bundle")
        .fetch_all(&mut **tx)
        .await
        .map_err(db_error)?;
    let active: Vec<_> = active.into_iter().map(|r| (r.org_id, r.apply_id)).collect();
    let order = Order::of(&applies, &active);
    let agents = sqlx::query!(
        r#"SELECT a.id, a.org_id, a.name, p.name AS project, a.policy_apply_id AS "last!"
           FROM agents a JOIN projects p ON p.id = a.project_id
          WHERE a.widening_apply_id IS NULL AND a.policy_apply_id IS NOT NULL"#
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let mut filled = 0_usize;
    for agent in agents {
        let at = (agent.org_id.as_str(), agent.last.as_str());
        let named = (agent.project.as_str(), agent.name.as_str());
        let (certain, maybe) = wideners(&applies, &order, at, named);
        record(tx, (&agent.org_id, &agent.id), certain, &maybe).await?;
        filled += usize::from(certain.is_some() || !maybe.is_empty());
    }
    Ok(filled)
}

/// Every committed apply, each proof-bearing one with its diff read; an unreadable one stops
/// start-up, naming it.
async fn committed(tx: &mut Tx) -> Result<Vec<Apply>, StoreError> {
    let rows = sqlx::query!(
        r#"SELECT id, org_id, bundle_hash, previous_hash, authorised_by IS NOT NULL AS "proof!: bool",
             diff_version, diff_json
           FROM applies WHERE state = 'committed' ORDER BY id"#
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let mut applies = Vec::with_capacity(rows.len());
    for row in rows {
        let diff = if row.proof {
            Some(parse(row.diff_version, &row.diff_json).inspect_err(|_| {
                tracing::error!(
                    apply_id = %row.id,
                    "fortd cannot start: the stored diff of widening apply {} cannot be read, so \
                     Fort cannot tell which agents it widened. Nothing was changed. Restore \
                     state.db from the backup this upgrade took before migrating, or contact \
                     support with this apply id",
                    row.id
                );
            })?)
        } else {
            None
        };
        applies.push(Apply {
            id: row.id,
            org: row.org_id,
            bundle: row.bundle_hash,
            previous: row.previous_hash,
            diff,
        });
    }
    Ok(applies)
}

/// Writes one agent's wideners: the certain one on the row, the others beside it.
async fn record(
    tx: &mut Tx,
    (org, agent): (&str, &str),
    certain: Option<&str>,
    maybe: &[&str],
) -> Result<(), StoreError> {
    if let Some(apply) = certain {
        sqlx::query!(
            "UPDATE agents SET widening_apply_id = ?1 WHERE id = ?2 AND widening_apply_id IS NULL",
            apply,
            agent
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    }
    for apply in maybe {
        sqlx::query!(
            "INSERT INTO agent_legacy_wideners (org_id, agent_id, apply_id) VALUES (?1, ?2, ?3)
                 ON CONFLICT (agent_id, apply_id) DO NOTHING",
            org,
            agent,
            apply
        )
        .execute(&mut **tx)
        .await
        .map_err(constraint("agent_legacy_wideners"))?;
    }
    Ok(())
}
