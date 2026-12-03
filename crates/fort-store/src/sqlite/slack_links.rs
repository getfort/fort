//! `slack_links` (design/05 §2.10): one Slack user per principal and one principal per Slack
//! user. A principal's new link replaces its old one.

use fort_core::PrincipalId;
use fort_core::identity::{SlackTeamId, SlackUserId};
use fort_core::ledger::SystemRecord;

use super::approvals::rows::{begin, commit, db_error, parse};
use super::outbox;
use super::principal_groups::{actor_of, get};
use super::projects::Res;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::types::Principal;

/// The principal linked to a Slack user.
pub(super) async fn find(
    s: &SqliteStore,
    t: &SlackTeamId,
    u: &SlackUserId,
) -> Res<Option<Principal>> {
    let mut conn = s.state.reader().acquire().await.map_err(db_error)?;
    let (team, user) = (t.as_str(), u.as_str());
    let id = sqlx::query_scalar!(
        "SELECT principal_id FROM slack_links WHERE slack_team_id = ?1 AND slack_user_id = ?2",
        team,
        user,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    match id {
        Some(id) => get(&mut conn, &id).await,
        None => Ok(None),
    }
}

/// ✉ Links `id` to the Slack user: `NotFound` for an unknown principal, and
/// `Constraint("slack_links_user")` when the Slack user is linked to another principal.
pub(super) async fn link(
    s: &SqliteStore,
    id: &PrincipalId,
    t: &SlackTeamId,
    u: &SlackUserId,
    rec: SystemRecord,
) -> Res<()> {
    let mut tx = begin(&s.state).await?;
    let pid = id.to_string();
    let org = get(&mut tx, &pid)
        .await?
        .ok_or(StoreError::NotFound)?
        .org_id;
    let (team, user) = (t.as_str(), u.as_str());
    let other = sqlx::query_scalar!(
        "SELECT principal_id FROM slack_links WHERE slack_team_id = ?1 AND slack_user_id = ?2",
        team,
        user,
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if other.is_some_and(|o| o != pid) {
        return Err(StoreError::Constraint("slack_links_user"));
    }
    let (org, at, by) = (
        org.as_str(),
        rec.ts().as_millis(),
        actor_of(&rec).to_string(),
    );
    sqlx::query!(
        "INSERT INTO slack_links (principal_id, org_id, slack_team_id, slack_user_id, linked_at,
           linked_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (principal_id) DO UPDATE SET slack_team_id = ?3, slack_user_id = ?4,
           linked_at = ?5, linked_by = ?6",
        pid,
        org,
        team,
        user,
        at,
        by,
    )
    .execute(&mut *tx)
    .await
    .map_err(super::approvals::rows::constraint("slack_links"))?;
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await
}

/// ✉ Removes the principal's link; `NotFound` when it has none.
pub(super) async fn unlink(s: &SqliteStore, id: &PrincipalId, rec: SystemRecord) -> Res<()> {
    let mut tx = begin(&s.state).await?;
    let pid = id.to_string();
    let done = sqlx::query!("DELETE FROM slack_links WHERE principal_id = ?1", pid)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await
}

/// The principal's Slack team and user, if linked.
pub(super) async fn of(
    s: &SqliteStore,
    id: &PrincipalId,
) -> Res<Option<(SlackTeamId, SlackUserId)>> {
    let pid = id.to_string();
    let row = sqlx::query!(
        "SELECT slack_team_id, slack_user_id FROM slack_links WHERE principal_id = ?1",
        pid,
    )
    .fetch_optional(s.state.reader())
    .await
    .map_err(db_error)?;
    row.map(|r| Ok((parse(&r.slack_team_id)?, parse(&r.slack_user_id)?)))
        .transpose()
}
