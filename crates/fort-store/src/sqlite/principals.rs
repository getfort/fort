//! `IdentityRepo` over `principals` (design/15 §2.2, design/05 §6). Rust allows one
//! `impl IdentityRepo` block, so it lives here and each method calls its module: tokens in
//! `tokens`, roles in `roles`, bindings and the snapshot in `bindings`, Slack links in
//! `slack_links`, group rows in `principal_groups`. Every ✉ method writes its record to the
//! outbox in its own transaction (RBAC-006); a refusal returns before that write.

use async_trait::async_trait;
use fort_core::identity::{
    BindingId, IssuerUrl, PrincipalKind, RoleName, SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::SystemRecord;
use fort_core::{OrgId, PrincipalId};

use super::approvals::rows::{begin, commit, constraint, db_error, parse};
use super::principal_groups::{PrincipalRow, actor_of, get, kind_text};
use super::projects::{Res, bad_token, page_of};
use super::shells::SqliteStore;
use super::{bindings, outbox, principal_groups, roles, slack_links, tokens};
use crate::error::StoreError;
use crate::repos::IdentityRepo;
use crate::types::{
    AdminHolders, AuthzSnapshot, BindOutcome, Binding, BindingFilter, DeletedServiceAccount,
    NewBinding, NewServiceAccount, NewToken, NewUser, Page, PageOf, Principal, PrincipalFilter,
    Role, StoredToken, TimestampMs, TokenInfo, UserSeen,
};

async fn reader(s: &SqliteStore) -> Res<sqlx::pool::PoolConnection<sqlx::Sqlite>> {
    s.state.reader().acquire().await.map_err(db_error)
}

impl SqliteStore {
    async fn find_user(&self, org: &OrgId, iss: &IssuerUrl, sub: &str) -> Res<Option<Principal>> {
        let (org, iss) = (org.as_str(), iss.as_str());
        let id = sqlx::query_scalar!(
            "SELECT id FROM principals WHERE org_id = ?1 AND oidc_iss = ?2 AND oidc_sub = ?3 AND kind = 'user'",
            org,
            iss,
            sub,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        match id {
            Some(id) => get(&mut *reader(self).await?, &id).await,
            None => Ok(None),
        }
    }

    async fn list(&self, f: &PrincipalFilter, page: Page) -> Res<PageOf<Principal>> {
        let after = page.after.as_ref().map(|t| t.as_str().to_owned());
        if let Some(a) = &after {
            parse::<PrincipalId>(a).map_err(bad_token)?;
        }
        let (org, kind) = (f.org.as_str(), f.kind.map(kind_text));
        let limit = page.effective_limit();
        let (disabled, fetch) = (f.include_disabled, i64::from(limit) + 1);
        let rows = sqlx::query_as!(
            PrincipalRow,
            "SELECT id, org_id, kind, oidc_iss, oidc_sub, name, display, placeholder, disabled_at,
               disabled_by, groups_observed_at, last_seen_at, created_at, created_by
             FROM principals
             WHERE org_id = ?1 AND (?2 IS NULL OR kind = ?2) AND (?3 OR disabled_at IS NULL)
               AND (?4 IS NULL OR id > ?4)
             ORDER BY id LIMIT ?5",
            org,
            kind,
            disabled,
            after,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let mut conn = reader(self).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            items.push(r.load(&mut conn).await?);
        }
        Ok(page_of(items, limit, |p| p.id.to_string()))
    }

    async fn insert_user(&self, u: &NewUser, rec: SystemRecord) -> Res<Principal> {
        let mut tx = begin(&self.state).await?;
        let (id, org, iss) = (u.id.to_string(), u.org_id.as_str(), u.iss.as_str());
        let taken = sqlx::query_scalar!(
            "SELECT count(*) AS n FROM principals WHERE org_id = ?1 AND oidc_iss = ?2 AND oidc_sub = ?3 AND kind = 'user'",
            org,
            iss,
            u.sub,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        if taken > 0 {
            return Err(StoreError::Constraint("principals_oidc"));
        }
        let (placeholder, now, by) = (
            i64::from(u.placeholder),
            u.now.as_millis(),
            u.created_by.as_str(),
        );
        sqlx::query!(
            "INSERT INTO principals (id, org_id, kind, oidc_iss, oidc_sub, display, placeholder,
               created_at, created_by)
             VALUES (?1, ?2, 'user', ?3, ?4, ?5, ?6, ?7, ?8)",
            id,
            org,
            iss,
            u.sub,
            u.display,
            placeholder,
            now,
            by,
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("principals"))?;
        outbox::insert(&mut tx, &[rec]).await?;
        let p = get(&mut tx, &id).await?.ok_or(StoreError::Corrupt)?;
        commit(tx).await?;
        Ok(p)
    }

    async fn insert_account(&self, a: &NewServiceAccount, rec: SystemRecord) -> Res<Principal> {
        let mut tx = begin(&self.state).await?;
        let (id, org, name) = (a.id.to_string(), a.org_id.as_str(), a.name.as_str());
        let taken = sqlx::query_scalar!(
            "SELECT count(*) AS n FROM principals
             WHERE org_id = ?1 AND kind = 'service_account' AND name = ?2",
            org,
            name,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        if taken > 0 {
            return Err(StoreError::Constraint("principals_sa_name"));
        }
        let (now, by) = (a.now.as_millis(), a.created_by.as_str());
        sqlx::query!(
            "INSERT INTO principals (id, org_id, kind, name, display, created_at, created_by)
             VALUES (?1, ?2, 'service_account', ?3, ?4, ?5, ?6)",
            id,
            org,
            name,
            a.display,
            now,
            by,
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("principals"))?;
        outbox::insert(&mut tx, &[rec]).await?;
        let p = get(&mut tx, &id).await?.ok_or(StoreError::Corrupt)?;
        commit(tx).await?;
        Ok(p)
    }

    async fn delete_account(
        &self,
        id: &PrincipalId,
        rec: SystemRecord,
    ) -> Res<DeletedServiceAccount> {
        let mut tx = begin(&self.state).await?;
        let pid = id.to_string();
        let found = get(&mut tx, &pid).await?;
        if found.is_none_or(|p| p.kind != PrincipalKind::ServiceAccount) {
            return Err(StoreError::NotFound);
        }
        let (at, by) = (rec.ts().as_millis(), actor_of(&rec).to_string());
        sqlx::query!(
            "UPDATE principals SET disabled_at = coalesce(disabled_at, ?1),
               disabled_by = coalesce(disabled_by, ?2) WHERE id = ?3",
            at,
            by,
            pid,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let revoked_tokens = tokens::revoke_all(&mut tx, &pid, at, &by).await?;
        let removed_bindings = bindings::delete_of_principal(&mut tx, &pid).await?;
        outbox::insert(&mut tx, &[rec]).await?;
        let principal = get(&mut tx, &pid).await?.ok_or(StoreError::Corrupt)?;
        commit(tx).await?;
        Ok(DeletedServiceAccount {
            principal,
            revoked_tokens,
            removed_bindings,
        })
    }

    async fn disable(
        &self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Res<()> {
        let mut tx = begin(&self.state).await?;
        let pid = id.to_string();
        super::local_accounts::invalidate::disabled(&mut tx, id, disabled, at, &actor_of(&rec))
            .await?;
        let (at, by) = if disabled {
            (Some(at.as_millis()), Some(actor_of(&rec).to_string()))
        } else {
            (None, None)
        };
        let done = sqlx::query!(
            "UPDATE principals SET disabled_at = ?1, disabled_by = ?2 WHERE id = ?3",
            at,
            by,
            pid,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        outbox::insert(&mut tx, &[rec]).await?;
        commit(tx).await
    }
}

#[async_trait]
impl IdentityRepo for SqliteStore {
    async fn get_principal(&self, id: &PrincipalId) -> Res<Option<Principal>> {
        get(&mut *reader(self).await?, &id.to_string()).await
    }

    async fn find_user_by_oidc(
        &self,
        org: &OrgId,
        iss: &IssuerUrl,
        sub: &str,
    ) -> Res<Option<Principal>> {
        self.find_user(org, iss, sub).await
    }

    async fn find_by_slack(&self, t: &SlackTeamId, u: &SlackUserId) -> Res<Option<Principal>> {
        slack_links::find(self, t, u).await
    }

    async fn list_principals(&self, f: &PrincipalFilter, page: Page) -> Res<PageOf<Principal>> {
        self.list(f, page).await
    }

    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Res<Principal> {
        self.insert_user(u, rec).await
    }

    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Res<()> {
        principal_groups::touch(self, id, seen).await
    }

    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Res<bool> {
        principal_groups::claim(self, id, display).await
    }

    async fn create_service_account(
        &self,
        a: &NewServiceAccount,
        rec: SystemRecord,
    ) -> Res<Principal> {
        self.insert_account(a, rec).await
    }

    async fn delete_service_account(
        &self,
        id: &PrincipalId,
        rec: SystemRecord,
    ) -> Res<DeletedServiceAccount> {
        self.delete_account(id, rec).await
    }

    async fn set_disabled(
        &self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Res<()> {
        self.disable(id, disabled, at, rec).await
    }

    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Res<TokenInfo> {
        tokens::insert(self, t, rec).await
    }

    async fn find_token_by_prefix(&self, p: &TokenPrefix) -> Res<Option<StoredToken>> {
        tokens::by_prefix(self, p).await
    }

    async fn list_tokens(
        &self,
        org: &OrgId,
        principal: Option<&PrincipalId>,
        page: Page,
    ) -> Res<PageOf<TokenInfo>> {
        tokens::list(self, org, principal, page).await
    }

    async fn count_active_tokens(&self, principal: &PrincipalId, now: TimestampMs) -> Res<u32> {
        tokens::count_active(self, principal, now).await
    }

    async fn revoke_token(
        &self,
        id: &TokenId,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Res<TokenInfo> {
        tokens::revoke(self, id, at, rec).await
    }

    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> Res<()> {
        tokens::touch(self, id, at).await
    }

    async fn list_roles(&self, org: &OrgId) -> Res<Vec<Role>> {
        roles::list(&mut *reader(self).await?, org).await
    }

    async fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> Res<()> {
        roles::put(self, org, r, rec).await
    }

    async fn delete_role(&self, org: &OrgId, name: &RoleName, rec: SystemRecord) -> Res<()> {
        roles::delete(self, org, name, rec).await
    }

    async fn sync_builtin_roles(
        &self,
        org: &OrgId,
        cat: &[Role],
        rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
    ) -> Res<u32> {
        // `async_trait` pins the elided lifetime of `dyn Fn(&Role)` to this call instead of
        // leaving it higher-ranked, so `rec` only takes references that outlive the call. It
        // gets leaked copies of the few catalogue roles, once per start (as the fake does).
        let rec = |r: &Role| rec(Box::leak(Box::new(r.clone())));
        roles::sync_builtins(self, org, cat, &rec).await
    }

    async fn list_bindings(&self, f: &BindingFilter) -> Res<Vec<Binding>> {
        bindings::list(&mut *reader(self).await?, f).await
    }

    async fn insert_binding(&self, b: &NewBinding, rec: SystemRecord) -> Res<BindOutcome> {
        bindings::insert(self, b, rec).await
    }

    async fn delete_binding(&self, id: &BindingId, rec: SystemRecord) -> Res<Binding> {
        bindings::delete(self, id, rec).await
    }

    async fn authz_snapshot(&self, org: &OrgId) -> Res<AuthzSnapshot> {
        bindings::snapshot(self, org).await
    }

    async fn admin_holders(&self, org: &OrgId, group_seen_after: TimestampMs) -> Res<AdminHolders> {
        bindings::admin_holders(self, org, group_seen_after).await
    }

    async fn link_slack(
        &self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
        rec: SystemRecord,
    ) -> Res<()> {
        slack_links::link(self, id, t, u, rec).await
    }

    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Res<()> {
        slack_links::unlink(self, id, rec).await
    }

    async fn slack_link_of(&self, id: &PrincipalId) -> Res<Option<(SlackTeamId, SlackUserId)>> {
        slack_links::of(self, id).await
    }
}

/// Require a real OIDC user before OIDC-only mutation paths.
pub(super) async fn local_oidc_guard(s: &SqliteStore, id: &PrincipalId) -> Res<()> {
    let pid = id.to_string();
    let p = sqlx::query_scalar!("SELECT kind FROM principals WHERE id=?1", pid)
        .fetch_optional(s.state.reader())
        .await
        .map_err(db_error)?
        .ok_or(StoreError::NotFound)?;
    if p != "user" {
        return Err(StoreError::Constraint("oidc_user_required"));
    }
    Ok(())
}
