//! The reconciler's project repo (SPA-487): the store, telling the identity service after a
//! project is created or its removal completes, so the authorisation set gains or drops it
//! (design/05 §2.12, §2.13). `fort-reconciler` does not change.

use std::sync::Arc;

use async_trait::async_trait;
use fort_api::ProjectSetListener;
use fort_api::authz::ScopeLookup;
use fort_authz::IdentityService;
use fort_core::ProjectId;
use fort_core::ledger::LedgerDraft;
use fort_core::runtime::ProjectState;
use fort_store::StoreError;
use fort_store::repos::ProjectRepo;
use fort_store::types::{
    NewProject, OrgId, PageOf, Project, ProjectQuery, RequestKey, TimestampMs,
};

/// The reconciler's `ProjectRepo`: `inner`, telling `listener` after a successful `create` or
/// `set_state(.., Deleted, ..)` (the soft delete that ends a removal). Every other call, and
/// every error, passes through unchanged and tells no one.
pub(crate) struct RebuildOnChange {
    pub(crate) inner: Arc<dyn ProjectRepo>,
    pub(crate) listener: Arc<dyn ProjectSetListener>,
    /// The API's scope lookup, whose cache a completed removal clears (SPA-491).
    pub(crate) scopes: Arc<dyn ScopeLookup>,
}

#[async_trait]
impl ProjectRepo for RebuildOnChange {
    async fn list(&self, q: ProjectQuery) -> Result<PageOf<Project>, StoreError> {
        self.inner.list(q).await
    }

    async fn resolve(&self, org: &OrgId, id_or_name: &str) -> Result<Option<Project>, StoreError> {
        self.inner.resolve(org, id_or_name).await
    }

    async fn create(
        &self,
        p: NewProject,
        rec: LedgerDraft,
        req: Option<&RequestKey>,
    ) -> Result<Project, StoreError> {
        let made = self.inner.create(p, rec, req).await?;
        self.listener.project_set_changed().await;
        Ok(made)
    }

    async fn set_state(
        &self,
        id: ProjectId,
        s: ProjectState,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.set_state(id, s, reason, now).await?;
        if s == ProjectState::Deleted {
            self.listener.project_set_changed().await;
            // A project looked up while live is cached as live; the removal's own apply commit
            // cleared the cache before this soft delete, so only a clear now is late enough.
            self.scopes.invalidate();
        }
        Ok(())
    }
}

/// `store` for the reconciler, with `identity` rebuilt after a project is created or deleted,
/// and `scopes` cleared after a removal completes.
pub(crate) fn reconciler_projects(
    store: Arc<dyn ProjectRepo>,
    identity: Arc<IdentityService>,
    scopes: Arc<dyn ScopeLookup>,
) -> Arc<dyn ProjectRepo> {
    Arc::new(RebuildOnChange {
        inner: store,
        listener: identity,
        scopes,
    })
}

#[cfg(test)]
#[path = "project_set_tests.rs"]
mod tests;
