//! Bringing memory in line with the store: at startup (design/03 §3.13 "Startup"), any
//! pending approval or active grant an active stop still covers is refused or revoked; after
//! an engage the store refused as already present, its stop is adopted.

use std::collections::HashMap;

use fort_core::approval::{ApprovalState, StopScope, StopSet};
use fort_core::notify::ApprovalEvent;
use fort_core::{AgentId, OrgId, StopId};
use fort_store::error::StoreError;
use fort_store::types::{ApprovalFilter, EngageRow, StopUnit};

use super::{Inner, covering_scope, refusal};
use crate::model::ApprovalStep;

impl Inner {
    /// Refuses and revokes, in the store and the indices, every pending approval and active
    /// grant `set` covers (startup consistency, design/03 §3.13).
    pub(super) async fn refuse_covered(&self, set: &StopSet) -> Result<(), StoreError> {
        let book = &self.deps.book;
        let now = self.deps.clock.now();
        let mut by_scope: HashMap<StopScope, (Vec<_>, Vec<_>)> = HashMap::new();
        let scope_of = |a: AgentId| set.covering(&a, &[]).map(|c| covering_scope(c, a));
        for a in book.deps.approval_repo.load_pending().await? {
            if let Some(s) = scope_of(a.agent_id) {
                by_scope.entry(s).or_default().0.push(a.id);
            }
        }
        for g in book.deps.grant_repo.load_active(now).await? {
            if let Some(s) = scope_of(g.agent_id) {
                by_scope.entry(s).or_default().1.push(g.id);
            }
        }
        for (scope, (approvals, grants)) in by_scope {
            let reason = refusal(scope);
            let repo = &book.deps.approval_repo;
            let (refused, revoked) = repo
                .refuse_and_revoke(&approvals, &grants, reason, now)
                .await?;
            self.settle(scope, &EngageRow { refused, revoked });
        }
        Ok(())
    }

    /// The store already holds an active stop for `unit`'s target (`stops_pkey`: an earlier
    /// attempt committed although it reported a failure; `stops_one_active`: another row).
    /// What the stop covers and the store still holds pending or active is refused and
    /// revoked; covered grants and the pending approvals the store no longer holds pending
    /// leave the index. Returns the store's stop id, which the caller puts in the set only
    /// after this succeeded, so a release names a row the store has.
    pub(super) async fn adopt(&self, unit: &StopUnit) -> Result<Option<StopId>, StoreError> {
        let (scope, ours) = (unit.stop.scope, unit.stop.id);
        let rows = self.deps.stop_repo.load_active().await?;
        let theirs = rows.iter().find(|r| r.scope == scope).map(|r| r.id);
        // The store may have opened approvals or granted since that row: refuse what it covers.
        let mut only = StopSet::default();
        match scope {
            StopScope::Agent(a) => {
                only.agents.insert(a, ours);
            }
            StopScope::All => only.global = Some(ours),
        }
        self.refuse_covered(&only).await?;
        self.drop_grants(scope);
        let book = &self.deps.book;
        let filter = ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: match scope {
                StopScope::Agent(a) => Some(a),
                StopScope::All => None,
            },
            state: None,
        };
        for a in book.pending_snapshot(&filter) {
            let Some((stored, _)) = book.deps.approval_repo.get(a.id).await? else {
                continue;
            };
            if stored.state == ApprovalState::Pending {
                continue;
            }
            book.settle(a.id, ApprovalStep::Refuse);
            if let Some(reason) = stored.refusal_reason {
                let ev = ApprovalEvent::Refused { id: a.id, reason };
                book.publish_for(a.project_id, ev);
            }
        }
        Ok(theirs)
    }

    /// Replaces stop `ours` with the store's `theirs` for `scope`, if the set still holds it.
    pub(super) fn swap(&self, scope: StopScope, ours: StopId, theirs: StopId) {
        self.update(|set| match scope {
            StopScope::Agent(a) => {
                if set.agents.get(&a) == Some(&ours) {
                    set.agents.insert(a, theirs);
                }
            }
            StopScope::All => {
                if set.global == Some(ours) {
                    set.global = Some(theirs);
                }
            }
        });
    }
}
