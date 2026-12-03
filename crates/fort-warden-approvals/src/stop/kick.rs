//! Step 6 of a stop, and the restart after a release (design/03 §3.13, STP-006): the reconciler
//! is told about every covered agent through the injected core `ReconcileTrigger` (R78).

use std::sync::Arc;

use async_trait::async_trait;
use fort_core::AgentId;
use fort_core::approval::StopTarget;
use fort_store::error::StoreError;
use fort_store::repos::AgentRepo;

use super::{Inner, RETRY_EVERY};

/// Every agent a global stop or release covers. fortd passes [`RepoAgents`] over the store.
#[async_trait]
pub trait AgentDirectory: Send + Sync {
    /// Every live agent.
    async fn all_agents(&self) -> Result<Vec<AgentId>, StoreError>;
}

/// [`AgentDirectory`] over `AgentRepo::desired_all`: every live agent the reconciler converges
/// (design/06 §3.5.1; probe agents are the probe run's own).
pub struct RepoAgents(pub Arc<dyn AgentRepo>);

#[async_trait]
impl AgentDirectory for RepoAgents {
    async fn all_agents(&self) -> Result<Vec<AgentId>, StoreError> {
        let rows = self.0.desired_all().await?;
        Ok(rows.into_iter().map(|r| r.agent.id).collect())
    }
}

impl Inner {
    /// The agents whose open barriers `t` takes: the agent, or every agent the book has seen
    /// (an open in flight has a slot before it checks the stop set).
    pub(super) fn covered(&self, t: StopTarget) -> Vec<AgentId> {
        match t {
            StopTarget::Agent(a) => vec![a],
            StopTarget::All => self.deps.book.pending.agents(),
        }
    }

    /// Asks the reconciler to look at every agent `t` covers: `seen` at once, and for a global
    /// target every agent the directory lists, from a task that retries the listing every
    /// [`RETRY_EVERY`] until it succeeds.
    pub(super) fn kick(self: &Arc<Self>, t: StopTarget, seen: &[AgentId]) {
        for a in seen {
            self.deps.reconcile.enqueue(*a);
        }
        if t != StopTarget::All {
            return;
        }
        let inner = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match inner.deps.agents.all_agents().await {
                    Ok(all) => {
                        for a in all {
                            inner.deps.reconcile.enqueue(a);
                        }
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "cannot list agents to reconcile; retrying");
                        tokio::time::sleep(RETRY_EVERY).await;
                    }
                }
            }
        });
    }
}
