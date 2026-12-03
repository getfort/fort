//! Start-up tool-container adoption against `main`'s reconciler (impl-plan §1a; coordinator
//! decision on #206, option A): containers that survived a restart are adopted before any tool
//! server is deployed, so none is deployed twice. Agents, stops and projects reconcile from the
//! start; only tool deployment waits. Replaced by M08e2's adoption sweep (#191).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ProjectId;
use fort_core::runtime::ApplyId;
use fort_core::toolhost::{ToolServerId, ToolServerName, ToolServerStatus};
use fort_store::repos::ToolServerRepo;
use fort_store::types::Desired;
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerSpec};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::reconciler::Deferred;
use fort_api::ApplyTrigger;

/// The first retry delay, and the longest.
const BACKOFF: (Duration, Duration) = (Duration::from_secs(2), Duration::from_mins(1));

/// The tool host the reconciler gets: `ensure` and `remove` refuse with `DockerUnavailable`
/// until adoption has succeeded once, which fails just that tool-server step for the queue to
/// retry. Everything else passes straight through.
pub(crate) struct AdoptGate {
    inner: Arc<dyn ToolHost>,
    open: AtomicBool,
}

impl AdoptGate {
    pub(crate) fn new(inner: Arc<dyn ToolHost>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            open: AtomicBool::new(false),
        })
    }

    pub(crate) fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
    }

    fn opened(&self) -> Result<(), ToolHostError> {
        if self.open.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(ToolHostError::DockerUnavailable)
        }
    }
}

#[async_trait]
impl ToolHost for AdoptGate {
    async fn ensure(&self, spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        self.opened()?;
        self.inner.ensure(spec).await
    }

    async fn remove(&self, id: &ToolServerId) -> Result<(), ToolHostError> {
        self.opened()?;
        self.inner.remove(id).await
    }

    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        self.inner.status(id).await
    }

    async fn adopt(
        &self,
        desired: &[ToolServerSpec],
    ) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        self.inner.adopt(desired).await
    }

    fn endpoint(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup {
        self.inner.endpoint(project, name)
    }

    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        self.inner.subscribe()
    }

    async fn remove_probe(&self, probe_id: &ApplyId) -> Result<u32, ToolHostError> {
        self.inner.remove_probe(probe_id).await
    }
}

/// The specs adoption may re-link: only servers still wanted (`desired = Present`), as #191's
/// `wanted_specs` does. An `Absent` row is never passed, so it is never recreated; a spec that
/// doesn't decode is left out and logged, and every other server is adopted.
async fn wanted(rows: &dyn ToolServerRepo) -> Result<Vec<ToolServerSpec>, ()> {
    let rows = rows.desired_all().await.map_err(|_| ())?;
    let mut specs = Vec::with_capacity(rows.len());
    for r in rows.iter().filter(|r| r.desired == Desired::Present) {
        match serde_json::from_str::<ToolServerSpec>(&r.spec_json) {
            Ok(s) => specs.push(s),
            Err(_) => {
                tracing::error!(tool_server = %r.id, "stored tool-server spec does not decode; not adopted");
            }
        }
    }
    Ok(specs)
}

/// Adopts until it succeeds (2 s apart, doubling to 60 s), then opens `gate` and queues every
/// key so the held tool servers converge at once. Ends at `cancel`.
pub(crate) fn adopt(
    host: Arc<dyn ToolHost>,
    rows: Arc<dyn ToolServerRepo>,
    gate: Arc<AdoptGate>,
    deferred: Arc<Deferred>,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) -> JoinHandle<()> {
    tasks.spawn(async move {
        let mut wait = BACKOFF.0;
        for attempt in 1u32.. {
            let done = match wanted(rows.as_ref()).await {
                Ok(specs) => host.adopt(&specs).await.is_ok(),
                Err(()) => false,
            };
            if done {
                gate.open();
                deferred.enqueue_all();
                tracing::info!(attempt, "tool containers adopted");
                return;
            }
            if attempt == 1 || attempt % 10 == 0 {
                tracing::warn!(attempt, "tool-container adoption failed; tool servers wait");
            }
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = (wait * 2).min(BACKOFF.1);
        }
    })
}

#[cfg(test)]
#[path = "tool_adopt_tests.rs"]
mod tests;
