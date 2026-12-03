//! Shutdown's drain of the API's detached work (M08i2, design/06 §3.3 step 2). Mutations run on
//! their own task, so a request deadline or a dropped client neither stops them nor leaves them
//! half done; those tasks are tracked here, so shutdown can wait for them before the ledger
//! writer closes. Once the drain starts, new mutations are refused with `ShuttingDown`, and every
//! open `WatchAgents` and `GetToolLogs` stream ends with `UNAVAILABLE`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

use crate::error::ApiError;

/// The API's detached mutations and long streams, shared by every service of one router.
#[derive(Clone, Debug, Default)]
pub struct Drain {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    tasks: TaskTracker,
    closing: CancellationToken,
    /// Held while a mutation is admitted and while the drain closes, so no mutation can be
    /// admitted after the drain has counted what is running.
    gate: Mutex<()>,
}

/// A mutation the drain counts until it is dropped; shutdown waits for it.
#[derive(Debug)]
pub(crate) struct Admitted(TaskTrackerToken);

impl Admitted {
    /// Spawns `f` on its own task now and returns its answer; a task that panics is
    /// `INTERNAL`. The task keeps the admission, so the drain waits for it even when the caller
    /// goes away.
    pub(crate) fn run<T: Send + 'static>(
        self,
        f: impl Future<Output = Result<T, ApiError>> + Send + 'static,
    ) -> impl Future<Output = Result<T, ApiError>> + Send + 'static {
        let token = self.0;
        let task = tokio::spawn(async move {
            let _counted = token;
            f.await
        });
        async move { task.await.map_err(|_| ApiError::Internal)? }
    }
}

impl Drain {
    /// Runs `f` on its own tracked task and waits for it; a task that panics is `INTERNAL`.
    /// Once the drain has started, nothing is spawned and the answer is `ShuttingDown`.
    pub(crate) fn spawned<T: Send + 'static>(
        &self,
        f: impl Future<Output = Result<T, ApiError>> + Send + 'static,
    ) -> impl Future<Output = Result<T, ApiError>> + Send + 'static {
        let task = self.admit().map(|a| a.run(f));
        async move { task?.await }
    }

    /// Admits one mutation, or refuses it with `ShuttingDown` once the drain has started. A
    /// caller that reserved something first undoes it when this refuses.
    pub(crate) fn admit(&self) -> Result<Admitted, ApiError> {
        let _gate = self
            .inner
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.inner.closing.is_cancelled() {
            return Err(ApiError::ShuttingDown);
        }
        Ok(Admitted(self.inner.tasks.token()))
    }

    /// Cancelled when the drain starts: long streams select on it and end.
    pub(crate) fn closing(&self) -> CancellationToken {
        self.inner.closing.clone()
    }

    /// Refuses new mutations, ends every open stream, then waits up to `timeout` for the
    /// mutations already running. Returns how many are still running when it gives up (0 when
    /// all finished); each of those commits whole or not at all, since every mutation writes its
    /// state change and its ledger fact in one transaction (LED-017).
    pub async fn drain(&self, timeout: Duration) -> usize {
        {
            let _gate = self
                .inner
                .gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.inner.closing.cancel();
            self.inner.tasks.close();
        }
        if tokio::time::timeout(timeout, self.inner.tasks.wait())
            .await
            .is_ok()
        {
            return 0;
        }
        self.inner.tasks.len()
    }
}

#[cfg(test)]
#[path = "drain_tests.rs"]
mod tests;
