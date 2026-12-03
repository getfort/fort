//! [`HashWorkers`]: the bounded argon2 pool (design/05 §3.3, design/18 §2). A hash waits at most
//! `wait` for one of `concurrency` permits, then refuses as busy; the permit moves into the
//! blocking task, so a cancelled request still counts until its hash ends (AUTH-018).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why a hash did not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerError {
    /// No permit within the wait.
    Busy,
    /// The pool or the blocking task failed.
    Unavailable,
}

/// A shared, bounded pool for argon2 runs. Cloning shares the pool.
#[derive(Clone, Debug)]
pub struct HashWorkers {
    permits: Arc<Semaphore>,
    wait: Duration,
    runs: Arc<AtomicU64>,
}

impl HashWorkers {
    /// At most `concurrency` (at least 1) hashes at once; a caller waits at most `wait`.
    pub fn new(concurrency: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(concurrency.max(1))),
            wait,
            runs: Arc::new(AtomicU64::new(0)),
        }
    }

    /// One permit, waiting at most `wait`; each permit granted counts as one run.
    pub(crate) async fn permit(&self) -> Result<OwnedSemaphorePermit, WorkerError> {
        let permit = tokio::time::timeout(self.wait, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| WorkerError::Busy)?
            .map_err(|_| WorkerError::Unavailable)?;
        self.runs.fetch_add(1, Ordering::SeqCst);
        Ok(permit)
    }

    /// Runs `f` off the async threads under a permit.
    pub(crate) async fn run<T, F>(&self, f: F) -> Result<T, WorkerError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = self.permit().await?;
        tokio::task::spawn_blocking(move || {
            let out = f();
            drop(permit);
            out
        })
        .await
        .map_err(|_| WorkerError::Unavailable)
    }

    /// Hashes started so far (tests count them).
    #[cfg(test)]
    pub(crate) fn runs(&self) -> u64 {
        self.runs.load(Ordering::SeqCst)
    }
}
