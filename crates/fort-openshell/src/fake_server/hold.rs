//! `hold_next`: one call of one RPC held until the test releases it, so a test can act while
//! the call is in flight (SPA-464). `BeforeApply` holds before the effect, so a dropped hold
//! leaves nothing applied; `AfterApply` holds after the effect, so the effect stays when the
//! reply is lost. A dropped [`Hold`] fails the held call with `UNAVAILABLE`; it never hangs.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use tonic::Status;

use super::FakeServerError;

/// Where in the call the hold waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldMode {
    /// Before the effect: the call has been recorded and admitted, and nothing is applied.
    BeforeApply,
    /// After the effect and before the reply: the effect stays if the hold is dropped.
    AfterApply,
}

/// The RPCs a hold can stop: every write, and `LintProviderProfiles`, the one read the
/// daemon's lint needs (held before it answers, in either mode).
pub(crate) const HOLDABLE: [&str; 13] = [
    "CreateWorkspace",
    "DeleteWorkspace",
    "CreateSandbox",
    "StopSandbox",
    "StartSandbox",
    "DeleteSandbox",
    "UpdateConfig",
    "CreateProvider",
    "UpdateProvider",
    "DeleteProvider",
    "ConfigureProviderRefresh",
    "RotateProviderCredential",
    "LintProviderProfiles",
];

#[derive(Default)]
struct Inner {
    arrived: Notify,
    release: Notify,
    released: AtomicBool,
    closed: AtomicBool,
}

/// The test's side of a hold. Dropping it fails the held call.
pub struct Hold(Arc<Inner>);

impl Hold {
    /// Returns once the held call has reached its hold point.
    pub async fn arrived(&self) {
        self.0.arrived.notified().await;
    }

    /// Lets the held call go on. `true` the first time; `false` after that, when nothing
    /// happens.
    pub fn release(&self) -> bool {
        if self.0.released.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.0.release.notify_one();
        true
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::SeqCst);
        self.0.release.notify_one();
    }
}

/// The call's side of a hold.
pub(crate) struct Waiter(Arc<Inner>);

impl Waiter {
    /// Says the call arrived, then waits for the release, or fails if the hold is dropped.
    pub(crate) async fn wait(self) -> Result<(), Status> {
        self.0.arrived.notify_one();
        loop {
            if self.0.released.load(Ordering::SeqCst) {
                return Ok(());
            }
            if self.0.closed.load(Ordering::SeqCst) {
                return Err(Status::unavailable("held call dropped by the test"));
            }
            self.0.release.notified().await;
        }
    }
}

/// The armed holds, one per RPC.
#[derive(Default)]
pub(crate) struct Holds(Mutex<BTreeMap<String, (HoldMode, Arc<Inner>)>>);

impl Holds {
    pub(crate) fn arm(&self, rpc: &str, mode: HoldMode) -> Result<Hold, FakeServerError> {
        if !HOLDABLE.contains(&rpc) {
            return Err(FakeServerError::Unsupported(rpc.to_owned()));
        }
        let inner = Arc::new(Inner::default());
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(rpc.to_owned(), (mode, inner.clone()));
        Ok(Hold(inner))
    }

    /// The hold for the next call of `rpc` at `point`, taken so it holds one call only. A read
    /// has no effect, so either mode holds it at its one point.
    pub(crate) fn take(&self, rpc: &str, point: HoldMode) -> Option<Waiter> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (mode, _) = m.get(rpc)?;
        let read = rpc == "LintProviderProfiles";
        if *mode != point && !(read && point == HoldMode::BeforeApply) {
            return None;
        }
        m.remove(rpc).map(|(_, inner)| Waiter(inner))
    }
}
