//! Write intents: the adapter registers one immediately before every attempt of every
//! interceptable gateway write, and the interceptor's validate phase consumes it, so only
//! fortd's own writes are admitted (design/06 §2.8, design/07 §2.1, ICP-004).
//!
//! OpenShell re-runs interceptors when a `request_id` is replayed, so each retry registers again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::runtime::OpId;
use crate::time::MonotonicInstant;

/// The kinds of gateway write the interceptor admits only with a matching intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteKind {
    /// `CreateSandbox`.
    CreateSandbox,
    /// `DeleteSandbox`.
    DeleteSandbox,
    /// `UpdateConfig` with a sandbox policy.
    UpdatePolicy,
    /// `CreateProvider`.
    CreateProvider,
    /// `UpdateProvider`.
    UpdateProvider,
    /// `DeleteProvider`.
    DeleteProvider,
    /// `ImportProviderProfiles`.
    ImportProviderProfiles,
    /// `UpdateProviderProfiles`.
    UpdateProviderProfiles,
    /// `DeleteProviderProfile`.
    DeleteProviderProfile,
    /// `ConfigureProviderRefresh`.
    ConfigureProviderRefresh,
    /// `RotateProviderCredential`.
    RotateProviderCredential,
    /// `DeleteProviderRefresh`.
    DeleteProviderRefresh,
    /// `StartSandbox` (interceptable from OpenShell v0.1.8).
    StartSandbox,
}

/// One registered write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteIntent {
    /// What write.
    pub kind: WriteKind,
    /// Its OpenShell `request_id`.
    pub request_id: OpId,
    /// The workspace; `""` for platform-scoped profile writes.
    pub workspace: String,
    /// Sandbox name, provider name, or the sorted profile ids joined by `,`.
    pub target: String,
    /// `CreateSandbox`/`UpdatePolicy`: the `fort.io/intent-hash` annotation; else `""`.
    pub fingerprint: String,
    /// `DeleteSandbox`: the id of the sandbox the adapter is deleting, when it knows it (the
    /// request itself names only the sandbox); else `""`. The interceptor's post-commit carries
    /// only that id, so it is what attributes the commit of a delete whose sandbox the map does
    /// not know (SPA-619). Never part of the match [`WriteIntents::consume`] makes.
    pub sandbox_id: String,
    /// When it was registered; [`WriteIntents::register`] sets it.
    pub registered_at: MonotonicInstant,
}

/// The registry refuses a new intent: it already holds `capacity` live ones. The adapter
/// returns `Unavailable` and does not attempt the write (design/07 §4).
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("write-intent registry full")]
pub struct IntentsFull;

/// The registry shared by the adapter (register) and the interceptor (consume). Single use:
/// a consumed or expired intent admits nothing.
pub struct WriteIntents {
    ttl: Duration,
    capacity: usize,
    clock: Arc<dyn Clock>,
    intents: Mutex<HashMap<OpId, WriteIntent>>,
}

impl WriteIntents {
    /// How long an unconsumed intent lives (design/06 §2.8).
    pub const DEFAULT_TTL: Duration = Duration::from_secs(30);
    /// How many live intents it holds (`interceptor.intent_capacity`, design/07 §4).
    pub const DEFAULT_CAPACITY: usize = 4096;

    /// An empty registry of at most `capacity` live intents, which expire `ttl` after their
    /// `registered_at`, measured on `clock`'s monotonic time (the clock that stamps
    /// `registered_at`).
    pub fn new(ttl: Duration, capacity: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            ttl,
            capacity,
            clock,
            intents: Mutex::new(HashMap::new()),
        }
    }

    /// Registers `i`, replacing an earlier intent with the same `request_id` (a retry). Its
    /// `registered_at` is set from the registry's clock, so a stamp from another clock or from
    /// the future can never keep an intent alive. Expired intents are dropped first; a new id
    /// beyond the capacity is refused and not stored.
    pub fn register(&self, mut i: WriteIntent) -> Result<(), IntentsFull> {
        let now = self.clock.monotonic();
        i.registered_at = now;
        let mut intents = self.lock();
        intents.retain(|_, i| now.saturating_duration_since(i.registered_at) <= self.ttl);
        if intents.len() >= self.capacity && !intents.contains_key(&i.request_id) {
            return Err(IntentsFull);
        }
        intents.insert(i.request_id, i);
        Ok(())
    }

    /// Removes and accepts the intent `id` only if every field matches and it has not expired.
    /// Any mismatch leaves the intent in place and returns `false`.
    pub fn consume(
        &self,
        kind: WriteKind,
        id: OpId,
        workspace: &str,
        target: &str,
        fingerprint: &str,
    ) -> bool {
        self.consume_intent(kind, id, workspace, target, fingerprint)
            .is_some()
    }

    /// [`consume`](Self::consume), returning the intent it removed (its `sandbox_id` included).
    pub fn consume_intent(
        &self,
        kind: WriteKind,
        id: OpId,
        workspace: &str,
        target: &str,
        fingerprint: &str,
    ) -> Option<WriteIntent> {
        let now = self.clock.monotonic();
        let mut intents = self.lock();
        let matches = intents.get(&id).is_some_and(|i| {
            i.kind == kind
                && i.workspace == workspace
                && i.target == target
                && i.fingerprint == fingerprint
                && now.saturating_duration_since(i.registered_at) <= self.ttl
        });
        if matches { intents.remove(&id) } else { None }
    }

    /// Drops every intent older than the TTL at `now`.
    pub fn sweep(&self, now: MonotonicInstant) {
        self.lock()
            .retain(|_, i| now.saturating_duration_since(i.registered_at) <= self.ttl);
    }

    /// Registered intents (for metrics).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True if none is registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // A poisoned lock still holds a consistent map: every mutation is a single insert, remove
    // or retain.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<OpId, WriteIntent>> {
        self.intents.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for WriteIntents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteIntents")
            .field("ttl", &self.ttl)
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "write_intent_tests.rs"]
mod tests;
