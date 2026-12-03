//! The per-principal session cap (SPA-414, design/17 §3.2 "Capacity"): a principal who signs in
//! beyond `console.max_sessions_per_principal` ends their own least recently seen session, never
//! anyone else's. It runs inside the store's map critical section, before the global capacity
//! rule, so one principal's sign-ins cannot push other people's sessions out.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::identity::PrincipalId;

use super::{Entry, remove_locked};

/// Removes, oldest first by `last_seen`, the sessions of `principal` that would leave them with
/// more than `cap` once one more is stored; returns the ones removed. A cap of 0 counts as 1
/// (the config never allows it).
pub(super) fn evict_own(
    map: &mut HashMap<[u8; 32], Arc<Entry>>,
    principal: PrincipalId,
    cap: usize,
) -> Vec<Arc<Entry>> {
    let cap = cap.max(1);
    let mut own: Vec<Arc<Entry>> = map
        .values()
        .filter(|o| o.principal == principal)
        .cloned()
        .collect();
    own.sort_by_key(|o| o.last_seen.load(Ordering::Relaxed));
    let excess = (own.len() + 1).saturating_sub(cap);
    let gone: Vec<Arc<Entry>> = own
        .into_iter()
        .take(excess)
        .filter(|o| remove_locked(map, o))
        .collect();
    if !gone.is_empty() {
        tracing::info!(
            ended = gone.len(),
            "console principal session cap reached; that principal's oldest session ended"
        );
    }
    gone
}
