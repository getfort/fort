//! The declined-cooldown index (ENF-018, design/03 §3.3): after a human denies a call, the same
//! call of the same agent generation is denied `arc_deny_declined_<approval>` for
//! `approvals.declined_cooldown` without opening a new approval.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use fort_core::approval::GrantKey;
use fort_core::{ApprovalId, TimestampMs};

use super::ApprovalBook;

/// `key → (denied approval, cooldown end)`.
#[derive(Default)]
pub(crate) struct DeclinedIndex {
    map: RwLock<HashMap<GrantKey, (ApprovalId, TimestampMs)>>,
}

impl DeclinedIndex {
    /// The denied approval while `now` is inside its cooldown.
    pub(crate) fn get(&self, key: &GrantKey, now: TimestampMs) -> Option<ApprovalId> {
        let map = self.map.read().unwrap_or_else(PoisonError::into_inner);
        map.get(key)
            .filter(|(_, until)| *until > now)
            .map(|(id, _)| *id)
    }

    /// Records a denial the store committed at `at` (rebuild, or M05b's decide after `Denied`).
    /// A cooldown of 0 disables ENF-018, so nothing is recorded. The later denial wins.
    pub(crate) fn insert(
        &self,
        key: GrantKey,
        id: ApprovalId,
        at: TimestampMs,
        cooldown: Duration,
    ) {
        if cooldown.is_zero() {
            return;
        }
        let until = at.saturating_add(cooldown);
        let mut map = self.map.write().unwrap_or_else(PoisonError::into_inner);
        let later = map.get(&key).is_none_or(|(_, old)| *old <= until);
        if later {
            map.insert(key, (id, until));
        }
    }

    /// Forgets cooldowns that ended (the sweeper's tick).
    pub(crate) fn retain_live(&self, now: TimestampMs) {
        let mut map = self.map.write().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, (_, until)| *until > now);
    }

    pub(crate) fn clear(&self) {
        self.map
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl ApprovalBook {
    /// A human denial of this exact call within the cooldown (ENF-018).
    pub fn declined(&self, key: &GrantKey, now: TimestampMs) -> Option<ApprovalId> {
        self.declined.get(key, now)
    }
}
