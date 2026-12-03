//! Restriction knowledge and ordered producer edges. The mutex owner never awaits.

use std::collections::VecDeque;

use fort_core::ledger::payload::{
    EntryBody, GlobalPolicyCleared, GlobalPolicyDetected, RuntimeDisconnected,
};
use fort_core::runtime::{RuntimeError, RuntimeInfo};

use super::{RestrictionSnapshot, edges};

#[derive(Debug)]
pub(super) struct State {
    pub snapshot: RestrictionSnapshot,
    pub governance: Option<bool>,
    pub loss: bool,
    pub overflow: bool,
    pub pending: VecDeque<(u64, EntryBody)>,
    /// The link as last reported on the ledger (`info()` answered or failed): edges are only
    /// emitted when it changes, separately from `snapshot.connected`, which every refusal clears.
    link: Option<bool>,
    connects: u64,
    reconnects: u64,
    sequence: u64,
    global_epoch: u64,
    loss_epoch: u64,
}

impl State {
    pub fn new() -> Self {
        Self {
            snapshot: RestrictionSnapshot {
                epoch: 0,
                inventory_ready: false,
                connected: false,
                governed: false,
                global_policy_active: None,
            },
            governance: None,
            loss: false,
            overflow: false,
            pending: VecDeque::new(),
            link: None,
            connects: 0,
            reconnects: 0,
            sequence: 0,
            global_epoch: 0,
            loss_epoch: 0,
        }
    }

    pub fn bump(&mut self) {
        if let Some(next) = self.snapshot.epoch.checked_add(1) {
            self.snapshot.epoch = next;
        } else {
            self.overflow = true;
            self.snapshot.inventory_ready = false;
        }
    }

    /// Queues `body` once it is sealable (a bounded fallback of the same kind if needed). A
    /// record that cannot be sealed at all, or a full sequence, holds admission.
    pub fn edge(&mut self, body: EntryBody) {
        let sealed = edges::sealed(body);
        if let (Some(body), Some(next)) = (sealed, self.sequence.checked_add(1)) {
            self.sequence = next;
            self.pending.push_back((next, body));
        } else {
            self.overflow = true;
            self.snapshot.inventory_ready = false;
        }
    }

    pub fn global_sighting(&mut self) {
        // Every positive observation invalidates an older negative poll, even if
        // the restriction was already true. Ledger edge deduplication is separate.
        if let Some(next) = self.global_epoch.checked_add(1) {
            self.global_epoch = next;
        } else {
            self.overflow = true;
        }
        if self.snapshot.global_policy_active != Some(true) {
            self.snapshot.global_policy_active = Some(true);
            self.edge(EntryBody::GlobalPolicyDetected(GlobalPolicyDetected {
                policy_version: None,
                policy_hash: None,
            }));
        }
        self.bump();
    }

    pub fn info(&mut self, answer: &Result<RuntimeInfo, RuntimeError>) {
        match answer {
            Ok(info) => {
                self.snapshot.connected = true;
                if self.link != Some(true) {
                    self.connects = self.connects.saturating_add(1);
                    if self.link == Some(false) {
                        self.reconnects = self.reconnects.saturating_add(1);
                    }
                    self.link = Some(true);
                    self.edge(edges::connected(info));
                }
                if !info.governed {
                    if !self.loss {
                        self.edge(edges::not_governed(&info.missing));
                    }
                    if let Some(next) = self.loss_epoch.checked_add(1) {
                        self.loss_epoch = next;
                    } else {
                        self.overflow = true;
                    }
                    self.loss = true;
                    self.governance = Some(false);
                    self.snapshot.governed = false;
                    self.bump();
                }
                // A positive standalone read cannot clear a loss or restore freshness.
            }
            Err(e) => {
                if self.link != Some(false) {
                    self.link = Some(false);
                    self.edge(EntryBody::RuntimeDisconnected(RuntimeDisconnected {
                        error_code: edges::tag(e).to_owned(),
                    }));
                }
                self.unknown();
            }
        }
    }

    /// How often the reported link came up, and how often it came back after a failure.
    pub fn link_counts(&self) -> (u64, u64) {
        (self.connects, self.reconnects)
    }

    /// Whether a queued edge that holds admission is not yet durable.
    pub fn gating_pending(&self) -> bool {
        self.pending.iter().any(|(_, b)| edges::gating(b))
    }

    /// Whether a queued edge of `kind` is not yet durable.
    pub fn edge_pending(&self, kind: edges::EdgeKind) -> bool {
        self.pending.iter().any(|(_, b)| edges::is_kind(b, kind))
    }

    pub fn unknown(&mut self) {
        if let Some(next) = self.loss_epoch.checked_add(1) {
            self.loss_epoch = next;
        } else {
            self.overflow = true;
        }
        self.snapshot.connected = false;
        self.snapshot.governed = false;
        self.governance = None;
        self.bump();
    }

    pub fn poll_epoch(&self) -> (u64, u64) {
        (self.global_epoch, self.loss_epoch)
    }

    pub fn finish_poll(
        &mut self,
        begun: (u64, u64),
        info: &Result<RuntimeInfo, RuntimeError>,
        global: &Result<bool, RuntimeError>,
    ) {
        if self.overflow {
            return;
        }
        if let Ok(info) = info {
            // A restrictive answer may raise risk even when stale. A positive
            // answer clears loss only if no newer negative observation arrived.
            if !info.governed || self.loss_epoch == begun.1 {
                self.snapshot.connected = true;
                self.governance = Some(info.governed);
                self.loss = !info.governed;
                self.snapshot.governed = info.governed;
            }
        }
        match global {
            Ok(true) => self.global_sighting(),
            Ok(false) if self.global_epoch == begun.0 => {
                if self.snapshot.global_policy_active == Some(true) {
                    self.edge(EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}));
                }
                self.snapshot.global_policy_active = Some(false);
            }
            Err(_) if self.snapshot.global_policy_active != Some(true) => {
                self.snapshot.global_policy_active = None;
            }
            _ => {}
        }
        self.bump();
    }

    pub fn known(&self) -> bool {
        !self.overflow
            && self.snapshot.connected
            && self.governance.is_some()
            && self.snapshot.global_policy_active.is_some()
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
