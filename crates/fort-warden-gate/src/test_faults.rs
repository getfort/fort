//! Tests only: faults a test can plant in a bundle load (`registry::load_bundle`) or in a stopped
//! request's record-only inspection, each taken once.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use fort_warden_approvals::BookError;

/// What the next bundle load does wrong, if a test says so.
#[derive(Default)]
pub(crate) struct Faults {
    /// The next `rebase` answers this instead of running.
    rebase_error: Mutex<Option<BookError>>,
    /// The next build of the agents map panics.
    panic_agents: AtomicBool,
    /// The next record-only inspection of a stopped request panics (SPA-645).
    panic_stop_inspection: AtomicBool,
}

impl Faults {
    /// Makes the next rebase fail with `e`.
    pub(crate) fn fail_rebase(&self, e: BookError) {
        *self
            .rebase_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
    }

    /// The planted rebase error, once.
    pub(crate) fn take_rebase_error(&self) -> Option<BookError> {
        self.rebase_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Makes the next build of the agents map panic.
    pub(crate) fn panic_building_agents(&self) {
        self.panic_agents.store(true, Ordering::SeqCst);
    }

    /// Whether the next build of the agents map panics, once.
    pub(crate) fn take_panic_agents(&self) -> bool {
        self.panic_agents.swap(false, Ordering::SeqCst)
    }

    /// Makes the next record-only inspection of a stopped request panic.
    pub(crate) fn panic_inspecting_stopped(&self) {
        self.panic_stop_inspection.store(true, Ordering::SeqCst);
    }

    /// Whether the next record-only inspection of a stopped request panics, once.
    pub(crate) fn take_panic_stop_inspection(&self) -> bool {
        self.panic_stop_inspection.swap(false, Ordering::SeqCst)
    }
}
