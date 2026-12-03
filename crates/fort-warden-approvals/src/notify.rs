//! `ApprovalEvent` broadcast fan-out (design/03 §2.5). The book publishes after each committed
//! change (`book::Publisher`); subscribers read through [`ApprovalBook::next_event`], which
//! turns a lag into `Resync`, so a slow `WatchApprovals` stream re-reads the pending list
//! instead of silently missing events.

use fort_core::notify::ApprovalEvent;
use tokio::sync::broadcast::Receiver;
use tokio::sync::broadcast::error::RecvError;

use crate::book::ApprovalBook;

impl ApprovalBook {
    /// The next event of a [`subscribe`](ApprovalBook::subscribe) receiver: `Resync` once
    /// after the receiver fell behind and lost events, `None` when the book is gone.
    pub async fn next_event(rx: &mut Receiver<ApprovalEvent>) -> Option<ApprovalEvent> {
        match rx.recv().await {
            Ok(ev) => Some(ev),
            Err(RecvError::Lagged(_)) => Some(ApprovalEvent::Resync),
            Err(RecvError::Closed) => None,
        }
    }
}

#[cfg(test)]
#[path = "notify_tests.rs"]
mod tests;
