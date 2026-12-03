//! Inventory source bits. Each update and its readiness publication happen under one
//! lock, so a stale "all ready" is never published after a source cleared its bit.
use std::sync::Mutex;

use super::INVENTORY_ALL;
use crate::control::lock;

#[derive(Default)]
pub(super) struct Sources(Mutex<u8>);

impl Sources {
    /// Records one source's result and publishes readiness before releasing the bits.
    pub(super) fn done(&self, bit: u8, success: bool, publish: impl FnOnce(bool)) {
        let mut bits = lock(&self.0);
        if success {
            *bits |= bit;
        } else {
            *bits &= !bit;
        }
        publish(*bits == INVENTORY_ALL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    #[test]
    fn enf_011_a_cleared_source_is_never_overwritten_by_a_stale_ready() {
        // contract: ENF-011
        let sources = Arc::new(Sources::default());
        sources.done(INVENTORY_ALL & !1, true, |_| {});
        let published = Arc::new(Mutex::new(Vec::new()));
        let (entered, in_publish) = mpsc::channel();
        let (cleared, other_done) = mpsc::channel();
        let completing = {
            let (sources, published) = (sources.clone(), published.clone());
            std::thread::spawn(move || {
                sources.done(1, true, |ready| {
                    entered.send(()).unwrap();
                    // Another source clears its bit while this one is publishing.
                    let _ = other_done.recv_timeout(Duration::from_millis(300));
                    lock(&published).push(ready);
                });
            })
        };
        in_publish.recv().unwrap();
        let clearing = {
            let (sources, published) = (sources.clone(), published.clone());
            std::thread::spawn(move || {
                sources.done(2, false, |ready| {
                    lock(&published).push(ready);
                    let _ = cleared.send(());
                });
            })
        };
        completing.join().unwrap();
        clearing.join().unwrap();
        assert_eq!(
            lock(&published).last(),
            Some(&false),
            "the last published readiness matches the cleared source"
        );
    }
}
