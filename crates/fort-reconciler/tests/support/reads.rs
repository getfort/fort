//! Independent store read barriers. Holding a read never holds journal writes.
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Read {
    Agent,
    OpenOps,
    LiveAll,
    Sandbox,
    AgentId(fort_core::AgentId),
    StopJournal(fort_core::runtime::OpId),
    Probes,
}
#[derive(Default)]
pub struct Reads {
    channels: Mutex<HashMap<Read, watch::Sender<bool>>>,
    counts: Mutex<HashMap<Read, u64>>,
    waiting: Mutex<HashMap<Read, u64>>,
}
impl Reads {
    fn channel(&self, read: Read) -> watch::Sender<bool> {
        self.channels
            .lock()
            .unwrap()
            .entry(read)
            .or_insert_with(|| watch::channel(false).0)
            .clone()
    }
    pub fn hold(&self, read: Read, held: bool) {
        self.channel(read).send_replace(held);
    }
    pub fn count(&self, read: Read) -> u64 {
        self.counts.lock().unwrap().get(&read).copied().unwrap_or(0)
    }
    pub fn waiting(&self, read: Read) -> u64 {
        self.waiting
            .lock()
            .unwrap()
            .get(&read)
            .copied()
            .unwrap_or(0)
    }
    pub async fn wait(&self, read: Read) {
        *self.waiting.lock().unwrap().entry(read).or_default() += 1;
        let _guard = ReadGuard(self, read);
        *self.counts.lock().unwrap().entry(read).or_default() += 1;
        let mut receiver = self.channel(read).subscribe();
        loop {
            if !*receiver.borrow_and_update() {
                return;
            }
            receiver.changed().await.unwrap();
        }
    }
}

struct ReadGuard<'a>(&'a Reads, Read);
impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        *self.0.waiting.lock().unwrap().get_mut(&self.1).unwrap() -= 1;
    }
}
