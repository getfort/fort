//! Bounded cache, admission and same-attempt observation under one lock.
use super::{StartupMeta, ToolView, render::Rendered};
use crate::container::builder::Print;
use fort_core::policy_ir::CredentialRef;
use fort_core::{
    ProjectId,
    toolhost::{SpecHash, ToolServerId, ToolServerState, ToolServerStatus},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Once, PoisonError},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;
const TTL: Duration = Duration::from_mins(30);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttemptKey {
    pub id: ToolServerId,
    pub revision: u32,
    pub hash: SpecHash,
}
pub(crate) struct StoredLine {
    pub stderr: bool,
    pub text: Zeroizing<String>,
}
pub(crate) struct Output {
    pub lines: Vec<StoredLine>,
    pub _bytes: OwnedSemaphorePermit,
}
pub(crate) struct Entry {
    pub key: AttemptKey,
    pub project: ProjectId,
    pub credentials: Vec<CredentialRef>,
    pub prints: Option<Vec<Print>>,
    pub meta: StartupMeta,
    pub exited: bool,
    pub output: Option<Output>,
    pub until: Instant,
    pub cancel: CancellationToken,
    sequence: u64,
}
impl Entry {
    pub fn invalid(&self) -> bool {
        self.cancel.is_cancelled() || Instant::now() >= self.until
    }
}
struct Observation {
    status: ToolServerStatus,
    attempt: Option<AttemptKey>,
}
#[derive(Default)]
struct State {
    entries: HashMap<ToolServerId, Arc<Entry>>,
    observations: HashMap<ToolServerId, Observation>,
    closed: bool,
    sequence: u64,
}
pub(crate) struct StartupBook {
    state: Mutex<State>,
    pub captures: Arc<Semaphore>,
    pub readers: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    pruner: Once,
}
impl StartupBook {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            captures: Arc::new(Semaphore::new(2)),
            readers: Arc::new(Semaphore::new(4)),
            bytes: Arc::new(Semaphore::new(4 * 1024 * 1024)),
            pruner: Once::new(),
        })
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn start(self: &Arc<Self>, mut stop: watch::Receiver<()>) {
        self.pruner.call_once(|| {
            let weak=Arc::downgrade(self);
            tokio::spawn(async move {
                let mut timer=tokio::time::interval(Duration::from_secs(1));
                loop {tokio::select! {biased;_=stop.changed()=>break,_=timer.tick()=>{let Some(book)=weak.upgrade() else{break;};book.prune();}}}
            });
        });
    }
    fn remove(state: &mut State, id: &ToolServerId) {
        if let Some(e) = state.entries.remove(id) {
            e.cancel.cancel();
        }
    }
    pub fn clear(&self, id: &ToolServerId) {
        Self::remove(&mut self.lock(), id);
    }
    pub fn close(&self) {
        let mut s = self.lock();
        s.closed = true;
        for (_, e) in s.entries.drain() {
            e.cancel.cancel();
        }
    }
    pub fn prune(&self) {
        let mut s = self.lock();
        s.entries.retain(|_, e| {
            let keep = !e.invalid();
            if !keep {
                e.cancel.cancel();
            }
            keep
        });
    }
    pub fn publish(&self, status: ToolServerStatus, attempt: Option<AttemptKey>) -> bool {
        let mut s = self.lock();
        let changed = s
            .observations
            .get(&status.id)
            .is_none_or(|o| o.status != status);
        s.observations
            .insert(status.id, Observation { status, attempt });
        changed
    }
    pub fn view(&self, id: &ToolServerId) -> Option<ToolView> {
        self.prune();
        let s = self.lock();
        let o = s.observations.get(id)?;
        let exit = s
            .entries
            .get(id)
            .is_some_and(|e| !e.invalid() && e.exited && Some(e.key) == o.attempt);
        Some(ToolView {
            status: o.status.clone(),
            initial_startup_exit: exit
                && o.status.state == ToolServerState::Failed
                && o.status.container_id.is_none(),
        })
    }
    pub fn get(&self, id: &ToolServerId) -> Option<Arc<Entry>> {
        self.prune();
        self.lock().entries.get(id).cloned()
    }
    pub fn insert(&self, mut entry: Entry, rendered: Option<Rendered>) {
        let mut s = self.lock();
        if s.closed {
            return;
        }
        Self::remove(&mut s, &entry.key.id);
        s.sequence = s.sequence.saturating_add(1);
        entry.sequence = s.sequence;
        if let Some(lines) = rendered {
            self.output(&mut s, &mut entry, lines);
        }
        while s.entries.len() >= 64 {
            if !Self::evict(&mut s) {
                break;
            }
        }
        s.entries.insert(entry.key.id, Arc::new(entry));
    }
    fn evict(s: &mut State) -> bool {
        let id = s
            .entries
            .values()
            .min_by_key(|e| (e.until, e.sequence))
            .map(|e| e.key.id);
        if let Some(id) = id {
            Self::remove(s, &id);
            true
        } else {
            false
        }
    }
    fn output(&self, s: &mut State, entry: &mut Entry, mut rendered: Rendered) {
        let mut capacity = rendered
            .lines
            .iter()
            .map(|l| l.line.capacity() + 9)
            .sum::<usize>();
        while capacity > 65536 - 512 {
            if rendered.lines.is_empty() {
                return;
            }
            capacity = capacity.saturating_sub(rendered.lines.remove(0).line.capacity() + 9);
            rendered.truncated = true;
        }
        entry.meta.truncated = rendered.truncated;
        let header = format!(
            "failed-startup revision={} captured_at={} exit_code={:?} truncated={} empty={}",
            entry.key.revision,
            entry.meta.captured_at.as_millis(),
            entry.meta.exit_code,
            rendered.truncated,
            rendered.empty
        );
        capacity += header.capacity() + 9;
        if capacity > 65536 {
            return;
        }
        let Ok(count) = u32::try_from(capacity) else {
            return;
        };
        let permit = loop {
            match self.bytes.clone().try_acquire_many_owned(count) {
                Ok(p) => break p,
                Err(_) => {
                    if !Self::evict(s) {
                        return;
                    }
                }
            }
        };
        let mut lines = Vec::with_capacity(rendered.lines.len() + 1);
        lines.push(StoredLine {
            stderr: false,
            text: Zeroizing::new(header),
        });
        lines.extend(rendered.lines.into_iter().map(|l| StoredLine {
            stderr: l.stderr,
            text: Zeroizing::new(l.line),
        }));
        entry.meta.record_count = u32::try_from(lines.len()).unwrap_or(100);
        entry.meta.byte_count =
            u32::try_from(lines.iter().map(|l| l.text.len() + 9).sum::<usize>()).unwrap_or(65536);
        entry.output = Some(Output {
            lines,
            _bytes: permit,
        });
    }
    pub fn entry(
        key: AttemptKey,
        project: ProjectId,
        credentials: Vec<CredentialRef>,
        prints: Option<Vec<Print>>,
        now: fort_core::TimestampMs,
    ) -> Entry {
        Entry {
            key,
            project,
            credentials,
            prints,
            meta: StartupMeta {
                revision: key.revision,
                spec_hash: key.hash,
                captured_at: now,
                exit_code: None,
                truncated: false,
                record_count: 0,
                byte_count: 0,
            },
            exited: false,
            output: None,
            until: Instant::now() + TTL,
            cancel: CancellationToken::new(),
            sequence: 0,
        }
    }
}
#[cfg(test)]
#[path = "cache/tests.rs"]
mod tests;
